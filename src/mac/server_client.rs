//! Turns vaults on and off for the front ends: starts the process that serves a vault, and unmounts its volume.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::closing_note;
use super::commands::{DF, UMOUNT, run, run_within, text};
use super::helper;
use super::mount_listing::MountTable;
use super::private_folder;
use super::run_folder::{self, Mark, RunFolder, Turn};
use super::server::{OnRequest, Reply, already_on};
use crate::mount_folder;
use crate::ops::OnVault;
use crate::registry::VaultEntry;
use crate::{Error, ErrorKind};

/// The program with the hidden command, next to whichever front end runs.
const PROGRAM: &str = "vvault";
pub const SERVE: &str = "serve";
/// Programs may still be closing their files.
const BUSY_FOR: Duration = Duration::from_secs(5);
/// Longer than the process that serves a vault tries to close it.
const END_WITHIN: Duration = Duration::from_secs(90);
const STEP: Duration = Duration::from_millis(20);

/// The program that serves a vault, if no other account can have changed it.
pub fn program() -> io::Result<PathBuf> {
    helper::find(PROGRAM)
}

/// Makes the mount folder new for this opening: macOS can keep a folder as in use after a server died in a mount.
pub fn make_folder(entry: &VaultEntry) -> Result<(), Error> {
    for run in RunFolder::find(&entry.name)? {
        if run.is_served()? {
            return Err(already_on(&entry.name));
        }
    }
    // Before looking into the folder, where a dead volume may still be mounted.
    clean_up(&entry.name)?;
    let parent = entry
        .mount
        .parent()
        .ok_or_else(|| Error::other("the mount folder is not in a folder"))?;
    private_folder::create(parent)?;
    mount_folder::check_absent_or_empty_folder(&entry.mount)?;
    if entry.mount.exists() {
        fs::remove_dir(&entry.mount)?;
    }
    private_folder::create(&entry.mount)?;
    private_folder::check(parent, private_folder::own_uid(&entry.mount)?)
}

/// Takes away what is left of a vault whose process was killed. True if there was something.
pub fn clean_up(name: &str) -> Result<bool, Error> {
    let is_left = || -> io::Result<Vec<RunFolder>> {
        let mut left = Vec::new();
        for run in RunFolder::find(name)? {
            if !run.is_served()? {
                left.push(run);
            }
        }
        Ok(left)
    };
    if is_left()?.is_empty() {
        return Ok(false);
    }
    // A process that is just starting has its folder before its lock, but it has the turn first.
    let turn = Turn::wait()?;
    for run in is_left()? {
        run.clean_up(&turn)?;
    }
    Ok(true)
}

/// The outer error means that the process could not be started or asked, the inner one is its answer.
pub fn turn_on(
    entry: &VaultEntry,
    password: Zeroizing<String>,
) -> Result<Result<String, Error>, Error> {
    let program = program()?;
    let mut server = Command::new(&program)
        .arg(SERVE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Keeps no folder in use, and does not end with the terminal's Ctrl-C.
        .current_dir("/")
        .process_group(0)
        .spawn()
        .map_err(|e| Error::other(format!("cannot start {}: {e}", program.display())))?;
    let request = OnRequest {
        name: entry.name.clone(),
        file: entry.file.clone(),
        folder: entry.mount.clone(),
        password_bytes: password.len(),
    };
    let asked = (|| -> io::Result<()> {
        let mut input = server.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
        writeln!(input, "{}", serde_json::to_string(&request)?)?;
        // The pipe ends here, so nothing is left in a buffer of ours.
        input.write_all(password.as_bytes())
    })();
    drop(password);
    let mut answer = String::new();
    if let Some(output) = server.stdout.take() {
        BufReader::new(output).read_line(&mut answer)?;
    }
    // Collects its exit code whenever that comes, for a front end that stays open.
    thread::spawn(move || server.wait());
    // It can answer before it has read everything, and that says more than a broken pipe.
    if answer.is_empty() {
        asked?;
        return Err(Error::other(
            "the process that serves the vault ended without an answer",
        ));
    }
    match serde_json::from_str(&answer).map_err(io::Error::other)? {
        Reply::On(message) => Ok(Ok(message)),
        Reply::Failed { kind, message } => Ok(Err(Error::new(kind, message))),
    }
}

/// Unmounts the volume, which has the process that serves it close the vault, and waits for that. Fails, with the vault
/// off, if there is something that its owner has to know.
pub fn turn_off(name: &str) -> Result<String, Error> {
    let done = close(name)?;
    say_note(name)?;
    Ok(done)
}

/// Fails with the note about the last closing of a vault that is off, if there is one. It is said once.
pub fn say_note(name: &str) -> Result<(), Error> {
    match closing_note::take(&run_folder::all()?, name)? {
        Some(note) => Err(Error::other(format!("{name} is off, but {note}"))),
        None => Ok(()),
    }
}

fn close(name: &str) -> Result<String, Error> {
    let mut served = None;
    for run in RunFolder::find(name)? {
        if run.is_served()? {
            served = Some(run);
        }
    }
    let Some(run) = served else {
        return Ok(match clean_up(name)? {
            true => format!("{name} was not turned off properly; what was left is cleaned up"),
            false => format!("{name} is not on"),
        });
    };
    if !run.has(Mark::On) {
        return Err(Error::new(
            ErrorKind::Conflict,
            format!("{name} is being turned on or off; try again in a moment"),
        ));
    }
    let folder = run
        .folder()?
        .ok_or_else(|| Error::other(format!("{name}: its folder is not known")))?;
    unmount(name, &run, &folder)?;
    let mut deadline = Instant::now() + END_WITHIN;
    while run.exists() {
        if !run.is_served()? && run.exists() {
            clean_up(name)?;
            return Err(Error::other(format!(
                "{name} is off, but its process ended with an error; turn it on again and check your last changes"
            )));
        }
        if run.has(Mark::Saving) {
            deadline = Instant::now() + END_WITHIN;
        }
        if Instant::now() > deadline {
            return Err(Error::other(format!(
                "{name}: its folder is closed, but the process that serves it does not end"
            )));
        }
        thread::sleep(STEP);
    }
    Ok(format!("{name} is off"))
}

fn unmount(name: &str, run_folder: &RunFolder, folder: &Path) -> Result<(), Error> {
    // Not there any more: the volume was taken away just now, and the process has closed the vault.
    let closed = |e: io::Error| match run_folder.exists() {
        true => Err(e.into()),
        false => Ok(()),
    };
    if let Err(e) = run_folder.set(Mark::Closing) {
        return closed(e);
    }
    let deadline = Instant::now() + BUSY_FOR;
    // Without Disk Arbitration, where the guard refuses.
    while let Err(e) = run(UMOUNT, &[text(folder)?]) {
        // Another account may have unmounted it by force.
        if MountTable::read()?.source_at(folder).is_none() {
            break;
        }
        if Instant::now() > deadline {
            run_folder.clear(Mark::Closing)?;
            return Err(match e.to_string().contains("busy") {
                true => Error::new(
                    ErrorKind::Conflict,
                    format!(
                        "{name} is in use and stays on; close the files, windows and terminals that use {} and try again",
                        folder.display()
                    ),
                ),
                false => Error::other(format!("{name} stays on: {e}")),
            });
        }
        thread::sleep(STEP);
    }
    run_folder.set(Mark::Unmounted).or_else(closed)
}

pub fn on_vaults() -> Result<Vec<OnVault>, Error> {
    let mut on = Vec::new();
    for run in RunFolder::find_all()? {
        if run.has(Mark::On) && run.is_served()? {
            on.push(OnVault {
                free_bytes: run.folder()?.and_then(|folder| free_bytes(&folder)),
                name: run.vault,
            });
        }
    }
    on.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(on)
}

/// `None` when it cannot be told, or the volume does not answer.
fn free_bytes(folder: &Path) -> Option<u64> {
    let folder = text(folder).ok()?;
    let listing = run_within(Duration::from_secs(5), DF, &["-Pk", folder]).ok()?;
    available(&listing, folder)
}

fn available(listing: &str, folder: &str) -> Option<u64> {
    // Device, blocks, used, available, capacity, folder. With another folder it is the disk that the mount folder is on,
    // as the volume was just taken away.
    let kib: u64 = listing
        .lines()
        .nth(1)?
        .strip_suffix(folder)?
        .strip_prefix("/dev/disk")?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_free_space_of_a_disk() {
        let listing = "Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/disk4s1 32576 136 32440 1% /Users/a/vvault/my photos
";
        let folder = "/Users/a/vvault/my photos";
        assert_eq!(available(listing, folder), Some(32440 * 1024));
        let not_a_disk = listing.replace("/dev/disk4s1", "map");
        assert_eq!(available(&not_a_disk, folder), None);
        let of_the_mac = listing.replace(folder, "/System/Volumes/Data");
        assert_eq!(available(&of_the_mac, folder), None);
        assert_eq!(available("", folder), None);
    }
}
