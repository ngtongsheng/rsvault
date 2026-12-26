//! The process that serves one vault: started by `on` from the same program, it holds the keys until the vault is off.
//!
//! It is told what to open through its standard input, one line of JSON and then the password, and says on its standard
//! output how that went. It ends when the volume is no longer mounted at its folder, whoever took it away: `off` only
//! unmounts it.

use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{Config, MountOption, SessionACL, SessionUnmounter};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::closing_note;
use super::commands::{RETRY_FOR, UMOUNT, retry, run, text};
use super::disk_file::DiskFile;
use super::disk_fs::{DiskFs, UnlockedDisk, lock};
use super::guarded_disk::GuardedDisk;
use super::log::Log;
use super::mount_guard::{MountGuard, News};
use super::mount_listing::MountTable;
use super::new_disk::label;
use super::opening::{AttachedDisk, Opening};
use super::run_folder::{self, Mark, RunFolder, Turn, force_unmount};
use super::served_file::ServedFile;
use super::{private_folder, system};
use crate::ops::{WARNING_MARK, default_folder};
use crate::vault;
use crate::{Error, ErrorKind};

/// Vaults that may be on at once, as on Windows.
const MOST: usize = 10;
/// How long the last writes of `off` may take once the volume is no longer listed. `off` says when they are done; this is
/// for when it is ended before that.
const LAST_WRITES_OF_OFF: Duration = Duration::from_secs(5);
const LOOK_AGAIN: Duration = Duration::from_millis(5);
/// The longest line that says what to open: two paths and a name.
const LONGEST_REQUEST: usize = 64 << 10;

#[derive(Serialize, Deserialize)]
pub struct OnRequest {
    pub name: String,
    pub file: PathBuf,
    /// The mount folder, which is there and empty.
    pub folder: PathBuf,
    /// The password follows the line.
    pub password_bytes: usize,
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    On(String),
    Failed { kind: ErrorKind, message: String },
}

/// The hidden command: opens the vault that standard input names, and serves it until it is off.
pub fn serve() -> io::Result<()> {
    // Not `io::stdin()`, whose buffer would keep the password.
    let mut input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let request: OnRequest = serde_json::from_str(&read_line(&mut input)?)?;
    let reply = |reply: &Reply| {
        let mut output = io::stdout();
        writeln!(output, "{}", serde_json::to_string(reply)?)?;
        output.flush()
    };
    match OpenVault::open(&request, &mut input) {
        Ok((vault, message)) => {
            // Nobody waits any more, so nobody knows that it is on.
            if reply(&Reply::On(message)).is_err() {
                vault.log.line(format_args!("nobody waits for the vault"));
                force_unmount(&vault.folder)?;
                return vault.serve_until_off(Expected::Yes);
            }
            vault.serve_until_off(Expected::ByOff)
        }
        Err(Error { kind, message }) => reply(&Reply::Failed { kind, message }),
    }
}

/// Byte by byte, as what follows the line must not end up in a buffer.
fn read_line(input: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0];
    while line.len() < LONGEST_REQUEST {
        input.read_exact(&mut byte)?;
        if byte == *b"\n" {
            return String::from_utf8(line).map_err(io::Error::other);
        }
        line.push(byte[0]);
    }
    Err(io::Error::other("the request is too long"))
}

enum Event {
    /// The volume is not at its folder any more, or nobody guards it.
    VolumeGone,
    /// The NFS mount is gone.
    ServerEnded,
}

/// The unlocked disk as a file on an NFS mount, which only this account and macOS can read.
struct ServedDisk {
    run: RunFolder,
    log: Log,
    disk: UnlockedDisk,
    unmounter: SessionUnmounter,
    session: thread::JoinHandle<io::Result<()>>,
    /// Ends with this process, or last of all.
    _lock: File,
}

/// Whether the volume may go away.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expected {
    /// We took it away.
    Yes,
    /// Only by `off`.
    ByOff,
}

struct OpenVault {
    folder: PathBuf,
    file: ServedFile,
    log: Log,
    events: Receiver<Event>,
    attached: AttachedDisk,
    guard: MountGuard,
    served: ServedDisk,
}

impl OpenVault {
    fn open(request: &OnRequest, input: &mut File) -> Result<(Self, String), Error> {
        let OnRequest { name, folder, .. } = request;
        system::check()?;
        // Held until the vault is on.
        let turn = Turn::wait()?;
        make_room(&turn, name)?;

        let parent = folder
            .parent()
            .ok_or_else(|| Error::other("the mount folder is not in a folder"))?
            .canonicalize()?;
        // The mount folder itself was made just now, by the account that this runs as.
        let uid = private_folder::own_uid(folder)?;
        private_folder::check(&parent, uid)?;
        let folder = parent.join(folder.file_name().unwrap_or_default());
        // It stays so. When the volume is taken away, a program that goes on writing must fail and not leave files on the
        // Mac's own disk.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500))?;

        let file = open_vault_file(request)?;
        let served_file = ServedFile::new(&request.file, &file)?;
        let size = vault::usable_bytes(file.metadata()?.len())
            .ok_or_else(|| Error::other(format!("{} is not a vault", request.file.display())))?;
        let (send, events) = mpsc::channel();
        // Before the password and the keys are in memory, as this starts other programs.
        let served = ServedDisk::start(&turn, name, &folder, size, uid, send.clone())?;
        let opened = served.open_volume(request, file, input, &folder, uid, send);
        let (attached, guard, damaged) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                if let Err(stop) = served.stop(None) {
                    return Err(Error::new(
                        e.kind,
                        format!("{}; cleaning up failed: {stop}", e.message),
                    ));
                }
                return Err(e);
            }
        };
        let vault = Self {
            log: served.log.clone(),
            events,
            attached,
            guard,
            served,
            folder,
            file: served_file,
        };
        if let Err(e) = vault.served.run.set(Mark::On) {
            force_unmount(&vault.folder)?;
            vault.serve_until_off(Expected::Yes)?;
            return Err(e.into());
        }
        let mut warnings = Vec::new();
        if damaged {
            warnings.push(
                "the primary vault header is damaged; opened with the backup header at the end of the file. Copy your \
                 files out and recreate the vault."
                    .to_owned(),
            );
        }
        // It is on, so a note that cannot be read must not make it fail.
        match run_folder::all().and_then(|all| closing_note::take(&all, name)) {
            Ok(Some(note)) => warnings.push(format!("when it was closed last, {note}.")),
            Ok(None) => {}
            Err(e) => vault.log.line(format_args!("cannot read the note: {e}")),
        }
        let mut message = format!("{name} is on at {}", request.folder.display());
        if !warnings.is_empty() {
            message.push_str(WARNING_MARK);
            message.push_str(&warnings.join(" "));
        }
        Ok((vault, message))
    }

    fn serve_until_off(self, expected: Expected) -> io::Result<()> {
        // Fails only when nobody can send any more, and then there is nothing left to serve.
        let ended = self.events.recv();
        let run = &self.served.run;
        if let Ok(Event::VolumeGone) = ended {
            let started = Instant::now();
            while run.is_closing()
                && !run.has(Mark::Unmounted)
                && started.elapsed() < LAST_WRITES_OF_OFF
            {
                thread::sleep(LOOK_AGAIN);
            }
        }
        if let Some(disk) = self.served.disk.get() {
            lock(disk).device().take_away();
        }
        self.log.line(format_args!("closes"));
        let taken_away = expected == Expected::ByOff && !self.served.run.has(Mark::Closing);
        // Still there when the guard ended and not the mount.
        let detached = retry(|| force_unmount(&self.folder)).and_then(|()| self.attached.detach());
        match &detached {
            Ok(()) => drop(self.guard),
            Err(e) => {
                self.log
                    .line(format_args!("could not detach the disk: {e}"));
                self.guard.leave();
            }
        }
        detached.and(self.served.stop(Some((self.file, taken_away))))
    }
}

/// Refuses a vault that is on already and one too many, and cleans up after a process of this vault that was killed.
fn make_room(turn: &Turn, name: &str) -> Result<(), Error> {
    let mut on = 0;
    for run in RunFolder::find_all()? {
        if run.is_served()? {
            if run.vault == name {
                return Err(already_on(name));
            }
            on += 1;
        } else if run.vault == name {
            run.clean_up(turn)?;
        }
    }
    if on >= MOST {
        return Err(Error::other(format!(
            "{on} vaults are on; turn one off first"
        )));
    }
    Ok(())
}

pub fn already_on(name: &str) -> Error {
    Error::new(ErrorKind::Conflict, format!("{name} is already on"))
}

/// Holds a lock on the file as long as it is open, so that no other name or path opens the same vault again.
fn open_vault_file(request: &OnRequest) -> Result<File, Error> {
    let path = request.file.display();
    let file = vault::open_vault_file(&request.file, true)
        .map_err(|e| Error::other(format!("vault file {path}: {e}")))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::new(
            ErrorKind::Conflict,
            format!(
                "vault file {path} is in use: it is already on under another name, or another program or account holds \
                 it"
            ),
        )),
        Err(TryLockError::Error(e)) => {
            Err(Error::other(format!("cannot lock vault file {path}: {e}")))
        }
    }
}

impl ServedDisk {
    fn start(
        turn: &Turn,
        name: &str,
        folder: &std::path::Path,
        size: u64,
        uid: u32,
        events: Sender<Event>,
    ) -> io::Result<Self> {
        let (run, lock) = RunFolder::create(turn, name, folder)?;
        let started = (|| {
            let log = run.log()?;
            let disk = UnlockedDisk::default();
            let filesystem = DiskFs {
                disk: Arc::clone(&disk),
                log: log.clone(),
                size,
                uid,
                gid: fs::metadata(run.nfs()).map(|nfs| {
                    use std::os::unix::fs::MetadataExt;
                    nfs.gid()
                })?,
            };
            let mut config = Config::default();
            // `DiskFs` decides: it lets in the services of macOS that attach the image, which fuser would not.
            config.acl = SessionACL::All;
            config.mount_options = vec![
                MountOption::FSName("vvault".into()),
                // `diskutil image attach` leaves writes in the cache of the NFS client. They would be lost with this
                // process.
                MountOption::Sync,
                // What the disk shows changes while the vault is opened, so nothing may come from a cache of the client.
                MountOption::CUSTOM("actimeo=0".into()),
                MountOption::CUSTOM("readahead=0".into()),
            ];
            let mut session = fuser::Session::new(filesystem, run.nfs(), &config)?;
            let unmounter = session.unmount_callable();
            let session = session.spawn()?;
            let session = thread::spawn(move || {
                let ended = session.join();
                // Nobody listens once the vault closes by itself.
                let _ = events.send(Event::ServerEnded);
                ended
            });
            Ok((log, disk, unmounter, session))
        })();
        let (log, disk, unmounter, session) = match started {
            Ok(started) => started,
            Err(e) => {
                run.remove()?;
                return Err(e);
            }
        };
        let served = Self {
            run,
            log,
            disk,
            unmounter,
            session,
            _lock: lock,
        };
        if let Err(e) = served.run.note_socket() {
            served.stop(None)?;
            return Err(e);
        }
        Ok(served)
    }

    /// Unlocks the vault and mounts its volume. True if its first header is damaged.
    fn open_volume(
        &self,
        request: &OnRequest,
        file: File,
        input: &mut File,
        folder: &std::path::Path,
        uid: u32,
        events: Sender<Event>,
    ) -> Result<(AttachedDisk, MountGuard, bool), Error> {
        let mut password = Zeroizing::new(vec![0; request.password_bytes]);
        input.read_exact(&mut password)?;
        let mut encrypted = vault::unlock(file, &password)?;
        drop(password);
        let damaged = encrypted.primary_header_damaged();
        let never_formatted = encrypted.is_new()?;
        let disk = DiskFile::new(GuardedDisk::new(encrypted, never_formatted)?);
        let disk = self.disk.get_or_init(|| Mutex::new(disk));

        let image = self.run.image();
        let image = text(&image)?;
        let guard = MountGuard::start(image, &self.log, self.on_news(events))?;
        let opening = Opening {
            image,
            folder: text(folder)?,
            label: label(&request.name),
            uid,
            served: disk,
            log: &self.log,
        };
        let (attached, guard) = opening.run(guard)?;
        Ok((attached, guard, damaged))
    }

    fn on_news(&self, events: Sender<Event>) -> impl Fn(News) + Send + 'static {
        let (served, run) = (Arc::clone(&self.disk), self.run.clone());
        move |news| {
            let Some(disk) = served.get() else {
                return;
            };
            match news {
                News::Here => return lock(disk).device().confirm(),
                News::Gone if run.is_closing() => {
                    lock(disk).device().closing(LAST_WRITES_OF_OFF);
                }
                // Another account may have forced the unmount and have the disk erased next. What its owner was writing just
                // then is lost, as with a disk that is pulled out.
                News::Gone | News::Ended | News::Elsewhere => lock(disk).device().take_away(),
            }
            // Nobody listens once the vault closes.
            let _ = events.send(Event::VolumeGone);
        }
    }

    /// Unmounts, saves, forgets the keys and removes the run folder, by which `off` knows that all is done. Goes through
    /// all of it whatever fails, and returns the first error.
    ///
    /// With the file of a vault that was on, and whether something else than `off` took its volume away, leaves a note
    /// if the owner has to know about it.
    fn stop(self, was_on: Option<(ServedFile, bool)>) -> io::Result<()> {
        let nfs = self.run.nfs();
        let unmounter = Mutex::new(self.unmounter);
        let is_mounted = || io::Result::Ok(MountTable::read()?.source_at(&nfs).is_some());
        // By this process, while the session still answers: an `umount` from outside can wait for minutes, as the session
        // ends once the mount is not listed. The image may stay open for a moment after the disk is gone.
        let unmounted = retry(|| {
            let mut unmounter = unmounter
                .lock()
                .map_err(|e| io::Error::other(e.to_string()))?;
            match unmounter.unmount() {
                Err(e) if is_mounted()? => Err(e),
                _ => Ok(()),
            }
        })
        .or_else(|e| {
            self.log.line(format_args!("unmounting by force: {e}"));
            // Every write was flushed to this process, so force loses nothing.
            run(UMOUNT, &["-f", text(&nfs)?]).map(drop)
        });
        let deadline = SystemTime::now() + RETRY_FOR;
        while !self.session.is_finished() && SystemTime::now() < deadline {
            thread::sleep(LOOK_AGAIN);
        }
        let flushed = match self.disk.get() {
            Some(disk) => lock(disk).flush(),
            None => Ok(()),
        };
        // With the last reference go the keys. A session that hangs keeps one until this process ends, which is next.
        drop(self.disk);
        let noted = was_on.map_or(Ok(()), |(file, taken_away)| {
            leave_note(&self.run, &file, taken_away)
        });
        unmounted
            .and(flushed)
            .and(noted)
            .and(retry(|| self.run.remove()))
    }
}

/// Before the run folder goes, as `off` waits for that and then looks for the note.
fn leave_note(run: &RunFolder, file: &ServedFile, taken_away: bool) -> io::Result<()> {
    run.set(Mark::Saving)?;
    let lost = file.keep(
        &run.vault,
        &default_folder().map_err(|e| io::Error::other(e.message))?,
    );
    let mut notes = Vec::new();
    if taken_away {
        notes.push(
            "something else than Vault took its volume away, such as a forced unmount, a logout or another account; \
             what programs had not saved then is lost"
                .to_owned(),
        );
    }
    notes.extend(lost);
    if notes.is_empty() {
        return Ok(());
    }
    closing_note::leave(&run_folder::all()?, &run.vault, &notes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_only_the_line_and_leaves_the_password() {
        let mut input: &[u8] = b"{\"a\": 1}\npass\nword";
        assert_eq!(read_line(&mut input).unwrap(), "{\"a\": 1}");
        assert_eq!(input, b"pass\nword");
        assert!(read_line(&mut &b"no end"[..]).is_err());
        assert!(read_line(&mut &vec![b'x'; LONGEST_REQUEST + 1][..]).is_err());
    }
}
