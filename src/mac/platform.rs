//! What `ops` and the vault list need from the system, on a Mac. `windows/platform.rs` has the same functions.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use zeroize::Zeroizing;

use super::{private_folder, server_client, system};
use crate::Error;
use crate::ops::OnVault;
use crate::registry::VaultEntry;

/// `$HOME`.
pub fn home_dir() -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))
}

/// `~/Library/Application Support/vvault`: the registry lives here.
pub fn app_dir() -> io::Result<PathBuf> {
    Ok(home_dir()?.join("Library/Application Support/vvault"))
}

/// Where a vault appears when it is on: its folder.
pub fn access_path(entry: &VaultEntry) -> String {
    entry.mount.display().to_string()
}

/// The folder of vault files, closed to other accounts: mount folders are in it too.
pub fn create_folder(path: &Path) -> io::Result<()> {
    private_folder::create(path)
}

/// `create` check: a mount folder must be in a folder that only its owner can open. One that is missing is made so.
pub fn check_mount_folder(mount: &Path) -> Result<(), Error> {
    match mount.parent() {
        Some(parent) if parent.exists() => {
            private_folder::check(parent, private_folder::own_uid(&home_dir()?)?)
        }
        _ => Ok(()),
    }
}

/// Whether `entry` can turn on: macOS is new enough, the mount folder is empty and closed to others, and so is the
/// program that gets the password.
pub fn check_on(entry: &VaultEntry) -> Result<(), Error> {
    system::check()?;
    server_client::program()?;
    server_client::make_folder(entry)
}

pub fn turn_on(
    entry: &VaultEntry,
    password: Zeroizing<String>,
) -> Result<Result<String, Error>, Error> {
    let reply = server_client::turn_on(entry, password)?;
    Ok(reply.map_err(|error| explain(&entry.name, error)))
}

/// An opening that another account disturbs can end with no more than the system's text for an input/output error.
fn explain(name: &str, error: Error) -> Error {
    if !error.message.contains("(os error 5)") {
        return error;
    }
    Error::new(
        error.kind,
        format!(
            "{name} did not turn on: macOS could not read or write its disk. Another account on this Mac may be \
             getting in the way, or the disk with the vault file is failing. Try again. ({})",
            error.message
        ),
    )
}

/// `create` check: there are no drive letters here.
pub fn check_drive(drive: Option<char>) -> Result<(), Error> {
    match drive {
        Some(_) => Err(Error::other(
            "a Mac has no drive letters; leave out --drive",
        )),
        None => Ok(()),
    }
}

pub fn turn_off(entry: &VaultEntry) -> Result<String, Error> {
    server_client::turn_off(&entry.name)
}

/// Takes away what a killed process, a logout or a restart left of a vault that is off.
pub fn clean_up(entry: &VaultEntry) -> Result<(), Error> {
    server_client::clean_up(&entry.name)?;
    server_client::say_note(&entry.name)
}

pub fn on_vaults() -> Result<Vec<OnVault>, Error> {
    server_client::on_vaults()
}

pub fn open_file_manager(entry: &VaultEntry) -> io::Result<()> {
    Command::new("/usr/bin/open")
        .arg(&entry.mount)
        .spawn()
        .map(|_| ())
}

/// The hidden command of the process that serves a vault.
pub use super::server::serve;

/// Finder closes the windows of a volume that goes away by itself.
pub fn close_file_manager(_entry: &VaultEntry) {}

/// Only Windows has a service.
pub fn run_service(_group_sid: &str, _user_sid: Option<&str>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "vvault has no service on a Mac",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_input_output_error_says_what_to_do() {
        let bare = io::Error::from_raw_os_error(5).to_string();
        let told = explain("photos", Error::other(bare.clone())).message;
        assert!(told.starts_with("photos did not turn on"), "{told}");
        assert!(told.contains("Try again") && told.contains(&bare), "{told}");
        let other = Error::other("wrong password");
        assert_eq!(explain("photos", other.clone()), other);
    }
}
