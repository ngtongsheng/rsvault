//! What `ops` and the vault list need from the system, on a Mac. `windows/platform.rs` has the same functions.
//! Vaults cannot be turned on here yet, so none is ever on.

use std::io;
use std::path::PathBuf;
use std::process::Command;

use zeroize::Zeroizing;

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

fn not_available() -> Error {
    Error::other("turning a vault on is not available yet on a Mac")
}

pub fn check_on(_entry: &VaultEntry) -> Result<(), Error> {
    Err(not_available())
}

pub fn turn_on(
    _entry: &VaultEntry,
    _password: Zeroizing<String>,
) -> Result<Result<String, Error>, Error> {
    Err(not_available())
}

pub fn turn_off(entry: &VaultEntry) -> Result<String, Error> {
    Err(Error::other(format!("{} is not on", entry.name)))
}

pub fn on_vaults() -> Result<Vec<OnVault>, Error> {
    Ok(Vec::new())
}

pub fn open_file_manager(entry: &VaultEntry) -> io::Result<()> {
    Command::new("/usr/bin/open")
        .arg(&entry.mount)
        .spawn()
        .map(|_| ())
}

/// Finder closes the windows of a volume that goes away by itself.
pub fn close_file_manager(_entry: &VaultEntry) {}

/// Only Windows has a service.
pub fn run_service(_group_sid: &str, _user_sid: Option<&str>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "vvault has no service on a Mac",
    ))
}
