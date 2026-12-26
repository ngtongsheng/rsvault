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

/// Whether `entry` can turn on: macOS is new enough and the mount folder is empty and closed to others.
pub fn check_on(entry: &VaultEntry) -> Result<(), Error> {
    system::check()?;
    server_client::make_folder(entry)
}

pub fn turn_on(
    entry: &VaultEntry,
    password: Zeroizing<String>,
) -> Result<Result<String, Error>, Error> {
    server_client::turn_on(entry, password)
}

pub fn turn_off(entry: &VaultEntry) -> Result<String, Error> {
    server_client::turn_off(&entry.name)
}

/// Takes away what a killed process, a logout or a restart left of a vault that is off.
pub fn clean_up(entry: &VaultEntry) -> Result<(), Error> {
    server_client::clean_up(&entry.name).map(drop)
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
