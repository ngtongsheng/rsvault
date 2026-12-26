//! What `ops` and the vault list need from the system, on Windows. `mac/platform.rs` has the same functions.

use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::ops::OnVault;
use crate::registry::VaultEntry;
use crate::windows::explorer;
use crate::windows::ipc::{self, Request, Response};
use crate::windows::mount::{self, AccessPath};
use crate::windows::service;
use crate::{Error, ErrorKind};

pub use crate::windows::service::run as run_service;

fn folder_from_env(variable: &str) -> io::Result<PathBuf> {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{variable} is not set")))
}

/// `%USERPROFILE%`.
pub fn home_dir() -> io::Result<PathBuf> {
    folder_from_env("USERPROFILE")
}

/// `%APPDATA%\vvault`: the registry lives here.
pub fn app_dir() -> io::Result<PathBuf> {
    Ok(folder_from_env("APPDATA")?.join("vvault"))
}

/// Where a vault appears when it is on: its folder or drive letter, ending in a backslash.
pub fn access_path(entry: &VaultEntry) -> String {
    AccessPath::of(entry).display()
}

/// The folder of vault files.
pub fn create_folder(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// `create` check: every letter that parses is one of Windows'; the service refuses one that is in use.
pub fn check_drive(_drive: Option<char>) -> Result<(), Error> {
    Ok(())
}

/// The service closes the volume itself, so a mount folder may be anywhere.
pub fn check_mount_folder(_mount: &Path) -> Result<(), Error> {
    Ok(())
}

/// The service cleans up when it starts.
pub fn clean_up(_entry: &VaultEntry) -> Result<(), Error> {
    Ok(())
}

/// Whether `entry` can turn on: the service runs and the mount folder is empty.
pub fn check_on(entry: &VaultEntry) -> Result<(), Error> {
    if service::service_pid()?.is_none() {
        return Err(Error::new(
            ErrorKind::ServiceUnavailable,
            "the vvault service is not running; install vvault with the MSI installer",
        ));
    }
    if entry.drive.is_none() {
        // Created here, as the user, so the folder is the user's; the service only checks it.
        mount::ensure_empty_folder(&entry.mount)?;
    }
    Ok(())
}

/// Asks the service to unlock and mount the vault, and returns its message.
///
/// The outer error means the service could not be asked, the inner one is its answer.
pub fn turn_on(
    entry: &VaultEntry,
    password: Zeroizing<String>,
) -> Result<Result<String, Error>, Error> {
    let request = Request::On {
        name: entry.name.clone(),
        app_dir: app_dir()?,
        password,
    };
    Ok(reply_message(ipc::request(&request)?))
}

/// Asks the service to turn the vault off, and returns its message.
pub fn turn_off(entry: &VaultEntry) -> Result<String, Error> {
    reply_message(ipc::request(&Request::Off {
        name: entry.name.clone(),
    })?)
}

pub fn on_vaults() -> Result<Vec<OnVault>, Error> {
    match ipc::request(&Request::Status)? {
        Response::Status(on) => Ok(on),
        Response::Failed { kind, message } => Err(Error::new(kind, message)),
        Response::Done(_) => Err(Error::other("unexpected reply from the service")),
    }
}

fn reply_message(response: Response) -> Result<String, Error> {
    match response {
        Response::Done(message) => Ok(message),
        Response::Failed { kind, message } => Err(Error::new(kind, message)),
        Response::Status(_) => Err(Error::other("the service sent a status reply to a command")),
    }
}

/// What Explorer shows for a vault that is on.
fn explorer_path(entry: &VaultEntry) -> PathBuf {
    match entry.drive {
        Some(letter) => PathBuf::from(format!("{letter}:\\")),
        None => entry.mount.clone(),
    }
}

pub fn open_file_manager(entry: &VaultEntry) -> io::Result<()> {
    explorer::open(&explorer_path(entry))
}

pub fn close_file_manager(entry: &VaultEntry) {
    explorer::close(&explorer_path(entry));
}
