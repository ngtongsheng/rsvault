//! Vault operations: status, create, on, off and delete. Nothing here prints, prompts or exits, and passwords
//! arrive as `Zeroizing<String>`. Where a front end asks for the password between the checks and the work, the
//! operation is split into steps that can only run in order.

mod create;
mod delete;
mod size;
mod status;
mod switch;

use std::io;
use std::path::PathBuf;

pub use create::{
    CreatePlan, CreateResult, MAX_NEW_PASSWORD, NewVault, check_create, check_new_password,
};
pub use delete::{DeleteResult, PendingDelete, VerifiedDelete, begin_delete};
pub use size::{MIN_SIZE, parse_size};
pub use status::{State, VaultStatus, status};
pub use switch::{OffResult, OnPlan, OnResult, check_on, off, on_vault_names, open_folder};

use crate::Error;
use crate::registry::{self, Registry, VaultEntry};
use crate::windows::ipc::{self, OnVault, Request, Response};

/// `%USERPROFILE%\vvault`: default folder for vault files and mount folders.
pub fn default_folder() -> Result<PathBuf, Error> {
    let home = std::env::var_os("USERPROFILE")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "USERPROFILE is not set"))?;
    Ok(PathBuf::from(home).join("vvault"))
}

pub fn validate_name(name: &str) -> Result<(), Error> {
    Ok(registry::validate_name(name)?)
}

/// Every registered vault of the current user.
pub fn vaults() -> Result<Vec<VaultEntry>, Error> {
    Ok(Registry::load()?.vaults)
}

/// The registered vault `name`.
pub fn vault(name: &str) -> Result<VaultEntry, Error> {
    Ok(Registry::load()?.get(name)?.clone())
}

fn on_vaults() -> Result<Vec<OnVault>, Error> {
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
