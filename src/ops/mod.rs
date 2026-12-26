//! Vault operations: status, create, on, off and delete. Nothing here prints, prompts or exits, and passwords
//! arrive as `Zeroizing<String>`. Where a front end asks for the password between the checks and the work, the
//! operation is split into steps that can only run in order.

mod add;
mod create;
mod delete;
mod size;
mod status;
mod switch;

use std::path::PathBuf;

pub use add::{AddResult, add};
pub use create::{
    CreatePlan, CreateResult, MAX_NEW_PASSWORD, MAX_SHARED_SIZE, MIN_SHARED_SIZE, NewVault,
    check_create, check_new_password,
};
pub use delete::{DeleteResult, PendingDelete, VerifiedDelete, begin_delete};
pub use size::{MIN_SIZE, parse_size};
pub(crate) use status::OnVault;
pub use status::{State, VaultStatus, status};
pub use switch::{OffResult, OnPlan, OnResult, check_on, off, on_vault_names, open_folder};

use crate::Error;
use crate::platform;
use crate::registry::{self, Registry, VaultEntry};
use crate::vault::inspect;

/// Separates a warning from the rest of an `on` reply.
pub(crate) const WARNING_MARK: &str = "\nwarning: ";

/// `%USERPROFILE%\vvault`, on a Mac `~/vvault`: default folder for vault files and mount folders.
pub fn default_folder() -> Result<PathBuf, Error> {
    Ok(platform::home_dir()?.join("vvault"))
}

/// Refuses a vault that this system cannot open, before anyone is asked for its password. A file that cannot be
/// read is left to what comes next, which says more about it.
fn check_opens_here(entry: &VaultEntry) -> Result<(), Error> {
    match inspect(&entry.file) {
        Ok(kind) if !kind.opens_here() => Err(Error::other(format!(
            "{} opens only on Windows; turn it on, or delete it, there",
            entry.name
        ))),
        _ => Ok(()),
    }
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
