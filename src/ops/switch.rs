//! Turning a vault on and off: the client side of the service requests.

use std::fs;

use serde::Serialize;
use zeroize::Zeroizing;

use super::{explorer_path, on_vaults, reply_message};
use crate::explorer;
use crate::ipc::{self, Request};
use crate::mount::{self, AccessPath};
use crate::registry::{self, Registry, VaultEntry};
use crate::service;
use crate::{Error, ErrorKind};

/// A registered vault ready to turn on: the service runs and the mount folder is empty.
pub struct OnPlan {
    entry: VaultEntry,
}

#[derive(Serialize)]
pub struct OnResult {
    pub name: String,
    pub path: String,
    #[serde(skip)]
    pub message: String,
}

#[derive(Serialize)]
pub struct OffResult {
    pub name: String,
    #[serde(skip)]
    pub message: String,
}

pub fn check_on(name: &str) -> Result<OnPlan, Error> {
    let entry = super::vault(name)?;
    if service::service_pid()?.is_none() {
        return Err(Error::new(
            ErrorKind::ServiceUnavailable,
            "the rsvault service is not running; install rsvault with the MSI installer",
        ));
    }
    if entry.drive.is_none() {
        // Created here, as the user, so the folder is the user's; the service only checks it.
        mount::ensure_empty_folder(&entry.mount)?;
    }
    Ok(OnPlan { entry })
}

impl OnPlan {
    /// Asks the service to unlock and mount the vault; `open_explorer` then shows it.
    ///
    /// The outer error means the service could not be asked. The inner one is what came after it answered,
    /// such as a wrong password, so a progress display can tell the two apart.
    pub fn turn_on(
        self,
        password: Zeroizing<String>,
        open_explorer: bool,
    ) -> Result<Result<OnResult, Error>, Error> {
        let name = self.entry.name.clone();
        let request = Request::On {
            name,
            app_dir: registry::app_dir()?,
            password,
        };
        let response = ipc::request(&request)?;
        Ok(reply_message(response).and_then(|message| {
            if open_explorer {
                explorer::open(&explorer_path(&self.entry))?;
            }
            Ok(OnResult {
                path: AccessPath::of(&self.entry).display(),
                name: self.entry.name,
                message,
            })
        }))
    }
}

/// Unmounts a vault and removes its empty mount folder; `close_explorer` closes windows showing it.
pub fn off(name: &str, close_explorer: bool) -> Result<OffResult, Error> {
    let registry = Registry::load()?;
    let entry = registry.get(name)?.clone();
    let message = reply_message(ipc::request(&Request::Off {
        name: name.to_owned(),
    })?)?;
    if close_explorer {
        explorer::close(&explorer_path(&entry));
    }
    if entry.drive.is_none() && entry.mount.exists() {
        let _ = fs::remove_dir(&entry.mount);
    }
    Ok(OffResult {
        name: entry.name,
        message,
    })
}

/// Shows an on vault's folder or drive in Explorer.
pub fn open_folder(name: &str) -> Result<(), Error> {
    Ok(explorer::open(&explorer_path(&super::vault(name)?))?)
}

/// Names of the vaults that are on.
pub fn on_vault_names() -> Result<Vec<String>, Error> {
    Ok(on_vaults()?.into_iter().map(|vault| vault.name).collect())
}
