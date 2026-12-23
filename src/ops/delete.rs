//! Deleting a vault: turn it off, verify its password, then remove its file, folder and registry entry.

use std::fs::{self, OpenOptions};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{explorer_path, on_vaults, reply_message};
use crate::explorer;
use crate::ipc::{self, Request};
use crate::registry::{Registry, VaultEntry};
use crate::vault;
use crate::{Error, ErrorKind};

/// A vault that has been turned off and waits for its password.
pub struct PendingDelete {
    registry: Registry,
    entry: VaultEntry,
    off_message: Option<String>,
}

/// A vault whose deletion is authorised.
pub struct VerifiedDelete {
    pending: PendingDelete,
    remove_file: bool,
}

#[derive(Serialize)]
pub struct DeleteResult {
    pub name: String,
    #[serde(skip)]
    pub off_message: Option<String>,
}

/// Turns the vault off if it is on. Nothing is deleted yet.
pub fn begin_delete(name: &str) -> Result<PendingDelete, Error> {
    let registry = Registry::load()?;
    let entry = registry.get(name)?.clone();
    let is_on = on_vaults()
        .unwrap_or_default()
        .iter()
        .any(|vault| vault.name == name);
    let mut off_message = None;
    if is_on {
        off_message = Some(reply_message(ipc::request(&Request::Off {
            name: name.to_owned(),
        })?)?);
    }
    Ok(PendingDelete {
        registry,
        entry,
        off_message,
    })
}

impl PendingDelete {
    /// False when the vault file is already gone, so only the folder and the entry are left to remove.
    pub fn needs_password(&self) -> bool {
        self.entry.file.exists()
    }

    /// Checks the password against the vault file. `None` is accepted only when the file is already gone.
    pub fn verify(self, password: Option<Zeroizing<String>>) -> Result<VerifiedDelete, Error> {
        let path = &self.entry.file;
        let remove_file = match password {
            Some(password) => {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|e| Error::other(format!("vault file {}: {e}", path.display())))?;
                vault::unlock(file, password.as_bytes())?;
                true
            }
            None if path.exists() => {
                return Err(Error::new(
                    ErrorKind::InputNeeded,
                    "deleting a vault needs its password",
                ));
            }
            None => false,
        };
        Ok(VerifiedDelete {
            pending: self,
            remove_file,
        })
    }
}

impl VerifiedDelete {
    /// Removes the vault file, its mount folder and its registry entry; `close_explorer` closes windows
    /// showing it first.
    pub fn remove(self, close_explorer: bool) -> Result<DeleteResult, Error> {
        let PendingDelete {
            mut registry,
            entry,
            off_message,
        } = self.pending;
        if self.remove_file {
            fs::remove_file(&entry.file)?;
        }
        if close_explorer {
            explorer::close(&explorer_path(&entry));
        }
        if entry.mount.exists() {
            fs::remove_dir(&entry.mount).map_err(|e| {
                Error::other(format!("mount folder {}: {e}", entry.mount.display()))
            })?;
        }
        registry.remove(&entry.name)?;
        registry.save()?;
        Ok(DeleteResult {
            name: entry.name,
            off_message,
        })
    }
}
