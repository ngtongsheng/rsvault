//! Deleting a vault: verify its password, turn it off, then remove its folder, file and registry entry.

use std::fs::{self, File};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{explorer_path, on_vaults, reply_message};
use crate::registry::{Registry, VaultEntry};
use crate::vault;
use crate::windows::explorer;
use crate::windows::ipc::{self, Request};
use crate::windows::mount;
use crate::{Error, ErrorKind};

/// A vault that waits for its password. It may still be on.
pub struct PendingDelete {
    entry: VaultEntry,
}

/// A vault whose deletion is authorised.
pub struct VerifiedDelete {
    entry: VaultEntry,
    remove_file: bool,
}

#[derive(Serialize)]
pub struct DeleteResult {
    pub name: String,
    #[serde(skip)]
    pub off_message: Option<String>,
}

/// Looks the vault up. Nothing is touched until its password is verified.
pub fn begin_delete(name: &str) -> Result<PendingDelete, Error> {
    Ok(PendingDelete {
        entry: super::vault(name)?,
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
                // Read-only: while the vault is on, the service lets others read its file, not write it.
                let file = File::open(path)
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
            entry: self.entry,
            remove_file,
        })
    }
}

impl VerifiedDelete {
    /// Turns the vault off if it is on, then removes its mount folder, vault file and registry entry;
    /// `close_explorer` closes windows showing it first. A mount folder with files in it stops the delete
    /// before anything is removed.
    pub fn remove(self, close_explorer: bool) -> Result<DeleteResult, Error> {
        let entry = self.entry;
        // If the service cannot be asked, Windows itself refuses to delete a file that is being served.
        let is_on = on_vaults()
            .unwrap_or_default()
            .iter()
            .any(|vault| vault.name == entry.name);
        let mut off_message = None;
        if is_on {
            off_message = Some(reply_message(ipc::request(&Request::Off {
                name: entry.name.clone(),
            })?)?);
        }
        if close_explorer {
            explorer::close(&explorer_path(&entry));
        }
        // Only now: while the vault is on, the mount folder shows the vault's own files.
        mount::check_absent_or_empty_folder(&entry.mount)?;
        if entry.mount.exists() {
            fs::remove_dir(&entry.mount).map_err(|e| {
                Error::other(format!("mount folder {}: {e}", entry.mount.display()))
            })?;
        }
        if self.remove_file {
            fs::remove_file(&entry.file)?;
        }
        // Loaded only now, so a vault created while the password was checked keeps its entry.
        let mut registry = Registry::load()?;
        registry.remove(&entry.name)?;
        registry.save()?;
        Ok(DeleteResult {
            name: entry.name,
            off_message,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;
    use crate::vault::{Fill, KdfParams};

    /// The share mode the service holds the file of an on vault with.
    const FILE_SHARE_READ: u32 = 0x0000_0001;

    #[test]
    fn verify_checks_the_password_of_a_file_the_service_holds() {
        let path =
            std::env::temp_dir().join(format!("vvault-test-{}-delete.rsv", std::process::id()));
        let _ = fs::remove_file(&path);
        let kdf = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        vault::create(&path, b"dummy-pass", 64, kdf, Fill::Sparse).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let verify = |password: &str| {
            let pending = PendingDelete {
                entry: VaultEntry {
                    name: "t1".into(),
                    file: path.clone(),
                    mount: path.with_extension(""),
                    drive: None,
                },
            };
            pending
                .verify(Some(Zeroizing::new(password.to_owned())))
                .map(drop)
        };

        let right = verify("dummy-pass");
        let wrong = verify("wrong-pass");
        drop(held);
        fs::remove_file(&path).unwrap();

        right.unwrap();
        assert_eq!(wrong.unwrap_err().kind, ErrorKind::WrongPassword);
    }
}
