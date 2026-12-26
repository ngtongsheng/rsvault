//! Every registered vault and what the service says about it.

use std::fs;
use std::path::PathBuf;

use super::on_vaults;
use crate::Error;
use crate::registry::Registry;
use crate::vault;
use crate::windows::mount::AccessPath;

#[derive(Debug)]
pub enum State {
    On {
        free_bytes: Option<u64>,
    },
    Off,
    /// The service could not be asked.
    Unknown(Error),
}

#[derive(Debug)]
pub struct VaultStatus {
    pub name: String,
    pub file: PathBuf,
    pub file_missing: bool,
    /// Usable bytes; `None` when the file is missing, unreadable or too short to be a vault.
    pub size_bytes: Option<u64>,
    /// The drive letter the vault appears as; `None` when it appears as a folder.
    pub drive: Option<char>,
    /// Where the vault appears when on: its folder or drive letter, ending in a backslash.
    pub access_path: String,
    pub state: State,
}

pub fn status() -> Result<Vec<VaultStatus>, Error> {
    let registry = Registry::load()?;
    if registry.vaults.is_empty() {
        return Ok(Vec::new());
    }
    let on = on_vaults();
    let vaults = registry
        .vaults
        .into_iter()
        .map(|entry| {
            let state = match &on {
                Err(error) => State::Unknown(error.clone()),
                Ok(on) => {
                    on.iter()
                        .find(|vault| vault.name == entry.name)
                        .map_or(State::Off, |vault| State::On {
                            free_bytes: vault.free_bytes,
                        })
                }
            };
            VaultStatus {
                file_missing: !entry.file.exists(),
                size_bytes: fs::metadata(&entry.file)
                    .ok()
                    .and_then(|file| vault::usable_bytes(file.len())),
                drive: entry.drive,
                access_path: AccessPath::of(&entry).display(),
                name: entry.name,
                file: entry.file,
                state,
            }
        })
        .collect();
    Ok(vaults)
}
