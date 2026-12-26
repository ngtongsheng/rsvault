//! Every registered vault and what the service says about it.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::platform;
use crate::registry::Registry;
use crate::vault::{self, VaultKind};

/// A vault that is on, with the free bytes on its volume if known.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnVault {
    pub name: String,
    pub free_bytes: Option<u64>,
}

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
    /// `None` when the file is missing or its header cannot be read.
    pub kind: Option<VaultKind>,
    /// The drive letter the vault appears as; `None` when it appears as a folder.
    pub drive: Option<char>,
    /// Where the vault appears when on: its folder or drive letter. Ends in a backslash on Windows.
    pub access_path: String,
    pub state: State,
}

pub fn status() -> Result<Vec<VaultStatus>, Error> {
    let registry = Registry::load()?;
    if registry.vaults.is_empty() {
        return Ok(Vec::new());
    }
    let on = platform::on_vaults();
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
                kind: vault::inspect(&entry.file).ok(),
                drive: entry.drive,
                access_path: platform::access_path(&entry),
                name: entry.name,
                file: entry.file,
                state,
            }
        })
        .collect();
    Ok(vaults)
}
