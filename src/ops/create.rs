//! Creating a vault: the checks that need no password, then the vault file and its registry entry.

use std::fs;
use std::path::PathBuf;

use serde::Serialize;
use zeroize::Zeroizing;

use super::default_folder;
use crate::block::BLOCK_SIZE;
use crate::mount;
use crate::registry::{Registry, VaultEntry};
use crate::vault::{self, Fill, KdfParams};
use crate::{Error, ErrorKind};

/// The vault to create. `file` and `mount` default to `<name>.rsv` and `<name>` in [`default_folder`].
pub struct NewVault {
    pub name: String,
    /// Usable bytes.
    pub size: u64,
    pub file: Option<PathBuf>,
    pub mount: Option<PathBuf>,
    pub drive: Option<char>,
}

/// A new vault that passed every check that needs no password.
pub struct CreatePlan {
    entry: VaultEntry,
    size: u64,
    registry: Registry,
}

#[derive(Serialize)]
pub struct CreateResult {
    pub name: String,
    pub file: String,
    pub mount: String,
    pub drive: Option<char>,
    pub size_bytes: u64,
}

pub fn check_create(new: NewVault) -> Result<CreatePlan, Error> {
    let NewVault {
        name,
        size,
        file,
        mount,
        drive,
    } = new;
    let folder = default_folder()?;
    let file = file.unwrap_or_else(|| folder.join(format!("{name}.rsv")));
    let mount = mount.unwrap_or_else(|| folder.join(&name));
    let entry = VaultEntry {
        file: std::path::absolute(file)?,
        mount: std::path::absolute(mount)?,
        name,
        drive,
    };
    let mut registry = Registry::load()?;
    registry.add(entry.clone())?;
    if entry.file.exists() {
        return Err(Error::new(
            ErrorKind::Conflict,
            format!("{} already exists", entry.file.display()),
        ));
    }
    mount::check_absent_or_empty_folder(&entry.mount)?;
    Ok(CreatePlan {
        entry,
        size,
        registry,
    })
}

impl CreatePlan {
    /// Creates the folder of the vault file. [`CreatePlan::create`] does this too; call it first to see a path
    /// error before announcing a long fill.
    pub fn create_parent_folder(&self) -> Result<(), Error> {
        if let Some(parent) = self.entry.file.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(())
    }

    /// Writes the vault file and registers it. `Fill::Random` takes as long as writing the whole vault.
    pub fn create(self, password: Zeroizing<String>, fill: Fill) -> Result<CreateResult, Error> {
        if password.is_empty() {
            return Err(Error::new(
                ErrorKind::InputNeeded,
                "password must not be empty",
            ));
        }
        self.create_parent_folder()?;
        let Self {
            entry,
            size,
            registry,
        } = self;
        vault::create(
            &entry.file,
            password.as_bytes(),
            size / BLOCK_SIZE as u64,
            KdfParams::default(),
            fill,
        )?;
        if let Err(e) = registry.save() {
            fs::remove_file(&entry.file)?;
            return Err(e.into());
        }
        Ok(CreateResult {
            name: entry.name,
            file: entry.file.display().to_string(),
            mount: entry.mount.display().to_string(),
            drive: entry.drive,
            size_bytes: size,
        })
    }
}
