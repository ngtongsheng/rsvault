//! Creating a vault: the checks that need no password, then the vault file and its registry entry.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use super::default_folder;
use crate::block::BLOCK_SIZE;
use crate::mount_folder;
use crate::platform;
use crate::registry::{Registry, VaultEntry};
use crate::vault::{self, Fill, KdfParams, VaultKind};
use crate::{Error, ErrorKind};

/// The longest password of a new vault, in bytes. JSON escapes a byte to at most six, so even the worst one leaves
/// room in the 64 KiB pipe message that turns a vault on. Older vaults may have longer ones, so `on` has no such limit.
pub const MAX_NEW_PASSWORD: usize = 8 << 10;

/// The smallest shared vault, in usable bytes. A Mac cannot push old blocks out of its cache on a much smaller disk,
/// and then the vault does not turn on there.
pub const MIN_SHARED_SIZE: u64 = 32 << 20;
/// The largest one: its partition table counts sectors in 32 bits.
pub const MAX_SHARED_SIZE: u64 = (2 << 40) - BLOCK_SIZE as u64;

fn check_size(kind: VaultKind, size: u64) -> Result<(), Error> {
    if kind == VaultKind::Shared && size < MIN_SHARED_SIZE {
        return Err(Error::new(
            ErrorKind::Other,
            "a vault that opens on Windows and Mac has to be at least 32 MiB",
        ));
    }
    if kind == VaultKind::Shared && size > MAX_SHARED_SIZE {
        return Err(Error::other(
            "a vault that opens on Windows and Mac has to be smaller than 2 TiB",
        ));
    }
    Ok(())
}

/// Whether `password` can be that of a new vault.
pub fn check_new_password(password: &str) -> Result<(), Error> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorKind::InputNeeded,
            "password must not be empty",
        ));
    }
    if password.len() > MAX_NEW_PASSWORD {
        return Err(Error::new(
            ErrorKind::Other,
            format!("password is longer than {MAX_NEW_PASSWORD} bytes"),
        ));
    }
    Ok(())
}

/// The vault to create. `file` and `mount` default to `<name>.rsv` and `<name>` in [`default_folder`].
pub struct NewVault {
    pub name: String,
    /// Usable bytes.
    pub size: u64,
    pub file: Option<PathBuf>,
    pub mount: Option<PathBuf>,
    pub drive: Option<char>,
    /// Also opens on the other system. On a Mac every new vault does.
    pub shared: bool,
}

/// A new vault that passed every check that needs no password.
pub struct CreatePlan {
    entry: VaultEntry,
    size: u64,
    kind: VaultKind,
    registry_dir: PathBuf,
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
        shared,
    } = new;
    let kind = if shared {
        VaultKind::Shared
    } else {
        VaultKind::NATIVE
    };
    check_size(kind, size)?;
    platform::check_drive(drive)?;
    let folder = default_folder()?;
    let file = file.unwrap_or_else(|| folder.join(format!("{name}.rsv")));
    let mount = mount.unwrap_or_else(|| folder.join(&name));
    let entry = VaultEntry {
        file: std::path::absolute(file)?,
        mount: std::path::absolute(mount)?,
        name,
        drive,
    };
    let registry_dir = platform::app_dir()?;
    Registry::load_from(&registry_dir)?.add(entry.clone())?;
    if entry.file.exists() {
        return Err(Error::new(
            ErrorKind::Conflict,
            format!("{} already exists", entry.file.display()),
        ));
    }
    mount_folder::check_absent_or_empty_folder(&entry.mount)?;
    platform::check_mount_folder(&entry.mount)?;
    Ok(CreatePlan {
        entry,
        size,
        kind,
        registry_dir,
    })
}

impl CreatePlan {
    /// Creates the folder of the vault file. [`CreatePlan::create`] does this too; call it first to see a path
    /// error before announcing a long fill.
    pub fn create_parent_folder(&self) -> Result<(), Error> {
        if let Some(parent) = self.entry.file.parent() {
            platform::create_folder(parent)?;
        }
        Ok(())
    }

    /// Writes the vault file and registers it. `Fill::Random` takes as long as writing the whole vault.
    pub fn create(self, password: Zeroizing<String>, fill: Fill) -> Result<CreateResult, Error> {
        check_new_password(&password)?;
        self.create_parent_folder()?;
        let Self {
            entry,
            size,
            kind,
            registry_dir,
        } = self;
        vault::create(
            &entry.file,
            password.as_bytes(),
            size / BLOCK_SIZE as u64,
            kind,
            KdfParams::default(),
            fill,
        )?;
        if let Err(e) = register(&registry_dir, entry.clone()) {
            fs::remove_file(&entry.file)?;
            return Err(e);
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

/// Reads the registry again: filling takes long, and other vaults may have come or gone meanwhile.
fn register(registry_dir: &Path, entry: VaultEntry) -> Result<(), Error> {
    let mut registry = Registry::load_from(registry_dir)?;
    registry.add(entry)?;
    Ok(registry.save()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_vault_has_32_mib_to_2_tib() {
        assert!(check_size(VaultKind::Shared, 2 << 40).is_err());
        check_size(VaultKind::Ntfs, 2 << 40).unwrap();
        check_size(VaultKind::Shared, 32 << 20).unwrap();
        assert!(check_size(VaultKind::Shared, (32 << 20) - 512).is_err());
        check_size(VaultKind::Ntfs, 8 << 20).unwrap();
    }

    #[test]
    fn keeps_what_changed_in_the_registry_while_the_file_was_written() {
        let dir = std::env::temp_dir().join(format!("vvault-create-{}", std::process::id()));
        let entry = |name: &str| VaultEntry {
            name: name.to_owned(),
            file: dir.join(format!("{name}.rsv")),
            mount: dir.join(name),
            drive: None,
        };
        fs::create_dir_all(&dir).unwrap();
        let plan = CreatePlan {
            entry: entry("new"),
            size: 8 << 20,
            kind: VaultKind::NATIVE,
            registry_dir: dir.clone(),
        };
        register(&dir, entry("meanwhile")).unwrap();

        plan.create(Zeroizing::new("dummy".to_owned()), Fill::Sparse)
            .unwrap();

        let registry = Registry::load_from(&dir).unwrap();
        let names: Vec<&str> = registry.vaults.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["meanwhile", "new"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
