//! Adding a vault file that is already there, such as one made on another computer, to the list. Only its header is
//! read, so no password is asked.

use std::fs;
use std::path::Path;

use serde::Serialize;

use super::default_folder;
use crate::mount_folder;
use crate::platform;
use crate::registry::{self, Registry, VaultEntry};
use crate::vault::{self, VaultError, VaultKind};
use crate::{Error, ErrorKind};

#[derive(Serialize)]
pub struct AddResult {
    pub name: String,
    pub file: String,
    pub mount: String,
    pub kind: VaultKind,
    pub size_bytes: u64,
}

/// Registers `file` as `name`, or as its own name without the extension. It appears in a folder of that name in
/// [`default_folder`].
pub fn add(file: &Path, name: Option<String>) -> Result<AddResult, Error> {
    let file = std::path::absolute(file)?;
    if !file.exists() {
        return Err(Error::new(
            ErrorKind::NotFound,
            format!("vault file {} does not exist", file.display()),
        ));
    }
    let kind = vault::inspect(&file).map_err(|e| refused(&file, &e))?;
    if !kind.opens_here() {
        return Err(Error::other(format!(
            "{} opens only on Windows; it was not added",
            file.display()
        )));
    }
    let name = match name {
        Some(name) => name,
        None => name_of(&file)?,
    };
    let mount = default_folder()?.join(&name);
    let entry = VaultEntry {
        name,
        file,
        mount,
        drive: None,
    };
    let mut registry = Registry::load_from(&platform::app_dir()?)?;
    registry.add(entry.clone())?;
    mount_folder::check_absent_or_empty_folder(&entry.mount)?;
    platform::check_mount_folder(&entry.mount)?;
    let size_bytes = vault::usable_bytes(fs::metadata(&entry.file)?.len())
        .ok_or_else(|| refused(&entry.file, &VaultError::NotAVault))?;
    registry.save()?;
    Ok(AddResult {
        name: entry.name,
        file: entry.file.display().to_string(),
        mount: entry.mount.display().to_string(),
        kind,
        size_bytes,
    })
}

fn refused(file: &Path, why: &VaultError) -> Error {
    Error::other(format!("{}: {why}", file.display()))
}

/// The file's name without its extension, when a vault can have it.
fn name_of(file: &Path) -> Result<String, Error> {
    let stem = file
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    registry::validate_name(&stem).map_err(|e| {
        Error::other(format!(
            "{e}; rename the file, or give a name with --name on the command line"
        ))
    })?;
    Ok(stem)
}
