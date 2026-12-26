//! Checks of the folder a vault appears at that need nothing from the system the vault is mounted by.

use std::fmt::Display;
use std::fs;
use std::io;
use std::path::Path;

use crate::{Error, ErrorKind};

pub fn folder_error(folder: &Path, e: &impl Display, kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, format!("mount folder {}: {e}", folder.display()))
}

pub fn ensure_empty(folder: &Path) -> Result<(), Error> {
    match fs::read_dir(folder)?.next() {
        None => Ok(()),
        Some(_) => Err(Error::new(
            ErrorKind::Conflict,
            format!("mount folder {} is not empty", folder.display()),
        )),
    }
}

/// `create` check: the mount folder may not exist yet, but if it does it must be an empty folder.
pub fn check_absent_or_empty_folder(folder: &Path) -> Result<(), Error> {
    if !folder.exists() {
        return Ok(());
    }
    let meta = fs::metadata(folder).map_err(|e| folder_error(folder, &e, e.kind()))?;
    if !meta.is_dir() {
        let error = folder_error(folder, &"is not a folder", io::ErrorKind::InvalidInput);
        return Err(Error::new(ErrorKind::Conflict, error.to_string()));
    }
    ensure_empty(folder)
}
