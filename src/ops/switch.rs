//! Turning a vault on and off.

use std::fs;

use serde::Serialize;
use zeroize::Zeroizing;

use super::WARNING_MARK;
use crate::Error;
use crate::platform;
use crate::registry::{Registry, VaultEntry};

/// A registered vault that passed every check that needs no password.
pub struct OnPlan {
    entry: VaultEntry,
}

#[derive(Serialize)]
pub struct OnResult {
    pub name: String,
    pub path: String,
    #[serde(skip)]
    pub message: String,
    /// The part of `message` after the warning mark, for the window to show on its own.
    #[serde(skip)]
    pub warning: Option<String>,
}

impl OnResult {
    fn new(name: String, path: String, message: String) -> Self {
        let warning = message
            .split_once(WARNING_MARK)
            .map(|(_, warning)| warning.to_owned());
        Self {
            name,
            path,
            message,
            warning,
        }
    }
}

#[derive(Serialize)]
pub struct OffResult {
    pub name: String,
    #[serde(skip)]
    pub message: String,
}

pub fn check_on(name: &str) -> Result<OnPlan, Error> {
    let entry = super::vault(name)?;
    super::check_opens_here(&entry)?;
    platform::check_on(&entry)?;
    Ok(OnPlan { entry })
}

impl OnPlan {
    /// Unlocks and mounts the vault; `open_window` then shows it in the file manager.
    ///
    /// The outer error means the service could not be asked. The inner one is what came after it answered,
    /// such as a wrong password, so a progress display can tell the two apart.
    pub fn turn_on(
        self,
        password: Zeroizing<String>,
        open_window: bool,
    ) -> Result<Result<OnResult, Error>, Error> {
        let reply = platform::turn_on(&self.entry, password)?;
        Ok(reply.and_then(|message| {
            if open_window {
                platform::open_file_manager(&self.entry)?;
            }
            let path = platform::access_path(&self.entry);
            Ok(OnResult::new(self.entry.name, path, message))
        }))
    }
}

/// Unmounts a vault and removes its empty mount folder; `close_windows` closes the file manager's windows
/// showing it.
pub fn off(name: &str, close_windows: bool) -> Result<OffResult, Error> {
    let registry = Registry::load()?;
    let entry = registry.get(name)?.clone();
    let message = platform::turn_off(&entry)?;
    if close_windows {
        platform::close_file_manager(&entry);
    }
    if entry.drive.is_none() && entry.mount.exists() {
        let _ = fs::remove_dir(&entry.mount);
    }
    Ok(OffResult {
        name: entry.name,
        message,
    })
}

/// Shows an on vault's folder or drive in the file manager.
pub fn open_folder(name: &str) -> Result<(), Error> {
    Ok(platform::open_file_manager(&super::vault(name)?)?)
}

/// Names of the vaults that are on.
pub fn on_vault_names() -> Result<Vec<String>, Error> {
    Ok(platform::on_vaults()?
        .into_iter()
        .map(|vault| vault.name)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(message: &str) -> OnResult {
        OnResult::new("a".into(), r"C:\Temp\a".into(), message.into())
    }

    #[test]
    fn a_warning_in_the_reply_is_split_off_and_the_message_stays_whole() {
        let message = format!("a is on at C:\\Temp\\a{}damaged header", WARNING_MARK);
        let on = result(&message);
        assert_eq!(on.warning.as_deref(), Some("damaged header"));
        assert_eq!(on.message, message);
        assert_eq!(result(r"a is on at C:\Temp\a").warning, None);
    }

    #[test]
    fn json_has_only_name_and_path() {
        let on = result(&format!("on{}damaged", WARNING_MARK));
        assert_eq!(
            serde_json::to_value(&on).expect("serialises"),
            serde_json::json!({"name": "a", "path": r"C:\Temp\a"})
        );
    }
}
