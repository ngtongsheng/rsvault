//! Turning a vault on and off: the client side of the service requests.

use std::fs;

use serde::Serialize;
use zeroize::Zeroizing;

use super::{explorer_path, on_vaults, reply_message};
use crate::registry::{self, Registry, VaultEntry};
use crate::windows::explorer;
use crate::windows::ipc::{self, Request};
use crate::windows::mount::{self, AccessPath};
use crate::windows::service;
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
    /// The part of `message` after the service's warning mark, for the window to show on its own.
    #[serde(skip)]
    pub warning: Option<String>,
}

impl OnResult {
    fn new(name: String, path: String, message: String) -> Self {
        let warning = message
            .split_once(service::WARNING_MARK)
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
    if service::service_pid()?.is_none() {
        return Err(Error::new(
            ErrorKind::ServiceUnavailable,
            "the vvault service is not running; install vvault with the MSI installer",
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
            let path = AccessPath::of(&self.entry).display();
            Ok(OnResult::new(self.entry.name, path, message))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn result(message: &str) -> OnResult {
        OnResult::new("a".into(), r"C:\Temp\a".into(), message.into())
    }

    #[test]
    fn a_warning_in_the_reply_is_split_off_and_the_message_stays_whole() {
        let message = format!(
            "a is on at C:\\Temp\\a{}damaged header",
            service::WARNING_MARK
        );
        let on = result(&message);
        assert_eq!(on.warning.as_deref(), Some("damaged header"));
        assert_eq!(on.message, message);
        assert_eq!(result(r"a is on at C:\Temp\a").warning, None);
    }

    #[test]
    fn json_has_only_name_and_path() {
        let on = result(&format!("on{}damaged", service::WARNING_MARK));
        assert_eq!(
            serde_json::to_value(&on).expect("serialises"),
            serde_json::json!({"name": "a", "path": r"C:\Temp\a"})
        );
    }
}
