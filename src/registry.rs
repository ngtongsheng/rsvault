//! Named vaults: name, vault file, mount folder, optional drive letter. Kept in `%APPDATA%\vvault\vaults.toml`, on a
//! Mac in `~/Library/Application Support/vvault/vaults.toml`.
//! Paths only; no secrets ever go in this file.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::platform;

const MAX_NAME_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEntry {
    pub name: String,
    pub file: PathBuf,
    pub mount: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<char>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default, rename = "vault")]
    pub vaults: Vec<VaultEntry>,
    /// The folder `load_from` read, so `save` writes back to the same place.
    #[serde(skip)]
    dir: Option<PathBuf>,
}

#[derive(Debug)]
pub enum RegistryError {
    Io(io::Error),
    Parse(toml::de::Error),
    Invalid(String),
    NotFound(String),
    Conflict(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "vault registry I/O failed: {e}"),
            Self::Parse(e) => write!(f, "vault registry is not valid TOML: {e}"),
            Self::Invalid(why) => write!(f, "vault registry: {why}"),
            Self::NotFound(why) => write!(f, "vault registry: {why}"),
            Self::Conflict(why) => write!(f, "vault registry: {why}"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<io::Error> for RegistryError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn registry_path(dir: &Path) -> PathBuf {
    dir.join("vaults.toml")
}

/// Lowercase letters, digits and inner hyphens: the name ends up in an iSCSI IQN, a file name and an NTFS label.
pub fn validate_name(name: &str) -> Result<(), RegistryError> {
    let ok = (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(RegistryError::Invalid(format!(
            "vault name {name:?} must be 1-{MAX_NAME_LEN} of a-z, 0-9 and inner '-'"
        )))
    }
}

fn require_absolute(name: &str, what: &str, path: &Path) -> Result<(), RegistryError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(RegistryError::Invalid(format!(
            "vault {name:?}: {what} {} is not an absolute path",
            path.display()
        )))
    }
}

impl Registry {
    /// Loads the current user's registry; a missing file is an empty registry.
    pub fn load() -> Result<Self, RegistryError> {
        Self::load_from(&platform::app_dir()?)
    }

    /// Loads the registry kept in `dir`; the service uses the installing user's app dir.
    pub fn load_from(dir: &Path) -> Result<Self, RegistryError> {
        let registry = match fs::read_to_string(registry_path(dir)) {
            Ok(text) => Self::parse(&text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            dir: Some(dir.to_owned()),
            ..registry
        })
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        let registry: Self = toml::from_str(text).map_err(RegistryError::Parse)?;
        registry.validate()?;
        Ok(registry)
    }

    pub fn validate(&self) -> Result<(), RegistryError> {
        let mut names = HashSet::new();
        let mut files = HashSet::new();
        let mut mounts = HashSet::new();
        for entry in &self.vaults {
            let name = entry.name.as_str();
            validate_name(name)?;
            require_absolute(name, "file", &entry.file)?;
            require_absolute(name, "mount folder", &entry.mount)?;
            if let Some(drive) = entry.drive
                && !drive.is_ascii_uppercase()
            {
                return Err(RegistryError::Invalid(format!(
                    "vault {name:?}: drive {drive:?} is not a letter A-Z"
                )));
            }
            let duplicate = if !names.insert(name.to_owned()) {
                Some("name")
            } else if !files.insert(entry.file.to_string_lossy().to_lowercase()) {
                Some("vault file")
            } else if !mounts.insert(entry.mount.to_string_lossy().to_lowercase()) {
                Some("mount folder")
            } else {
                None
            };
            if let Some(what) = duplicate {
                return Err(RegistryError::Conflict(format!(
                    "vault {name:?}: {what} is already used by another vault"
                )));
            }
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Result<&VaultEntry, RegistryError> {
        self.vaults
            .iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| RegistryError::NotFound(format!("no vault named {name:?}")))
    }

    /// Adds `entry`, leaving the registry unchanged if the result would be invalid.
    pub fn add(&mut self, entry: VaultEntry) -> Result<(), RegistryError> {
        self.vaults.push(entry);
        let checked = self.validate();
        if checked.is_err() {
            self.vaults.pop();
        }
        checked
    }

    /// Removes the named vault and returns its entry.
    pub fn remove(&mut self, name: &str) -> Result<VaultEntry, RegistryError> {
        let index = self
            .vaults
            .iter()
            .position(|entry| entry.name == name)
            .ok_or_else(|| RegistryError::NotFound(format!("no vault named {name:?}")))?;
        Ok(self.vaults.remove(index))
    }

    /// Writes back to the folder it was loaded from, via a temp file so a failed write never leaves a
    /// half-written registry.
    pub fn save(&self) -> Result<(), RegistryError> {
        let dir = self.dir.as_deref().ok_or_else(|| {
            RegistryError::Invalid(
                "registry was not loaded from a folder, so it cannot be saved".into(),
            )
        })?;
        self.validate()?;
        let text = toml::to_string(self)
            .map_err(|e| RegistryError::Invalid(format!("cannot serialise: {e}")))?;
        let path = registry_path(dir);
        fs::create_dir_all(dir)?;
        let temp = path.with_extension("toml.tmp");
        fs::write(&temp, text)?;
        fs::rename(&temp, &path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO_VAULTS: &str = r#"
[[vault]]
name = "spike"
file = 'C:\Temp\spike.rsv'
mount = 'C:\Temp\spike'

[[vault]]
name = "photos-2"
file = 'C:\Temp\photos.rsv'
mount = 'C:\Temp\photos'
drive = "R"
"#;

    /// Test paths are written for Windows. Elsewhere `C:\a` becomes `/a`, so that it is absolute there too.
    #[cfg(windows)]
    fn local(text: &str) -> String {
        text.to_owned()
    }

    #[cfg(not(windows))]
    fn local(text: &str) -> String {
        text.replace("C:", "").replace("c:", "").replace('\\', "/")
    }

    fn entry(name: &str) -> VaultEntry {
        VaultEntry {
            name: name.into(),
            file: local(&format!(r"C:\Temp\{name}.rsv")).into(),
            mount: local(&format!(r"C:\Temp\{name}")).into(),
            drive: None,
        }
    }

    fn invalid(text: &str) -> String {
        match Registry::parse(&local(text)) {
            Err(RegistryError::Invalid(why)) => why,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parses_entries_with_optional_drive() {
        let registry = Registry::parse(&local(TWO_VAULTS)).unwrap();
        assert_eq!(registry.vaults.len(), 2);
        assert_eq!(registry.get("spike").unwrap().drive, None);
        let photos = registry.get("photos-2").unwrap();
        assert_eq!(photos.drive, Some('R'));
        assert_eq!(photos.file, PathBuf::from(local(r"C:\Temp\photos.rsv")));
        assert!(registry.get("missing").is_err());
    }

    #[test]
    fn empty_text_is_an_empty_registry() {
        assert_eq!(Registry::parse("").unwrap(), Registry::default());
    }

    #[test]
    fn round_trips_through_toml() {
        let mut registry = Registry::default();
        registry.add(entry("a")).unwrap();
        registry
            .add(VaultEntry {
                drive: Some('R'),
                ..entry("b")
            })
            .unwrap();
        let text = toml::to_string(&registry).unwrap();
        assert_eq!(Registry::parse(&text).unwrap(), registry);
    }

    #[test]
    fn rejects_bad_names() {
        for name in [
            "",
            "Upper",
            "has space",
            "-lead",
            "trail-",
            "dot.name",
            &"x".repeat(33),
        ] {
            assert!(validate_name(name).is_err(), "{name:?} should be rejected");
        }
        for name in ["a", "spike", "photos-2", &"x".repeat(32)] {
            assert!(validate_name(name).is_ok(), "{name:?} should be accepted");
        }
    }

    #[test]
    fn rejects_relative_paths() {
        let why = invalid("[[vault]]\nname = \"a\"\nfile = 'a.rsv'\nmount = 'C:\\a'\n");
        assert!(why.contains("not an absolute path"), "{why}");
    }

    #[test]
    fn rejects_bad_drive() {
        let why = invalid(
            "[[vault]]\nname = \"a\"\nfile = 'C:\\a.rsv'\nmount = 'C:\\a'\ndrive = \"r\"\n",
        );
        assert!(why.contains("drive"), "{why}");
    }

    #[test]
    fn rejects_duplicates_case_insensitively() {
        let mut registry = Registry::default();
        registry.add(entry("a")).unwrap();
        assert!(registry.add(entry("a")).is_err());
        let same_file = VaultEntry {
            file: local(r"c:\temp\A.RSV").into(),
            ..entry("b")
        };
        assert!(registry.add(same_file).is_err());
        let same_mount = VaultEntry {
            mount: local(r"C:\TEMP\a").into(),
            ..entry("c")
        };
        assert!(registry.add(same_mount).is_err());
        assert_eq!(
            registry.vaults.len(),
            1,
            "failed adds leave the registry unchanged"
        );
    }

    #[test]
    fn save_writes_to_the_folder_it_was_loaded_from() {
        let dir = std::env::temp_dir().join(format!("vvault-test-{}-registry", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut registry = Registry::load_from(&dir).unwrap();
        registry.add(entry("a")).unwrap();
        registry.save().unwrap();
        let reloaded = Registry::load_from(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(reloaded, registry);
    }

    #[test]
    fn a_parsed_registry_cannot_be_saved() {
        assert!(matches!(
            Registry::parse("").unwrap().save(),
            Err(RegistryError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let text =
            "[[vault]]\nname = \"a\"\nfile = 'C:\\a.rsv'\nmount = 'C:\\a'\npassword = \"x\"\n";
        assert!(matches!(
            Registry::parse(&local(text)),
            Err(RegistryError::Parse(_))
        ));
    }
}
