//! What makes Windows put an access list on a volume: the volume is marked as portable, and a setting of the whole PC holds
//! the list for the portable volumes that start. Both are changed only while the volume of a vault restarts. What was there
//! before is kept in a file until it is back, also when the service ends in between.
//!
//! The mark must not stay either: Windows uses the key of a volume again for the next vault. An NTFS volume with the mark
//! would start with Windows' own list for portable volumes, which lets every account read and write the raw volume.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;

use crate::windows::hidden_process;

const STORAGE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Storage";
/// The list, a binary security descriptor.
const LIST: &str = "HotplugSecurityDescriptor";
/// 1 makes Windows check the list for every path on the volume, not only for the volume itself.
const CHECK_PATHS: &str = "HotplugSecureOpen";
/// In the key of the volume. Read when the volume starts.
const MARK: &str = "DeviceCharacteristics";
const PORTABLE: &str = "0x40000";

/// A registry value as `reg.exe` prints and takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    kind: String,
    data: String,
}

impl Value {
    fn new(kind: &str, data: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            data: data.to_owned(),
        }
    }
}

pub trait Settings {
    /// `None` if there is no such value or key.
    fn read(&self, key: &str, name: &str) -> io::Result<Option<Value>>;
    /// `None` removes the value.
    fn write(&self, key: &str, name: &str, value: Option<&Value>) -> io::Result<()>;
}

/// This PC's registry.
pub struct Registry;

fn reg(args: &[&str]) -> io::Result<String> {
    let out = hidden_process::command(hidden_process::REG)?
        .args(args)
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "reg {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// The value `name` in what `reg query <key>` prints: four spaces before each field.
fn parse_value(text: &str, name: &str) -> Option<Value> {
    text.lines().find_map(|line| {
        let mut fields = line.strip_prefix("    ")?.splitn(3, "    ");
        if !fields.next()?.eq_ignore_ascii_case(name) {
            return None;
        }
        Some(Value::new(
            fields.next()?.trim(),
            fields.next().unwrap_or_default().trim(),
        ))
    })
}

/// Whether `text`, from `reg query <parent>`, lists `key`.
fn lists_key(text: &str, key: &str) -> bool {
    let instance = |path: &str| path.rsplit_once('\\').map(|(_, name)| name.to_lowercase());
    text.lines()
        .any(|line| instance(line.trim()) == instance(key))
}

impl Settings for Registry {
    fn read(&self, key: &str, name: &str) -> io::Result<Option<Value>> {
        // The whole key: a query for one value fails in the same way when it is not there and when it cannot be read.
        match reg(&["query", key]) {
            Ok(text) => Ok(parse_value(&text, name)),
            Err(e) => match key.rsplit_once('\\') {
                Some((parent, _)) if !lists_key(&reg(&["query", parent])?, key) => Ok(None),
                _ => Err(e),
            },
        }
    }

    fn write(&self, key: &str, name: &str, value: Option<&Value>) -> io::Result<()> {
        match value {
            Some(Value { kind, data }) => {
                reg(&["add", key, "/v", name, "/t", kind, "/d", data, "/f"])?
            }
            None if self.read(key, name)?.is_none() => return Ok(()),
            None => reg(&["delete", key, "/v", name, "/f"])?,
        };
        Ok(())
    }
}

pub struct NewVolumeList<S> {
    settings: S,
    /// What was set before, while it is not back yet. In a folder only SYSTEM and Administrators can write.
    saved: PathBuf,
}

impl<S: Settings> NewVolumeList<S> {
    pub fn new(settings: S, saved: PathBuf) -> Self {
        Self { settings, saved }
    }

    /// Restarts the volume with the registry key `volume`: marks it, runs `stop`, and runs `start` while every portable
    /// volume that starts gets the list `descriptor` (in hex), for its paths too. Then puts back what was there, whatever
    /// the two return.
    pub fn restart(
        &self,
        volume: &str,
        descriptor: &str,
        stop: impl FnOnce() -> io::Result<()>,
        start: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.put_back()?;
        self.save(&[(volume, MARK), (STORAGE, CHECK_PATHS), (STORAGE, LIST)])?;
        let set = |key, name, kind, data| {
            self.settings
                .write(key, name, Some(&Value::new(kind, data)))
        };
        // The mark while the volume is there: its key can be missing without it.
        let done = set(volume, MARK, "REG_DWORD", PORTABLE)
            .and_then(|()| stop())
            .and_then(|()| set(STORAGE, CHECK_PATHS, "REG_DWORD", "1"))
            .and_then(|()| set(STORAGE, LIST, "REG_BINARY", descriptor))
            .and_then(|()| start());
        let back = self.put_back();
        done.and(back)
    }

    /// Puts back what an earlier run of the service could not. Does nothing if there is nothing to put back.
    pub fn put_back(&self) -> io::Result<()> {
        let text = match fs::read_to_string(&self.saved) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for line in text.lines() {
            let (key, name, value) = saved_value(line)
                .ok_or_else(|| io::Error::other(format!("{} is damaged", self.saved.display())))?;
            self.settings.write(key, name, value.as_ref())?;
        }
        fs::remove_file(&self.saved)
    }

    /// Through a second file, so a crash never leaves half of it.
    fn save(&self, values: &[(&str, &str)]) -> io::Result<()> {
        let mut text = String::new();
        for (key, name) in values {
            text.push_str(&match self.settings.read(key, name)? {
                Some(Value { kind, data }) => format!("{key}\t{name}\t{kind}\t{data}\n"),
                None => format!("{key}\t{name}\n"),
            });
        }
        let temp = self.saved.with_extension("tmp");
        let mut file = File::create(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &self.saved)
    }
}

/// A line of the file: key, name and the value, or that there was none.
fn saved_value(line: &str) -> Option<(&str, &str, Option<Value>)> {
    match line.split('\t').collect::<Vec<_>>()[..] {
        [key, name] => Some((key, name, None)),
        [key, name, kind, data] => Some((key, name, Some(Value::new(kind, data)))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const VOLUME: &str = r"HKLM\Enum\STORAGE\Volume\{1}#0000000000010000";

    type Values = BTreeMap<(String, String), Value>;

    #[derive(Default)]
    struct Memory {
        values: RefCell<Values>,
        /// Writing this one fails.
        broken: RefCell<Option<&'static str>>,
    }

    impl Memory {
        /// As on Windows by default: a list, no check of paths, and no mark.
        fn defaults() -> Self {
            let memory = Self::default();
            memory.values.borrow_mut().insert(
                (STORAGE.to_owned(), LIST.to_owned()),
                Value::new("REG_BINARY", "AA"),
            );
            memory
        }

        fn data(&self, key: &str, name: &str) -> Option<String> {
            let key = (key.to_owned(), name.to_owned());
            self.values.borrow().get(&key).map(|v| v.data.clone())
        }
    }

    impl Settings for &Memory {
        fn read(&self, key: &str, name: &str) -> io::Result<Option<Value>> {
            let key = (key.to_owned(), name.to_owned());
            Ok(self.values.borrow().get(&key).cloned())
        }
        fn write(&self, key: &str, name: &str, value: Option<&Value>) -> io::Result<()> {
            if *self.broken.borrow() == Some(name) {
                return Err(io::Error::other("cannot write"));
            }
            let key = (key.to_owned(), name.to_owned());
            match value {
                Some(value) => self.values.borrow_mut().insert(key, value.clone()),
                None => self.values.borrow_mut().remove(&key),
            };
            Ok(())
        }
    }

    fn list<'a>(settings: &'a Memory, name: &str) -> NewVolumeList<&'a Memory> {
        let saved = std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&saved);
        NewVolumeList::new(settings, saved)
    }

    #[test]
    fn is_set_for_the_restart_and_back_after_it() {
        let settings = Memory::defaults();
        let list = list(&settings, "list-during");
        let before = settings.values.borrow().clone();
        list.restart(
            VOLUME,
            "BB",
            || {
                assert_eq!(settings.data(VOLUME, MARK).unwrap(), PORTABLE);
                assert_eq!(settings.data(STORAGE, LIST).unwrap(), "AA");
                Ok(())
            },
            || {
                assert_eq!(settings.data(VOLUME, MARK).unwrap(), PORTABLE);
                assert_eq!(settings.data(STORAGE, LIST).unwrap(), "BB");
                assert_eq!(settings.data(STORAGE, CHECK_PATHS).unwrap(), "1");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*settings.values.borrow(), before);
        assert!(!list.saved.exists());
    }

    #[test]
    fn is_back_after_a_failure_in_between() {
        let settings = Memory::defaults();
        let list = list(&settings, "list-failed");
        let before = settings.values.borrow().clone();
        let fail = || Err(io::Error::other("offline"));
        list.restart(VOLUME, "BB", fail, || panic!("starts what did not stop"))
            .unwrap_err();
        assert_eq!(*settings.values.borrow(), before);
        let failed = list.restart(VOLUME, "BB", || Ok(()), fail);
        assert_eq!(failed.unwrap_err().to_string(), "offline");
        assert_eq!(*settings.values.borrow(), before);

        // Also when only some of them could be set.
        *settings.broken.borrow_mut() = Some(LIST);
        list.restart(
            VOLUME,
            "BB",
            || Ok(()),
            || panic!("starts without the list"),
        )
        .unwrap_err();
        *settings.broken.borrow_mut() = None;
        list.put_back().unwrap();
        assert_eq!(*settings.values.borrow(), before);
    }

    #[test]
    fn is_put_back_by_the_next_run_after_a_crash() {
        let settings = Memory::defaults();
        let list = list(&settings, "list-crash");
        let before = settings.values.borrow().clone();
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            list.restart(VOLUME, "BB", || Ok(()), || panic!("the service ends"))
        }));
        assert!(crash.is_err());
        assert_ne!(*settings.values.borrow(), before);

        // The next one must not take the vault's list for what was there before.
        list.restart(VOLUME, "CC", || Ok(()), || Ok(())).unwrap();
        assert_eq!(*settings.values.borrow(), before);
        list.put_back().unwrap();
        assert_eq!(*settings.values.borrow(), before);
    }

    #[test]
    fn reads_what_reg_prints() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Storage\r\n    \
                    HotplugSecurityDescriptor    REG_BINARY    01000480\r\n    HotplugSecureOpen    REG_DWORD    0x0\r\n    \
                    Policy    REG_SZ    a  b    c\r\n    Empty    REG_BINARY    \r\n\r\n";
        let value = |kind, data| Some(Value::new(kind, data));
        assert_eq!(parse_value(text, LIST), value("REG_BINARY", "01000480"));
        assert_eq!(parse_value(text, CHECK_PATHS), value("REG_DWORD", "0x0"));
        assert_eq!(parse_value(text, "Policy"), value("REG_SZ", "a  b    c"));
        assert_eq!(parse_value(text, "Empty"), value("REG_BINARY", ""));
        assert_eq!(parse_value(text, "Hotplug"), None);
        assert!(lists_key(text, STORAGE));
        assert!(!lists_key(text, VOLUME));
    }

    #[test]
    fn a_damaged_file_is_an_error() {
        let settings = Memory::defaults();
        let list = list(&settings, "list-damaged");
        fs::write(&list.saved, format!("{STORAGE}\t{LIST}\tREG_BINARY\n")).unwrap();
        list.put_back().unwrap_err();
        fs::remove_file(&list.saved).unwrap();
    }

    /// Read-only: the key is there on every Windows.
    #[test]
    fn reads_this_pcs_registry() {
        Registry.read(STORAGE, LIST).unwrap();
        assert_eq!(Registry.read(STORAGE, "vvault-test-none").unwrap(), None);
        let missing = format!("{STORAGE}\\vvault-test-none");
        assert_eq!(Registry.read(&missing, LIST).unwrap(), None);
        Registry.write(&missing, LIST, None).unwrap();
    }
}
