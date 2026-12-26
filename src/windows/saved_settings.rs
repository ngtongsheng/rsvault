//! Settings of the whole PC that are changed only while a vault turns on or its volume restarts. What was there before is
//! kept in a file until it is back, so the next start of the service puts it back when it ended in between.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;

use crate::windows::hidden_process;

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

/// One group of values that are changed together.
pub struct SavedSettings<S> {
    settings: S,
    /// What was set before, while it is not back yet. In a folder only SYSTEM and Administrators can write.
    saved: PathBuf,
}

impl<S: Settings> SavedSettings<S> {
    pub fn new(settings: S, saved: PathBuf) -> Self {
        Self { settings, saved }
    }

    /// Writes down what `values` are now, to be put back in this order. An earlier change is put back first, as it must
    /// not pass for what was there before.
    pub fn remember(&self, values: &[(&str, &str)]) -> io::Result<()> {
        self.put_back()?;
        let mut text = String::new();
        for (key, name) in values {
            text.push_str(&match self.settings.read(key, name)? {
                Some(Value { kind, data }) => format!("{key}\t{name}\t{kind}\t{data}\n"),
                None => format!("{key}\t{name}\n"),
            });
        }
        self.save(&text)
    }

    /// Only for a value that was remembered.
    pub fn set(&self, key: &str, name: &str, kind: &str, data: &str) -> io::Result<()> {
        self.settings
            .write(key, name, Some(&Value::new(kind, data)))
    }

    /// Puts back what was remembered. Tries every value whatever happens to the others, keeps those that failed for the
    /// next time, and returns the first error. Does nothing if there is nothing to put back.
    pub fn put_back(&self) -> io::Result<()> {
        let text = match fs::read_to_string(&self.saved) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut left = String::new();
        let mut first_error = None;
        for line in text.lines() {
            let back = match saved_value(line) {
                Some((key, name, value)) => self.settings.write(key, name, value.as_ref()),
                None => Err(io::Error::other(format!(
                    "{} is damaged",
                    self.saved.display()
                ))),
            };
            if let Err(e) = back {
                left.push_str(line);
                left.push('\n');
                first_error.get_or_insert(e);
            }
        }
        match first_error {
            None => fs::remove_file(&self.saved),
            Some(e) => {
                self.save(&left)?;
                Err(e)
            }
        }
    }

    /// Through a second file, so a crash never leaves half of it.
    fn save(&self, text: &str) -> io::Result<()> {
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
pub mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const KEY: &str = r"HKLM\Test";
    const STORAGE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Storage";
    const LIST: &str = "HotplugSecurityDescriptor";

    /// A registry in memory.
    #[derive(Default)]
    pub struct Memory {
        pub values: RefCell<BTreeMap<(String, String), Value>>,
        /// Writing this one fails.
        pub broken: RefCell<Option<&'static str>>,
    }

    impl Memory {
        pub fn insert(&self, key: &str, name: &str, kind: &str, data: &str) {
            let key = (key.to_owned(), name.to_owned());
            self.values.borrow_mut().insert(key, Value::new(kind, data));
        }

        pub fn data(&self, key: &str, name: &str) -> Option<String> {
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
                return Err(io::Error::other(format!("cannot write {name}")));
            }
            let key = (key.to_owned(), name.to_owned());
            match value {
                Some(value) => self.values.borrow_mut().insert(key, value.clone()),
                None => self.values.borrow_mut().remove(&key),
            };
            Ok(())
        }
    }

    pub fn saved<'a>(settings: &'a Memory, name: &str) -> SavedSettings<&'a Memory> {
        let saved = std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&saved);
        SavedSettings::new(settings, saved)
    }

    #[test]
    fn rm_02_a_value_that_cannot_be_put_back_does_not_hold_up_the_others() {
        let settings = Memory::default();
        settings.insert(KEY, "a", "REG_SZ", "1");
        settings.insert(KEY, "c", "REG_SZ", "3");
        let before = settings.values.borrow().clone();
        for broken in ["a", "b", "c"] {
            let saved = saved(&settings, "each-on-its-own");
            saved
                .remember(&[(KEY, "a"), (KEY, "b"), (KEY, "c")])
                .unwrap();
            for name in ["a", "b", "c"] {
                saved.set(KEY, name, "REG_SZ", "changed").unwrap();
            }
            *settings.broken.borrow_mut() = Some(broken);
            let error = saved.put_back().unwrap_err().to_string();
            assert_eq!(error, format!("cannot write {broken}"));
            for name in ["a", "b", "c"] {
                let changed = settings.data(KEY, name).as_deref() == Some("changed");
                assert_eq!(changed, name == broken, "{name}");
            }
            // Nothing is remembered anew before the old value is back.
            saved.remember(&[(KEY, broken)]).unwrap_err();
            *settings.broken.borrow_mut() = None;
            saved.put_back().unwrap();
            assert_eq!(*settings.values.borrow(), before);
            assert!(!saved.saved.exists());
        }
    }

    #[test]
    fn reads_what_reg_prints() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Storage\r\n    \
                    HotplugSecurityDescriptor    REG_BINARY    01000480\r\n    HotplugSecureOpen    REG_DWORD    0x0\r\n    \
                    Policy    REG_SZ    a  b    c\r\n    Empty    REG_BINARY    \r\n\r\n";
        let value = |kind, data| Some(Value::new(kind, data));
        assert_eq!(parse_value(text, LIST), value("REG_BINARY", "01000480"));
        assert_eq!(
            parse_value(text, "HotplugSecureOpen"),
            value("REG_DWORD", "0x0")
        );
        assert_eq!(parse_value(text, "Policy"), value("REG_SZ", "a  b    c"));
        assert_eq!(parse_value(text, "Empty"), value("REG_BINARY", ""));
        assert_eq!(parse_value(text, "Hotplug"), None);
        assert!(lists_key(text, STORAGE));
        assert!(!lists_key(text, KEY));
    }

    #[test]
    fn a_damaged_file_is_an_error() {
        let settings = Memory::default();
        let saved = saved(&settings, "list-damaged");
        fs::write(&saved.saved, format!("{STORAGE}\t{LIST}\tREG_BINARY\n")).unwrap();
        saved.put_back().unwrap_err();
        fs::remove_file(&saved.saved).unwrap();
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
