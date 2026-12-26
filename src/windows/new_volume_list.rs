//! The access list that Windows puts on a removable or portable volume when the volume starts. It is one setting for the
//! whole PC, so it is changed only while the volume of a vault starts, and what was there before is kept in a file until
//! it is back, also when the service ends in between.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;

use crate::windows::hidden_process;

const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Storage";
/// The list, a binary security descriptor.
const LIST: &str = "HotplugSecurityDescriptor";
/// 1 makes Windows check the list for every path on the volume, not only for the volume itself.
const CHECK_PATHS: &str = "HotplugSecureOpen";
const NAMES: [&str; 2] = [LIST, CHECK_PATHS];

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
    fn read(&self, name: &str) -> io::Result<Option<Value>>;
    /// `None` removes the value.
    fn write(&self, name: &str, value: Option<&Value>) -> io::Result<()>;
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

impl Settings for Registry {
    fn read(&self, name: &str) -> io::Result<Option<Value>> {
        // The whole key: a query for one value fails in the same way when it is not there and when it cannot be read.
        Ok(parse_value(&reg(&["query", KEY])?, name))
    }

    fn write(&self, name: &str, value: Option<&Value>) -> io::Result<()> {
        match value {
            Some(Value { kind, data }) => {
                reg(&["add", KEY, "/v", name, "/t", kind, "/d", data, "/f"])?
            }
            None if self.read(name)?.is_none() => return Ok(()),
            None => reg(&["delete", KEY, "/v", name, "/f"])?,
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

    /// Runs `work` while every portable volume that starts gets the list `descriptor` (in hex), for its paths too. Then
    /// puts back what was there, whatever `work` returns.
    pub fn during<T>(
        &self,
        descriptor: &str,
        work: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.put_back()?;
        self.save()?;
        let done = self
            .settings
            .write(CHECK_PATHS, Some(&Value::new("REG_DWORD", "1")))
            .and_then(|()| {
                self.settings
                    .write(LIST, Some(&Value::new("REG_BINARY", descriptor)))
            })
            .and_then(|()| work());
        let back = self.put_back();
        let done = done?;
        back?;
        Ok(done)
    }

    /// Puts back what an earlier run of the service could not. Does nothing if there is nothing to put back.
    pub fn put_back(&self) -> io::Result<()> {
        let text = match fs::read_to_string(&self.saved) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for name in NAMES {
            self.settings
                .write(name, saved_value(&text, name)?.as_ref())?;
        }
        fs::remove_file(&self.saved)
    }

    /// Through a second file, so a crash never leaves half of it.
    fn save(&self) -> io::Result<()> {
        let mut text = String::new();
        for name in NAMES {
            text.push_str(&match self.settings.read(name)? {
                Some(Value { kind, data }) => format!("{name} {kind} {data}\n"),
                None => format!("{name}\n"),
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

/// What the file says about `name`: its value, or that there was none.
fn saved_value(text: &str, name: &str) -> io::Result<Option<Value>> {
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .ok_or_else(|| io::Error::other(format!("the saved {name} is missing")))?;
    Ok(line.strip_prefix(' ').map(|value| {
        let (kind, data) = value.split_once(' ').unwrap_or((value, ""));
        Value::new(kind, data)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Memory {
        values: RefCell<BTreeMap<String, Value>>,
        /// Writing this one fails.
        broken: RefCell<Option<&'static str>>,
    }

    impl Settings for &Memory {
        fn read(&self, name: &str) -> io::Result<Option<Value>> {
            Ok(self.values.borrow().get(name).cloned())
        }
        fn write(&self, name: &str, value: Option<&Value>) -> io::Result<()> {
            if *self.broken.borrow() == Some(name) {
                return Err(io::Error::other("cannot write"));
            }
            match value {
                Some(value) => self
                    .values
                    .borrow_mut()
                    .insert(name.to_owned(), value.clone()),
                None => self.values.borrow_mut().remove(name),
            };
            Ok(())
        }
    }

    fn list<'a>(settings: &'a Memory, name: &str) -> NewVolumeList<&'a Memory> {
        let saved = std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&saved);
        NewVolumeList::new(settings, saved)
    }

    /// As on Windows by default: a list, and no check of paths.
    fn defaults() -> Memory {
        let memory = Memory::default();
        memory
            .values
            .borrow_mut()
            .insert(LIST.to_owned(), Value::new("REG_BINARY", "AA"));
        memory
    }

    #[test]
    fn is_set_during_the_work_and_back_after_it() {
        let settings = defaults();
        let list = list(&settings, "list-during");
        let before = settings.values.borrow().clone();
        list.during("BB", || {
            let now = settings.values.borrow();
            assert_eq!(now[LIST], Value::new("REG_BINARY", "BB"));
            assert_eq!(now[CHECK_PATHS], Value::new("REG_DWORD", "1"));
            Ok(())
        })
        .unwrap();
        assert_eq!(*settings.values.borrow(), before);
        assert!(!list.saved.exists());
    }

    #[test]
    fn is_back_after_the_work_failed() {
        let settings = defaults();
        let list = list(&settings, "list-failed");
        let before = settings.values.borrow().clone();
        let failed: io::Result<()> = list.during("BB", || Err(io::Error::other("offline")));
        assert_eq!(failed.unwrap_err().to_string(), "offline");
        assert_eq!(*settings.values.borrow(), before);

        // Also when only one of the two could be set.
        *settings.broken.borrow_mut() = Some(LIST);
        list.during("BB", || -> io::Result<()> {
            panic!("runs without the list")
        })
        .unwrap_err();
        *settings.broken.borrow_mut() = None;
        list.put_back().unwrap();
        assert_eq!(*settings.values.borrow(), before);
    }

    #[test]
    fn is_put_back_by_the_next_run_after_a_crash() {
        let settings = defaults();
        let list = list(&settings, "list-crash");
        let before = settings.values.borrow().clone();
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            list.during("BB", || -> io::Result<()> { panic!("the service ends") })
        }));
        assert!(crash.is_err());
        assert_ne!(*settings.values.borrow(), before);

        // The next one must not take the vault's list for what was there before.
        list.during("CC", || Ok(())).unwrap();
        assert_eq!(*settings.values.borrow(), before);
        list.put_back().unwrap();
        assert_eq!(*settings.values.borrow(), before);
    }

    #[test]
    fn reads_what_reg_prints() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Storage\r\n    \
                    HotplugSecurityDescriptor    REG_BINARY    01000480\r\n    HotplugSecureOpen    REG_DWORD    0x0\r\n    \
                    Policy    REG_SZ    a  b    c\r\n    Empty    REG_BINARY    \r\n\r\n";
        assert_eq!(
            parse_value(text, LIST),
            Some(Value::new("REG_BINARY", "01000480"))
        );
        assert_eq!(
            parse_value(text, CHECK_PATHS),
            Some(Value::new("REG_DWORD", "0x0"))
        );
        assert_eq!(
            parse_value(text, "Policy"),
            Some(Value::new("REG_SZ", "a  b    c"))
        );
        assert_eq!(
            parse_value(text, "Empty"),
            Some(Value::new("REG_BINARY", ""))
        );
        assert_eq!(parse_value(text, "Hotplug"), None);
        assert_eq!(
            saved_value("HotplugSecureOpen\n", CHECK_PATHS).unwrap(),
            None
        );
        saved_value("", CHECK_PATHS).unwrap_err();
    }

    /// Read-only: the key is there on every Windows.
    #[test]
    fn reads_this_pcs_registry() {
        Registry.read(LIST).unwrap();
        assert_eq!(Registry.read("vvault-test-none").unwrap(), None);
    }
}
