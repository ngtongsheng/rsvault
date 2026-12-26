//! Keeps Windows from mounting new volumes by itself while a vault is attached, so a raw vault disk never gets a drive
//! letter and the shell's "format the disk" prompt before vvault formats it itself. The setting is for the whole PC.

use std::io;

use crate::windows::saved_settings::{SavedSettings, Settings};

const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\mountmgr";
const VALUE: &str = "NoAutoMount";

/// Runs `attach` without automount. Returns what it returned, and whether the setting is back as it was.
pub fn without_automount<S: Settings, T>(
    settings: &SavedSettings<S>,
    attach: impl FnOnce() -> io::Result<T>,
) -> (io::Result<T>, io::Result<()>) {
    let done = settings
        .remember(&[(KEY, VALUE)])
        .and_then(|()| settings.set(KEY, VALUE, "REG_DWORD", "1"))
        .and_then(|()| attach());
    (done, settings.put_back())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::saved_settings::tests::{Memory, saved};

    #[test]
    fn is_off_during_the_attach_and_back_after_it() {
        for before in [None, Some("0x0"), Some("0x1")] {
            let settings = Memory::default();
            if let Some(data) = before {
                settings.insert(KEY, VALUE, "REG_DWORD", data);
            }
            let saved = saved(&settings, "automount");
            for fails in [false, true] {
                let (done, back) = without_automount(&saved, || {
                    assert_eq!(settings.data(KEY, VALUE).unwrap(), "1");
                    match fails {
                        true => Err(io::Error::other("no disk")),
                        false => Ok(()),
                    }
                });
                assert_eq!(done.is_err(), fails);
                back.unwrap();
                assert_eq!(settings.data(KEY, VALUE).as_deref(), before);
            }
        }
    }

    #[test]
    fn rm_11_is_back_after_a_crash() {
        let settings = Memory::default();
        let saved = saved(&settings, "automount-crash");
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            without_automount(&saved, || -> io::Result<()> { panic!("the service ends") })
        }));
        assert!(crash.is_err());
        assert_eq!(settings.data(KEY, VALUE).unwrap(), "1");
        // The next run must not take that for what was there before.
        let (done, back) = without_automount(&saved, || Ok(()));
        done.and(back).unwrap();
        assert_eq!(settings.data(KEY, VALUE), None);
    }
}
