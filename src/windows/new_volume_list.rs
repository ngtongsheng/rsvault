//! What makes Windows put an access list on a volume: the volume is marked as portable, and a setting of the whole PC holds
//! the list for the portable volumes that start. Both are changed only while the volume of a vault restarts
//! (`saved_settings`).
//!
//! The mark must not stay either: Windows uses the key of a volume again for the next vault. An NTFS volume with the mark
//! would start with Windows' own list for portable volumes, which lets every account read and write the raw volume.

use std::io;

use crate::windows::saved_settings::{SavedSettings, Settings};

const STORAGE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Storage";
/// The list, a binary security descriptor.
const LIST: &str = "HotplugSecurityDescriptor";
/// 1 makes Windows check the list for every path on the volume, not only for the volume itself.
const CHECK_PATHS: &str = "HotplugSecureOpen";
/// In the key of the volume. Read when the volume starts.
const MARK: &str = "DeviceCharacteristics";
const PORTABLE: &str = "0x40000";

pub struct NewVolumeList<S>(SavedSettings<S>);

impl<S: Settings> NewVolumeList<S> {
    pub fn new(settings: SavedSettings<S>) -> Self {
        Self(settings)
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
        // Those of the whole PC go back first, as another disk that is plugged in meanwhile gets them.
        self.0
            .remember(&[(STORAGE, LIST), (STORAGE, CHECK_PATHS), (volume, MARK)])?;
        // The mark while the volume is there: its key can be missing without it.
        let done = self
            .0
            .set(volume, MARK, "REG_DWORD", PORTABLE)
            .and_then(|()| stop())
            .and_then(|()| self.0.set(STORAGE, CHECK_PATHS, "REG_DWORD", "1"))
            .and_then(|()| self.0.set(STORAGE, LIST, "REG_BINARY", descriptor))
            .and_then(|()| start());
        let back = self.0.put_back();
        done.and(back)
    }

    /// Puts back what an earlier run of the service could not.
    pub fn put_back(&self) -> io::Result<()> {
        self.0.put_back()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::saved_settings::tests::{Memory, saved};

    const VOLUME: &str = r"HKLM\Enum\STORAGE\Volume\{1}#0000000000010000";

    /// As on Windows by default: a list, no check of paths, and no mark.
    fn defaults() -> Memory {
        let memory = Memory::default();
        memory.insert(STORAGE, LIST, "REG_BINARY", "AA");
        memory
    }

    fn list<'a>(settings: &'a Memory, name: &str) -> NewVolumeList<&'a Memory> {
        NewVolumeList::new(saved(settings, name))
    }

    #[test]
    fn is_set_for_the_restart_and_back_after_it() {
        let settings = defaults();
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
    }

    #[test]
    fn is_back_after_a_failure_in_between() {
        let settings = defaults();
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
        let settings = defaults();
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
}
