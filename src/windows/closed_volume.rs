//! Closes the volume of a shared vault to every account but its owner, SYSTEM and Administrators.
//!
//! An access list on a volume device alone does nothing for exFAT: Windows does not look at it when a path on the volume is
//! opened. It does for a portable volume that got its list while it started, if the PC's settings say so
//! (`new_volume_list`). So the volume is marked as portable, and its disk goes offline and online again. None of this is
//! documented, and one Windows version already ignored the list although it read back right. So the volume first starts
//! with a list that keeps this service from deleting, which must then be refused when it asks for that. Until both checks have passed, the
//! disk shows no filesystem (`hidden_volume`), so there is nothing to read.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::block::BLOCK_SIZE;
use crate::windows::device_list::{self, Access, DELETE};
use crate::windows::hidden_process;
use crate::windows::hidden_volume::Marker;
use crate::windows::new_volume_list::NewVolumeList;
use crate::windows::saved_settings::Registry;
use crate::windows::storage::{Disk, Storage};

/// Windows can lose the mark while the disk is offline; every restart sets it again.
const TRIES: usize = 5;
const VOLUME_WAIT: Duration = Duration::from_secs(30);
const SETTLES_WITHIN: Duration = Duration::from_secs(5);
const LOOK_AGAIN: Duration = Duration::from_millis(20);
/// Names on the volume that need not exist: opening one tells whether Windows lets this service at the volume.
const PROBE: &str = "vvault";

const VOLUME_KEYS: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume";
/// The interface that every volume has.
const VOLUME_INTERFACE: &str = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_NO_SUCH_DEVICE: i32 = 433;
const ERROR_UNRECOGNIZED_VOLUME: i32 = 1005;

/// What this service gets when it opens a path on the hidden volume to delete it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Refused,
    /// Let through, to find that there is no filesystem.
    LetThrough,
}

/// The steps on the volume, so that their order can be tested without one.
trait Steps {
    /// Ends every handle to the volume and starts it again as a portable one, with the list for `access`.
    fn restart(&self, access: Access) -> io::Result<()>;
    fn open_path(&self) -> io::Result<Answer>;
    fn list(&self) -> io::Result<String>;
}

fn close(volume: &impl Steps, owner: &str) -> io::Result<()> {
    let mut seen = Vec::new();
    for _ in 0..TRIES {
        volume.restart(Access::NoDelete)?;
        if volume.open_path()? != Answer::Refused {
            seen.push("Windows does not check the list for paths".to_owned());
            continue;
        }
        volume.restart(Access::Closed)?;
        // Only the list tells these two starts apart, so it was the list that refused.
        let answer = volume.open_path()?;
        let list = volume.list()?;
        if answer == Answer::LetThrough && device_list::is_closed(&list, owner) {
            return Ok(());
        }
        seen.push(format!("{answer:?} with {list}"));
    }
    Err(io::Error::other(format!(
        "cannot close the volume to other accounts on this Windows, so the vault stays off: {}",
        seen.join("; ")
    )))
}

/// The volume of a disk whose filesystem is hidden.
pub struct HiddenDisk<'a> {
    pub storage: &'a Storage,
    pub disk: &'a Disk,
    /// `\\?\Volume{...}\`. It stays the same when the disk goes offline and online.
    pub volume: &'a Path,
    pub new_volumes: &'a NewVolumeList<Registry>,
}

/// A volume that has just come can still give errors that pass, such as "The parameter is incorrect". Repeats `step`
/// for a moment and then fails with its last error, so the vault stays off.
fn once_settled<T>(step_name: &str, step: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + SETTLES_WITHIN;
    loop {
        match step() {
            Err(_) if Instant::now() < deadline => thread::sleep(LOOK_AGAIN),
            done => {
                return done.map_err(|e| {
                    io::Error::other(format!("cannot {step_name} the vault's volume: {e}"))
                });
            }
        }
    }
}

/// `\\?\Volume{...}`: the device itself, not the root folder on it.
pub fn device_of(volume: &Path) -> PathBuf {
    PathBuf::from(volume.display().to_string().trim_end_matches('\\'))
}

fn has_marker(device: &Path, marker: &Marker) -> io::Result<bool> {
    let mut first = [0; BLOCK_SIZE];
    File::open(device)?.read_exact(&mut first)?;
    Ok(first == *marker)
}

/// Fails unless `volume` belongs to the disk that shows `marker` now and is closed to all but `owner`. In this order: a
/// volume that is about to go away could still have the right list.
pub fn check(volume: &Path, marker: &Marker, owner: &str) -> io::Result<()> {
    let device = device_of(volume);
    if !has_marker(&device, marker)? {
        return Err(io::Error::other("the volume is not the vault's"));
    }
    let list = device_list::read(&device)?;
    if device_list::is_closed(&list, owner) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the volume is not closed to other accounts: {list}"
        )))
    }
}

impl HiddenDisk<'_> {
    /// Closes the volume to all but `owner` (a validated SID), SYSTEM and Administrators, and checks that it is.
    pub fn close(&self, marker: &Marker, owner: &str) -> io::Result<()> {
        let volume = Volume {
            hidden: self,
            key: volume_key(marker)?,
            owner,
        };
        close(&volume, owner)?;
        once_settled("check", || check(self.volume, marker, owner))
    }
}

/// The registry key of the volume that shows `marker`. No safe call names it; Windows keeps the keys of volumes that are
/// gone too, and those do not open.
fn volume_key(marker: &Marker) -> io::Result<String> {
    let deadline = Instant::now() + VOLUME_WAIT;
    loop {
        // Each time, as the key of a volume that Windows has not seen before comes with it.
        let out = hidden_process::command(hidden_process::REG)?
            .args(["query", VOLUME_KEYS])
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let found = text
            .lines()
            .filter_map(|line| line.trim().rsplit_once('\\'))
            .map(|(_, instance)| instance)
            .find(|instance| {
                let device = format!(r"\\?\STORAGE#Volume#{instance}#{VOLUME_INTERFACE}");
                has_marker(Path::new(&device), marker).unwrap_or(false)
            });
        if let Some(instance) = found {
            return Ok(format!(r"{VOLUME_KEYS}\{instance}"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("Windows does not show the vault's volume"));
        }
        thread::sleep(LOOK_AGAIN);
    }
}

struct Volume<'a> {
    hidden: &'a HiddenDisk<'a>,
    key: String,
    owner: &'a str,
}

impl Volume<'_> {
    /// `None` while the volume is not there.
    fn try_path(&self) -> io::Result<Option<Answer>> {
        let opened = OpenOptions::new()
            .access_mode(DELETE)
            .open(self.hidden.volume.join(PROBE));
        match opened {
            Ok(_) => Err(io::Error::other(
                "the volume shows files before it is closed",
            )),
            Err(e) => match e.raw_os_error() {
                Some(ERROR_ACCESS_DENIED) => Ok(Some(Answer::Refused)),
                Some(ERROR_UNRECOGNIZED_VOLUME) => Ok(Some(Answer::LetThrough)),
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NO_SUCH_DEVICE) => {
                    Ok(None)
                }
                _ => Err(e),
            },
        }
    }

    fn wait(&self, what: &str, done: impl Fn(Option<Answer>) -> bool) -> io::Result<()> {
        let deadline = Instant::now() + VOLUME_WAIT;
        let mut last = Ok(None);
        while Instant::now() < deadline {
            last = self.try_path();
            // An error is passing: a volume that comes or goes gives many.
            if let Ok(answer) = last
                && done(answer)
            {
                return Ok(());
            }
            thread::sleep(LOOK_AGAIN);
        }
        Err(io::Error::other(format!(
            "the volume did not {what}: {last:?}"
        )))
    }
}

impl Steps for Volume<'_> {
    fn restart(&self, access: Access) -> io::Result<()> {
        let HiddenDisk { storage, disk, .. } = self.hidden;
        let descriptor = device_list::descriptor(access, self.owner)?;
        self.hidden.new_volumes.restart(
            &self.key,
            &descriptor,
            || {
                storage.offline(disk)?;
                self.wait("go away", |answer| answer.is_none())
            },
            || {
                storage.online(disk)?;
                // Windows reads the settings when the volume starts.
                self.wait("come back", |answer| answer.is_some())
            },
        )
    }

    fn open_path(&self) -> io::Result<Answer> {
        once_settled("open a path on", || {
            self.try_path()?
                .ok_or_else(|| io::Error::other("the volume went away"))
        })
    }

    fn list(&self) -> io::Result<String> {
        once_settled("read the access list of", || {
            device_list::read(&device_of(self.hidden.volume))
        })
    }
}

/// Makes Windows look for a filesystem again, once the volume shows it. The access list stays.
pub fn find_filesystem(volume: &Path) -> io::Result<()> {
    let out = hidden_process::command(hidden_process::FSUTIL)?
        .args(["volume", "dismount"])
        .arg(device_of(volume))
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "cannot have Windows look at the volume again: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        )))
    }
}

/// Fails unless this service can list the volume's root folder.
pub fn check_filesystem(volume: &Path) -> io::Result<()> {
    fs::read_dir(volume).map(drop).map_err(|e| {
        io::Error::other(format!(
            "Windows cannot read the exFAT volume in the vault: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const CLOSED: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)";
    const DEFAULT: &str = "O:BAG:SYD:(A;;FX;;;WD)(A;;FX;;;RC)(A;;FA;;;SY)(A;;FA;;;BA)";

    /// A Windows that does what the fields say.
    struct Fake {
        checks_paths: bool,
        /// Starts of the volume at which Windows loses the mark.
        loses_mark: usize,
        fails_to_restart: bool,
        access: Cell<Option<Access>>,
        restarts: RefCell<Vec<Access>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                checks_paths: true,
                loses_mark: 0,
                fails_to_restart: false,
                access: Cell::new(None),
                restarts: RefCell::new(Vec::new()),
            }
        }
    }

    impl Steps for Fake {
        fn restart(&self, access: Access) -> io::Result<()> {
            if self.fails_to_restart {
                return Err(io::Error::other("offline"));
            }
            let lost = self.restarts.borrow().len() < self.loses_mark;
            self.restarts.borrow_mut().push(access);
            self.access.set((!lost).then_some(access));
            Ok(())
        }
        fn open_path(&self) -> io::Result<Answer> {
            Ok(match self.access.get() {
                Some(Access::NoDelete) if self.checks_paths => Answer::Refused,
                _ => Answer::LetThrough,
            })
        }
        fn list(&self) -> io::Result<String> {
            Ok(match self.access.get() {
                Some(Access::Closed) => CLOSED,
                _ => DEFAULT,
            }
            .to_owned())
        }
    }

    #[test]
    fn an_error_that_passes_does_not_keep_the_vault_off() {
        let calls = Cell::new(0);
        let settled = once_settled("read", || {
            calls.set(calls.get() + 1);
            match calls.get() {
                3 => Ok("list"),
                _ => Err(io::Error::from_raw_os_error(87)),
            }
        });
        assert_eq!(settled.unwrap(), "list");
        let error = once_settled("read", || io::Result::<()>::Err(io::Error::other("no")));
        assert_eq!(
            error.unwrap_err().to_string(),
            "cannot read the vault's volume: no"
        );
    }

    #[test]
    fn is_closed_once_both_starts_are_as_expected() {
        let windows = Fake::new();
        close(&windows, OWNER).unwrap();
        assert_eq!(
            *windows.restarts.borrow(),
            [Access::NoDelete, Access::Closed]
        );
    }

    #[test]
    fn a_lost_mark_is_set_again() {
        for loses_mark in 1..4 {
            let windows = Fake {
                loses_mark,
                ..Fake::new()
            };
            close(&windows, OWNER).unwrap();
            assert_eq!(windows.list().unwrap(), CLOSED);
        }
    }

    #[test]
    fn a_wrong_list_fails_closed() {
        let windows = Fake {
            loses_mark: usize::MAX,
            ..Fake::new()
        };
        close(&windows, OWNER).unwrap_err();
        // The list is right, but it is another account's.
        close(&Fake::new(), "S-1-5-21-1-2-3-1002").unwrap_err();
    }

    /// Windows Server 2025, build 26100.34034, with `HotplugSecureOpen` 0: the list read back right, and another account
    /// read the files.
    #[test]
    fn a_right_list_that_windows_does_not_check_fails_closed() {
        let windows = Fake {
            checks_paths: false,
            ..Fake::new()
        };
        let error = close(&windows, OWNER).unwrap_err().to_string();
        assert!(error.contains("does not check the list"), "{error}");
        assert!(!windows.restarts.borrow().contains(&Access::Closed));
    }

    #[test]
    fn a_disk_that_does_not_restart_fails_closed() {
        let windows = Fake {
            fails_to_restart: true,
            ..Fake::new()
        };
        assert_eq!(close(&windows, OWNER).unwrap_err().to_string(), "offline");
    }
}
