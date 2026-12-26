//! Empties a volume that was just formatted, before its owner gets it (RT-09). Windows formats with a root that every
//! local account can write, so until `volume_acl::restrict` anyone could leave a file or a folder with an access list of
//! its own in it. Call this once the root is closed and the disk has been reconnected, which ends every handle opened
//! before.
//!
//! Whoever planted a folder can still reach it by its path while this runs. So nothing here changes an access list or an
//! owner by path, which a link put in at the right moment could turn against another file: the root is emptied with
//! deletes that never follow a link, and Windows' own folder is only looked at.

use std::fs;
use std::io;
use std::os::windows::fs::FileTypeExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::windows::hidden_process;
use crate::windows::volume_acl::{ADMINISTRATORS, SYSTEM};

/// The one folder Windows makes on a new volume by itself.
const WINDOWS_FOLDER: &str = "System Volume Information";
/// Windows still writes to its folder at this time, so a file can go between listing it and looking at it.
const LOOKS: u32 = 3;
const LOOK_AGAIN: Duration = Duration::from_millis(500);

/// Removes everything from `root` but Windows' own folder, and fails if that one holds a link or anything an account
/// other than Windows' or `owner` (a SID) owns. Only the owner of a file, or someone its access list lets, can change
/// that list, so what Windows owns and made in its own folder is as Windows left it.
pub fn empty(root: &Path, owner: &str) -> io::Result<()> {
    let refused = |e: io::Error| {
        io::Error::other(format!(
            "the new volume is not empty after formatting, turn the vault on again: {e}"
        ))
    };
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !is_windows_folder(&entry)? {
            remove(&entry).map_err(|e| {
                refused(io::Error::other(format!(
                    "cannot remove {}: {e}",
                    entry.path().display()
                )))
            })?;
        }
    }
    // The root is closed, so nothing new can appear in it; this proves that the deletes did what they said.
    let mut has_windows_folder = false;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !is_windows_folder(&entry)? {
            return Err(refused(io::Error::other(format!(
                "{} is still there",
                entry.path().display()
            ))));
        }
        has_windows_folder = true;
    }
    if has_windows_folder {
        let listing = list_owners(&root.join(WINDOWS_FOLDER))?;
        check_owners(&listing, owner).map_err(refused)?;
    }
    Ok(())
}

fn is_windows_folder(entry: &fs::DirEntry) -> io::Result<bool> {
    let named = entry
        .file_name()
        .to_str()
        .is_some_and(|name| name.eq_ignore_ascii_case(WINDOWS_FOLDER));
    // `is_dir` is false for a junction or a symbolic link.
    Ok(named && entry.file_type()?.is_dir())
}

/// A link is deleted, not followed; `remove_dir_all` keeps that promise below the folder too.
fn remove(entry: &fs::DirEntry) -> io::Result<()> {
    let kind = entry.file_type()?;
    if kind.is_symlink_dir() {
        fs::remove_dir(entry.path())
    } else if kind.is_dir() {
        fs::remove_dir_all(entry.path())
    } else {
        fs::remove_file(entry.path())
    }
}

/// Prints `<kind> <owner SID> <path>` for the folder and all in it, then `END`. Kind `L` is a link, not entered.
const LIST_OWNERS: &str = r"
$ErrorActionPreference = 'Stop'
$owner = [Security.AccessControl.AccessControlSections]::Owner
$sid = [Security.Principal.SecurityIdentifier]
function Show([string]$path) {
    $attributes = [IO.File]::GetAttributes($path)
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { 'L - ' + $path; return }
    if ($attributes -band [IO.FileAttributes]::Directory) {
        'D ' + [IO.Directory]::GetAccessControl($path, $owner).GetOwner($sid).Value + ' ' + $path
        foreach ($child in [IO.Directory]::GetFileSystemEntries($path)) { Show $child }
    } else {
        'F ' + [IO.File]::GetAccessControl($path, $owner).GetOwner($sid).Value + ' ' + $path
    }
}
Show $env:VVAULT_LIST_PATH
'END'
";

fn list_owners(folder: &Path) -> io::Result<String> {
    let mut look = 1;
    loop {
        let out = hidden_process::command(hidden_process::POWERSHELL)?
            .args(["-NoProfile", "-NonInteractive", "-Command", LIST_OWNERS])
            .env("VVAULT_LIST_PATH", folder)
            .output()?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        if look == LOOKS {
            return Err(io::Error::other(format!(
                "cannot check who owns {}: {}",
                folder.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        look += 1;
        thread::sleep(LOOK_AGAIN);
    }
}

fn check_owners(listing: &str, owner: &str) -> io::Result<()> {
    let mut lines: Vec<&str> = listing.lines().collect();
    if lines.pop() != Some("END") || lines.is_empty() {
        return Err(io::Error::other("the list of owners is cut short"));
    }
    for line in lines {
        let mut fields = line.splitn(3, ' ');
        let (kind, sid) = (fields.next(), fields.next().unwrap_or_default());
        if !matches!(kind, Some("D" | "F")) || !(sid == owner || is_windows(sid)) {
            return Err(io::Error::other(format!(
                "a link or another account's file: {line}"
            )));
        }
    }
    Ok(())
}

/// Accounts that only Windows and administrators act as: SYSTEM, Administrators, Local Service, Network Service and the
/// service accounts.
fn is_windows(sid: &str) -> bool {
    [SYSTEM, ADMINISTRATORS, "S-1-5-19", "S-1-5-20"].contains(&sid) || sid.starts_with("S-1-5-80-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::storage;
    use std::path::PathBuf;
    use std::process::Command;

    const OWNER: &str = "S-1-5-21-1-2-3-1001";

    fn me() -> String {
        storage::process_owner_sid(std::process::id()).unwrap()
    }

    /// `volume`, standing in for the root, and `outside`, both in a fresh folder that is removed on drop.
    struct Folders(PathBuf);

    impl Folders {
        fn new(name: &str) -> Self {
            let base =
                std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("volume")).unwrap();
            fs::create_dir_all(base.join("outside")).unwrap();
            fs::write(base.join("outside").join("keep.txt"), b"keep").unwrap();
            Self(base)
        }
        fn root(&self) -> PathBuf {
            self.0.join("volume")
        }
        fn outside(&self) -> PathBuf {
            self.0.join("outside")
        }
        fn link_to_outside(&self, link: &Path) {
            let made = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(self.outside())
                .output()
                .unwrap();
            assert!(made.status.success(), "mklink /J failed: {made:?}");
        }
    }

    impl Drop for Folders {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn icacls(path: &Path, args: &[&str]) {
        let out = hidden_process::command(hidden_process::ICACLS)
            .unwrap()
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "icacls {args:?}: {out:?}");
    }

    fn names(folder: &Path) -> Vec<String> {
        fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// The format leaves the root open to `Authenticated Users`, and another account makes a folder with a protected
    /// access list of its own there (Everyone stands in for that account). `restrict` alone leaves it as it is.
    #[test]
    fn rt_09_nothing_planted_survives() {
        let folders = Folders::new("fresh-planted");
        let root = folders.root();
        icacls(
            &root,
            &["/grant", "*S-1-5-11:(OI)(CI)M", "*S-1-5-32-545:(OI)(CI)RX"],
        );
        let planted = root.join("planted");
        fs::create_dir_all(planted.join("sub")).unwrap();
        fs::write(planted.join("sub").join("f.txt"), b"x").unwrap();
        fs::write(root.join("file.txt"), b"x").unwrap();
        icacls(
            &planted,
            &["/inheritance:r", "/grant:r", "*S-1-1-0:(OI)(CI)F"],
        );
        crate::windows::volume_acl::restrict(&root, &me()).unwrap();
        assert!(
            crate::windows::volume_acl::read_sddl(&planted)
                .unwrap()
                .contains(";;;WD)"),
            "restrict reaches the planted folder, so this test proves nothing"
        );

        fs::create_dir(root.join(WINDOWS_FOLDER)).unwrap();
        fs::write(root.join(WINDOWS_FOLDER).join("a b.dat"), b"x").unwrap();
        empty(&root, &me()).unwrap();
        assert_eq!(names(&root), [WINDOWS_FOLDER]);
        assert_eq!(names(&root.join(WINDOWS_FOLDER)), ["a b.dat"]);
    }

    #[test]
    fn rt_09_a_link_is_deleted_not_followed() {
        let folders = Folders::new("fresh-links");
        let root = folders.root();
        fs::create_dir(root.join("planted")).unwrap();
        folders.link_to_outside(&root.join("planted").join("below"));
        folders.link_to_outside(&root.join("top"));
        folders.link_to_outside(&root.join(WINDOWS_FOLDER));
        empty(&root, &me()).unwrap();
        assert!(names(&root).is_empty());
        assert_eq!(names(&folders.outside()), ["keep.txt"]);
    }

    #[test]
    fn rt_09_a_foreign_entry_that_stays_is_refused() {
        let folders = Folders::new("fresh-foreign");
        let root = folders.root();
        let windows_folder = root.join(WINDOWS_FOLDER);
        fs::create_dir(&windows_folder).unwrap();
        folders.link_to_outside(&windows_folder.join("link"));
        let error = empty(&root, &me()).unwrap_err().to_string();
        assert!(error.contains(r"System Volume Information\link"), "{error}");
        assert_eq!(names(&folders.outside()), ["keep.txt"]);
    }

    #[test]
    fn owners_other_than_windows_and_the_vaults_are_refused() {
        // What Windows 11 has on a new volume after its first reconnect.
        let fresh = "D S-1-5-32-544 V:\\System Volume Information\r\n\
                     D S-1-5-18 V:\\System Volume Information\\ClientRecoveryPasswordRotation\r\nEND\r\n";
        check_owners(fresh, OWNER).unwrap();
        check_owners(&format!("D {OWNER} V:\\x\nEND\n"), OWNER).unwrap();
        for bad in [
            "",
            "END\n",
            "D S-1-5-18 V:\\x\n",
            "D S-1-5-21-1-2-3-1002 V:\\x\nEND\n",
            "D S-1-5-18 V:\\x\nF S-1-5-21-1-2-3-1002 V:\\x\\y\nEND\n",
            "L - V:\\x\nEND\n",
            "D  V:\\x\nEND\n",
            "?\nEND\n",
        ] {
            assert!(check_owners(bad, OWNER).is_err(), "{bad:?} was accepted");
        }
    }
}
