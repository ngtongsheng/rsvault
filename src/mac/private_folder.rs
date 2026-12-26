//! Folders that no other account can enter. Every account counts as the owner of an exFAT volume, so only the way to it
//! can be closed: the folder that the mount folder is in.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::commands::{LS, run, text};
use super::mount_listing::MountTable;
use crate::Error;

const STICKY: u32 = 0o1000;
/// What an entry of an access list needs to let somebody put another folder in place of one below.
const REPLACES: [&str; 7] = [
    "add_file",
    "add_subdirectory",
    "delete",
    "delete_child",
    "write",
    "writesecurity",
    "chown",
];

/// Makes `path` and the folders above it that are missing, closed to other accounts.
pub fn create(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// The account this process runs as: the owner of what it makes.
pub fn own_uid(own_folder: &Path) -> io::Result<u32> {
    Ok(fs::metadata(own_folder)?.uid())
}

/// Fails unless `path` belongs to `uid` and gives no rights to anybody else.
pub fn only_ours(path: &Path, uid: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is open to other accounts", path.display()),
        ));
    }
    Ok(())
}

/// Fails unless only `uid` can get into `folder`, and nobody else can put another folder in its place.
pub fn check(folder: &Path, uid: u32) -> Result<(), Error> {
    let folder = folder.canonicalize()?;
    let open = |why: &str| {
        Error::other(format!(
            "{} {why}, so a vault in it would not be private; use a folder in ~/vvault, or one that only you can open \
             (chmod 700)",
            folder.display()
        ))
    };
    if only_ours(&folder, uid).is_err() {
        return Err(open("can be opened by other accounts"));
    }
    if MountTable::read()?.ignores_owners(&folder) != Some(false) {
        return Err(open("is on a disk that ignores who owns a folder"));
    }
    if !allowed(&folder)?.is_empty() {
        return Err(open("has an access list that lets others in"));
    }
    match replaceable_at(&folder, uid, None)? {
        Some(above) => Err(open(&format!(
            "can be replaced by other accounts, as {} is open to them",
            above.display()
        ))),
        None => Ok(()),
    }
}

/// The first folder above `path` in which another account can put something else in place of what leads to it. Members
/// of `trusted_group` may write there.
pub fn replaceable_at(
    path: &Path,
    uid: u32,
    trusted_group: Option<u32>,
) -> io::Result<Option<PathBuf>> {
    for above in path.ancestors().skip(1) {
        let metadata = fs::metadata(above)?;
        let mode = metadata.permissions().mode();
        let others = match trusted_group == Some(metadata.gid()) {
            true => 0o002,
            false => 0o022,
        };
        let written_by_others = mode & others != 0 && mode & STICKY == 0;
        let list_lets_others = allowed(above)?
            .iter()
            .any(|entry| REPLACES.iter().any(|right| entry.contains(right)));
        if written_by_others || list_lets_others || ![0, uid].contains(&metadata.uid()) {
            return Ok(Some(above.to_owned()));
        }
    }
    Ok(None)
}

/// Whether the access list of `path` lets somebody write to it, replace it or take it away.
pub fn lets_others_change(path: &Path) -> io::Result<bool> {
    Ok(allowed(path)?.iter().any(|entry| {
        entry.contains("append") || REPLACES.iter().any(|right| entry.contains(right))
    }))
}

/// The entries of the access list of `path` that give rights.
fn allowed(path: &Path) -> io::Result<Vec<String>> {
    let listing = run(LS, &["-lde", text(path)?])?;
    Ok(allowing(&listing))
}

fn allowing(listing: &str) -> Vec<String> {
    let entry = |line: &str| {
        let (number, rest) = line.trim_start().split_once(": ")?;
        let is_entry = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
        (is_entry && rest.contains(" allow ")).then(|| rest.to_owned())
    };
    listing.lines().skip(1).filter_map(entry).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn only_a_closed_folder_in_closed_hands_passes() {
        let above = std::env::temp_dir().join(format!("vvault-private-{}", std::process::id()));
        let folder = above.join("in between/folder");
        create(&folder).unwrap();
        let uid = own_uid(&folder).unwrap();
        check(&folder, uid).unwrap();
        assert!(check(&folder, uid + 1).is_err());

        for open in [0o755, 0o710, 0o701] {
            mode(&folder, open);
            let error = check(&folder, uid).unwrap_err();
            assert!(error.message.contains("chmod 700"), "{error}");
        }
        mode(&folder, 0o700);

        // Somebody who can write above could rename the folder and put an own one there.
        mode(&above, 0o777);
        assert!(check(&folder, uid).is_err());
        mode(&above, 0o1777);
        check(&folder, uid).unwrap();
        mode(&above, 0o700);

        for (path, right) in [(&folder, "list,search"), (&above, "add_subdirectory")] {
            let list = |change: &str, entry: &str| {
                run("/bin/chmod", &[change, entry, text(path).unwrap()]).unwrap()
            };
            let entry = format!("everyone allow {right}");
            list("+a", &entry);
            assert!(check(&folder, uid).is_err(), "{entry}");
            list("-a", &entry);
        }
        check(&folder, uid).unwrap();
        fs::remove_dir_all(&above).unwrap();
    }

    #[test]
    fn reads_the_access_list() {
        let listing = "drwx------+ 3 a  staff  96 Dec 26 10:00 /a 1: x allow y
 0: group:everyone deny delete
 1: user:b allow list,search
";
        assert_eq!(allowing(listing), ["user:b allow list,search"]);
    }
}
