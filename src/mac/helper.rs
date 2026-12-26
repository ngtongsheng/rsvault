//! The programs that come with this one, next to it: found also when it was started through a link, and refused if another
//! account could have put them there or could change them. `on` hands one of them the password.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::commands::{ID, run};
use super::private_folder;

/// `admin`, whose members can write `/Applications` and change any program there is.
const ADMINISTRATORS: u32 = 80;

/// The program `name` in the folder of the running one.
pub fn find(name: &str) -> io::Result<PathBuf> {
    let path = folder(&std::env::current_exe()?.canonicalize()?).join(name);
    let uid = run(ID, &["-u"])?.trim().parse().map_err(io::Error::other)?;
    check(&path, uid)?;
    Ok(path)
}

#[cfg(not(test))]
fn folder(running: &Path) -> &Path {
    running.parent().unwrap_or(running)
}

/// Cargo runs unit tests from a folder further down than the programs.
#[cfg(test)]
fn folder(running: &Path) -> &Path {
    let has_programs = |folder: &&Path| folder.join("vvault-mount-guard").exists();
    running.ancestors().find(has_programs).unwrap_or(running)
}

/// Ours: a file, not a link, that belongs to `uid` or to root and that only its owner can change, and the same for the
/// folder it is in, as whoever can write there can put another file in its place. Nor can anybody but an administrator
/// put something else in place of a folder further up.
fn check(path: &Path, uid: u32) -> io::Result<()> {
    let refuse = |kind, why: &str| {
        Err(io::Error::new(
            kind,
            format!("{} {why}; install Vault again", path.display()),
        ))
    };
    let file = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return refuse(e.kind(), "is missing"),
        file => file?,
    };
    if !file.is_file() {
        return refuse(io::ErrorKind::PermissionDenied, "is not a program of Vault");
    }
    let Some(folder) = path.parent() else {
        return refuse(io::ErrorKind::NotFound, "is not in a folder");
    };
    for (entry, metadata) in [(path, file), (folder, fs::symlink_metadata(folder)?)] {
        if ![0, uid].contains(&metadata.uid())
            || metadata.mode() & 0o022 != 0
            || private_folder::lets_others_change(entry)?
        {
            return refuse(
                io::ErrorKind::PermissionDenied,
                "could have been changed by another account, so it is not run",
            );
        }
    }
    if let Some(above) = private_folder::replaceable_at(folder, uid, Some(ADMINISTRATORS))? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} could be replaced by another account, as {} is open to them, so it is not run; move Vault to \
                 /Applications",
                path.display(),
                above.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::super::commands::text;
    use super::*;

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn only_a_program_that_no_other_account_can_change_is_run() {
        let folder = std::env::temp_dir().join(format!("vvault-helper-{}", std::process::id()));
        private_folder::create(&folder).unwrap();
        let program = folder.join("helper");
        let uid = private_folder::own_uid(&folder).unwrap();
        let missing = check(&program, uid).unwrap_err();
        assert!(missing.to_string().contains("is missing"), "{missing}");

        fs::write(&program, "").unwrap();
        mode(&program, 0o755);
        check(&program, uid).unwrap();
        assert!(check(&program, uid + 1).is_err(), "of another account");

        for path in [&program, &folder] {
            for open in [0o775, 0o757] {
                mode(path, open);
                assert!(check(&program, uid).is_err(), "{open:o}");
            }
            mode(path, 0o755);
            let list = |change: &str| {
                let entry = "everyone allow write";
                run("/bin/chmod", &[change, entry, text(path).unwrap()]).unwrap()
            };
            list("+a");
            assert!(check(&program, uid).is_err(), "access list");
            list("-a");
        }
        check(&program, uid).unwrap();

        let link = folder.join("link");
        symlink(&program, &link).unwrap();
        assert!(check(&link, uid).is_err(), "a link");
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn rm_06_a_program_in_a_folder_that_others_can_replace_is_not_run() {
        let above = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vvault-app-{}", std::process::id()));
        let folder = above.join("Vault.app/Contents/MacOS");
        private_folder::create(&folder).unwrap();
        let program = folder.join("helper");
        fs::write(&program, "").unwrap();
        mode(&program, 0o755);
        let uid = private_folder::own_uid(&folder).unwrap();
        check(&program, uid).unwrap();

        for further_up in [&above, &above.join("Vault.app")] {
            for open in [0o777, 0o775] {
                mode(further_up, open);
                let refused = check(&program, uid).unwrap_err().to_string();
                let named = format!("as {} is open", further_up.display());
                assert!(refused.contains(&named), "{open:o}: {refused}");
            }
            mode(further_up, 0o755);
        }
        // Whoever can write there cannot take away what belongs to others.
        mode(&above, 0o1777);
        check(&program, uid).unwrap();
        fs::remove_dir_all(&above).unwrap();
    }

    #[test]
    fn administrators_may_write_the_folder_of_all_apps() {
        let apps = Path::new("/Applications");
        let app = apps.join("Vault.app");
        assert_eq!(fs::metadata(apps).unwrap().gid(), ADMINISTRATORS);
        let open_to = |group| private_folder::replaceable_at(&app, 0, group).unwrap();
        assert_eq!(open_to(Some(ADMINISTRATORS)), None);
        assert_eq!(open_to(None).as_deref(), Some(apps));
    }
}
