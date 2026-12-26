//! Opening and making the file of a vault. Its folder may be one that other accounts can write.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Opens a vault file for reading, and with `write` also for writing. Anything but a file is refused, and not waited
/// for: opening a named pipe would otherwise last until somebody writes to it.
pub fn open_vault_file(path: &Path, write: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    system::do_not_wait(&mut options);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "is not a file"));
    }
    Ok(file)
}

/// Makes the file at `path`, which must not exist. On a Mac only its owner can open it.
pub fn create_vault_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    system::only_for_the_owner(&mut options);
    options.open(path)
}

#[cfg(unix)]
mod system {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    /// `O_NONBLOCK`, which means nothing for a file.
    #[cfg(target_os = "macos")]
    const NONBLOCK: i32 = 0x0004;
    #[cfg(not(target_os = "macos"))]
    const NONBLOCK: i32 = 0x0800;

    pub fn do_not_wait(options: &mut OpenOptions) {
        options.custom_flags(NONBLOCK);
    }

    pub fn only_for_the_owner(options: &mut OpenOptions) {
        options.mode(0o600);
    }
}

/// Windows has no pipes among its files, and a new file gets the access list of its folder.
#[cfg(not(unix))]
mod system {
    use std::fs::OpenOptions;

    pub fn do_not_wait(_options: &mut OpenOptions) {}

    pub fn only_for_the_owner(_options: &mut OpenOptions) {}
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use super::*;

    #[test]
    fn rm_01_only_the_owner_can_open_a_new_vault_file() {
        let path = std::env::temp_dir().join(format!("vvault-mode-{}", std::process::id()));
        create_vault_file(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(create_vault_file(&path).is_err(), "it exists");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rm_09_a_pipe_or_a_folder_is_refused_at_once() {
        let dir = std::env::temp_dir().join(format!("vvault-pipe-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let pipe = dir.join("a.rsv");
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        // Without the flag this test would not end.
        for (path, write) in [(&pipe, false), (&pipe, true), (&dir, false)] {
            let error = open_vault_file(path, write).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
