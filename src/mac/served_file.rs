//! The file of a vault that is on. macOS lets whoever can write its folder put another file in its place, and what is
//! written from then on goes to a file that has no name any more and ends with the process that has it open.

use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::private_folder;
use crate::vault;

const CHUNK: usize = 1 << 20;

/// The open file, and the path it was opened by.
pub struct ServedFile {
    path: PathBuf,
    file: File,
}

impl ServedFile {
    pub fn new(path: &Path, file: &File) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            file: file.try_clone()?,
        })
    }

    /// Makes sure that the data is in a file with a name: if the path leads to another file or to none, saves the open
    /// one in `folder` under a new name. What to tell the owner then, or `None` if all is well.
    pub fn keep(&self, vault: &str, folder: &Path) -> Option<String> {
        if self.is_in_place() {
            return None;
        }
        let gone = format!(
            "the vault file {} was replaced or taken away while {vault} was on",
            self.path.display()
        );
        Some(match self.save(vault, folder) {
            Ok(saved) => format!(
                "{gone}; the vault with your last changes is saved as {}. Add it with `vvault add`, and look at both \
                 before you delete one",
                saved.display()
            ),
            Err(e) => format!(
                "{gone}, and saving the vault with your last changes in {} failed, so they are lost: {e}",
                folder.display()
            ),
        })
    }

    fn is_in_place(&self) -> bool {
        // A path that cannot be looked at leads the owner nowhere either.
        match (fs::metadata(&self.path), self.file.metadata()) {
            (Ok(there), Ok(open)) => (there.dev(), there.ino()) == (open.dev(), open.ino()),
            _ => false,
        }
    }

    fn save(&self, vault: &str, folder: &Path) -> io::Result<PathBuf> {
        private_folder::create(folder)?;
        let seconds = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let path = folder.join(format!("{vault}-saved-{seconds}.rsv"));
        let mut copy = vault::create_vault_file(&path)?;
        if let Err(e) = self.copy_to(&mut copy) {
            // Half a vault is of no use, and the disk may be full.
            fs::remove_file(&path)?;
            return Err(e);
        }
        Ok(path)
    }

    /// Leaves out what is all zeros, so that a sparse file stays one.
    fn copy_to(&self, copy: &mut File) -> io::Result<()> {
        let length = self.file.metadata()?.len();
        copy.set_len(length)?;
        let mut chunk = vec![0; CHUNK];
        let mut at = 0;
        while at < length {
            let part = CHUNK.min(usize::try_from(length - at).unwrap_or(CHUNK));
            let chunk = &mut chunk[..part];
            self.file.read_exact_at(chunk, at)?;
            if chunk.iter().any(|&byte| byte != 0) {
                copy.seek(SeekFrom::Start(at))?;
                copy.write_all(chunk)?;
            }
            at += part as u64;
        }
        copy.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rm_05_a_file_that_was_replaced_is_saved_under_another_name() {
        let dir = std::env::temp_dir().join(format!("vvault-served-{}", std::process::id()));
        let own = dir.join("own");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("a.rsv");
        // The last chunk is a short one, and one in the middle is empty.
        let mut content = vec![7; 3 * CHUNK + 512];
        content[CHUNK..2 * CHUNK].fill(0);
        fs::write(&path, &content).unwrap();
        let served = ServedFile::new(&path, &File::open(&path).unwrap()).unwrap();
        assert_eq!(served.keep("a", &own), None);
        assert!(!own.exists());

        let older = dir.join("older.rsv");
        fs::write(&older, "older").unwrap();
        fs::rename(&older, &path).unwrap();
        let told = served.keep("a", &own).unwrap();
        let saved: Vec<PathBuf> = fs::read_dir(&own)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(saved.len(), 1);
        assert!(told.contains(&saved[0].display().to_string()), "{told}");
        assert!(fs::read(&saved[0]).unwrap() == content);
        assert_eq!(fs::metadata(&saved[0]).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"older");
        fs::remove_dir_all(&own).unwrap();

        fs::remove_file(&path).unwrap();
        assert!(served.keep("a", &own).unwrap().contains("is saved as"));
        // Where nothing can be saved, that is said.
        let told = served.keep("a", &dir.join("own/x\0")).unwrap();
        assert!(told.contains("are lost"), "{told}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
