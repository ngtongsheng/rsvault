//! The service's log, in a folder that only SYSTEM and Administrators can open, since its lines name vaults and paths.
//! It rolls once, so it never takes more than about twice `MAX_FILE`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE: u64 = 1 << 20;
const MAX_LINE: usize = 1 << 10;

pub struct ServiceLog {
    folder: PathBuf,
    writing: Mutex<()>,
}

impl ServiceLog {
    /// `folder` is the installer's: it is never created here, as it would not get the installer's access list.
    pub fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            writing: Mutex::new(()),
        }
    }

    /// Appends one line. A failed log write has nowhere better to go, so it is dropped.
    pub fn write(&self, text: &str) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.append(&log_line(&format!("{secs} {text}"))).ok();
    }

    fn append(&self, line: &str) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.folder.join("service.log");
        let len = fs::metadata(&path).map_or(0, |file| file.len());
        if len + line.len() as u64 > MAX_FILE {
            fs::rename(&path, self.folder.join("service.log.1"))?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        file.write_all(line.as_bytes())
    }
}

/// One line of at most `MAX_LINE` bytes. Control characters are escaped: an error text can hold a path the client
/// chose, which must not be able to forge another line.
fn log_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len().min(MAX_LINE));
    for c in text.chars() {
        let escaped = if c.is_control() {
            c.escape_default().to_string()
        } else {
            c.to_string()
        };
        if line.len() + escaped.len() >= MAX_LINE {
            break;
        }
        line.push_str(&escaped);
    }
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("rsvault-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn k_log_rolls_once_and_stays_under_the_limit() {
        let folder = folder("log-rolls");
        fs::create_dir(&folder).unwrap();
        let log = ServiceLog::new(folder.clone());
        let text = "x".repeat(MAX_LINE);
        for _ in 0..3 * MAX_FILE as usize / MAX_LINE {
            log.write(&text);
        }
        log.write("last");
        let mut files: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| (entry.file_name(), entry.metadata().unwrap().len()))
            .collect();
        files.sort();
        let newest = fs::read_to_string(folder.join("service.log")).unwrap();
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files.iter().all(|(_, len)| *len <= MAX_FILE), "{files:?}");
        assert!(newest.ends_with(" last\n"));
    }

    #[test]
    fn k_log_escapes_and_cuts_a_line() {
        assert_eq!(
            log_line("on a: x\r\n9 off b\u{1b}[2J"),
            "on a: x\\r\\n9 off b\\u{1b}[2J\n"
        );
        let cut = log_line(&"\u{e9}".repeat(MAX_LINE));
        assert!(cut.len() <= MAX_LINE && cut.ends_with("\u{e9}\n"));
    }

    #[test]
    fn k_log_writes_nothing_without_its_folder() {
        let folder = folder("log-missing");
        ServiceLog::new(folder.clone()).write("lost");
        assert!(!folder.exists());
    }
}
