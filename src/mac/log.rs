//! What one opening of a vault did and when: a file in its run folder, gone once the vault is off. It never holds
//! passwords, keys or content.

use std::fmt::Arguments;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Clone)]
pub struct Log(Arc<File>);

impl Log {
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(path)?;
        Ok(Self(Arc::new(file)))
    }

    /// The same file, for a program that reports by itself.
    pub fn file(&self) -> io::Result<File> {
        self.0.try_clone()
    }

    pub fn line(&self, text: Arguments<'_>) {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let line = format!(
            "server {}.{:03}: {text}\n",
            now.as_secs(),
            now.subsec_millis()
        );
        // A full disk must not turn the vault off.
        let _ = (&*self.0).write_all(line.as_bytes());
    }
}
