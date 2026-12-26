//! Block storage behind the iSCSI target. The target only sees `BlockDevice`, so the encrypted
//! device can replace the plain file without touching the protocol code.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Logical block size exposed to Windows.
pub const BLOCK_SIZE: usize = 512;

pub trait BlockDevice {
    fn block_count(&self) -> u64;
    /// Fills `buf` (a whole number of blocks) starting at `lba`.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Writes `buf` (a whole number of blocks) starting at `lba`.
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
    /// An initiator has logged in and has not sent a command yet. An error ends its connection.
    fn logged_in(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A plain backing file; its length is the disk size.
pub struct FileDevice {
    file: File,
    blocks: u64,
}

impl FileDevice {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::new(OpenOptions::new().read(true).write(true).open(path)?)
    }

    /// Wraps a file already open for read and write.
    pub fn new(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        if len == 0 || len % BLOCK_SIZE as u64 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("backing file length {len} is not a positive multiple of {BLOCK_SIZE}"),
            ));
        }
        Ok(Self {
            file,
            blocks: len / BLOCK_SIZE as u64,
        })
    }

    fn seek_to(&mut self, lba: u64, len: usize) -> io::Result<()> {
        let blocks = (len / BLOCK_SIZE) as u64;
        let in_range = len.is_multiple_of(BLOCK_SIZE)
            && lba
                .checked_add(blocks)
                .is_some_and(|end| end <= self.blocks);
        if !in_range {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{len} bytes at lba {lba} fall outside {} blocks",
                    self.blocks
                ),
            ));
        }
        self.file.seek(SeekFrom::Start(lba * BLOCK_SIZE as u64))?;
        Ok(())
    }
}

impl BlockDevice for FileDevice {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.seek_to(lba, buf.len())?;
        self.file.read_exact(buf)
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        self.seek_to(lba, buf.len())?;
        self.file.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, len: u64) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
        File::create(&path).unwrap().set_len(len).unwrap();
        path
    }

    #[test]
    fn file_device_round_trips_blocks() {
        let path = temp_file("roundtrip", 8 * BLOCK_SIZE as u64);
        let mut device = FileDevice::open(&path).unwrap();
        assert_eq!(device.block_count(), 8);

        let written: Vec<u8> = (0..2 * BLOCK_SIZE).map(|i| (i % 251) as u8).collect();
        device.write_blocks(6, &written).unwrap();
        let mut read = vec![0; written.len()];
        device.read_blocks(6, &mut read).unwrap();
        assert_eq!(read, written);

        assert!(device.read_blocks(7, &mut read).is_err());
        drop(device);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn file_device_rejects_partial_block_length() {
        let path = temp_file("partial", 1000);
        assert!(FileDevice::open(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
