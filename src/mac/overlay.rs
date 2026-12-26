//! Holds the changes of a format or a repair in memory. Another account can have macOS erase a disk that is attached and
//! not mounted, and it cannot be told whose write is whose. So nothing reaches the vault file before the work is done and
//! was looked at.

use std::collections::BTreeMap;
use std::io;

use crate::block::{BLOCK_SIZE, BlockDevice};

#[derive(Default)]
pub struct Overlay {
    sectors: BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>,
}

impl Overlay {
    pub fn write(&mut self, lba: u64, bytes: &[u8]) {
        for (lba, block) in (lba..).zip(bytes.as_chunks::<BLOCK_SIZE>().0) {
            self.sectors.insert(lba, Box::new(*block));
        }
    }

    /// Puts the changes over what was read from the disk at `lba`.
    pub fn cover(&self, lba: u64, read: &mut [u8]) {
        let blocks = (read.len() / BLOCK_SIZE) as u64;
        for (&at, block) in self.sectors.range(lba..lba + blocks) {
            let start = (at - lba) as usize * BLOCK_SIZE;
            read[start..start + BLOCK_SIZE].copy_from_slice(&block[..]);
        }
    }

    /// Writes the changes to `disk`, those of the sectors in `last` after all others and in that order. A crash halfway
    /// leaves a disk that still says it needs the work.
    pub fn commit(mut self, disk: &mut impl BlockDevice, last: &[u64]) -> io::Result<()> {
        let held: Vec<_> = last
            .iter()
            .filter_map(|lba| Some((*lba, self.sectors.remove(lba)?)))
            .collect();
        for (lba, block) in &self.sectors {
            disk.write_blocks(*lba, &block[..])?;
        }
        disk.flush()?;
        for (lba, block) in held {
            disk.write_blocks(lba, &block[..])?;
            disk.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Remembers the order of the writes.
    struct Written(Vec<u64>);

    impl BlockDevice for Written {
        fn block_count(&self) -> u64 {
            100
        }

        fn read_blocks(&mut self, _lba: u64, _buf: &mut [u8]) -> io::Result<()> {
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, _buf: &[u8]) -> io::Result<()> {
            self.0.push(lba);
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn covers_what_was_read_and_commits_the_named_sectors_last() {
        let mut overlay = Overlay::default();
        overlay.write(0, &[1; 2 * BLOCK_SIZE]);
        overlay.write(7, &[7; BLOCK_SIZE]);

        let mut read = [9; 3 * BLOCK_SIZE];
        overlay.cover(1, &mut read);
        assert_eq!(read[..BLOCK_SIZE], [1; BLOCK_SIZE]);
        assert_eq!(read[BLOCK_SIZE..], [9; 2 * BLOCK_SIZE]);

        let mut disk = Written(Vec::new());
        overlay.commit(&mut disk, &[1, 5, 0]).unwrap();
        assert_eq!(disk.0, [7, 1, 0]);
    }
}
