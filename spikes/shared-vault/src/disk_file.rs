//! Byte ranges over a block device, for a file server: requests need not start or end on a sector.

use std::io;

use crate::block::{BLOCK_SIZE, BlockDevice};

const SECTOR: u64 = BLOCK_SIZE as u64;

/// A disk addressed by byte offset, like a raw image file.
pub struct DiskFile<D> {
    disk: D,
}

impl<D: BlockDevice> DiskFile<D> {
    pub fn new(disk: D) -> Self {
        Self { disk }
    }

    pub fn device(&mut self) -> &mut D {
        &mut self.disk
    }

    fn len(&self) -> u64 {
        self.disk.block_count() * SECTOR
    }

    /// Reads up to `len` bytes at `offset`; fewer at the end of the disk, none past it.
    pub fn read(&mut self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let end = offset.saturating_add(len as u64).min(self.len());
        if offset >= end {
            return Ok(Vec::new());
        }
        let first = offset / SECTOR;
        let mut sectors = self.read_sectors(first, end.div_ceil(SECTOR) - first)?;
        sectors.truncate((end - first * SECTOR) as usize);
        sectors.drain(..(offset - first * SECTOR) as usize);
        Ok(sectors)
    }

    /// Writes all of `bytes` at `offset`, or fails if they reach past the end of the disk.
    pub fn write(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= self.len())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write past the end of the disk",
                )
            })?;
        if bytes.is_empty() {
            return Ok(());
        }
        let whole_sectors = offset.is_multiple_of(SECTOR) && end.is_multiple_of(SECTOR);
        if whole_sectors {
            return self.disk.write_blocks(offset / SECTOR, bytes);
        }
        let first = offset / SECTOR;
        let mut sectors = self.read_sectors(first, end.div_ceil(SECTOR) - first)?;
        let start = (offset - first * SECTOR) as usize;
        sectors[start..start + bytes.len()].copy_from_slice(bytes);
        self.disk.write_blocks(first, &sectors)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }

    fn read_sectors(&mut self, first: u64, count: u64) -> io::Result<Vec<u8>> {
        let mut sectors = vec![0; count as usize * BLOCK_SIZE];
        self.disk.read_blocks(first, &mut sectors)?;
        Ok(sectors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryDisk {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl BlockDevice for MemoryDisk {
        fn block_count(&self) -> u64 {
            self.bytes.len() as u64 / SECTOR
        }

        fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
            let start = lba as usize * BLOCK_SIZE;
            buf.copy_from_slice(&self.bytes[start..start + buf.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
            assert!(buf.len().is_multiple_of(BLOCK_SIZE));
            let start = lba as usize * BLOCK_SIZE;
            self.bytes[start..start + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    fn numbered() -> (Vec<u8>, DiskFile<MemoryDisk>) {
        let bytes: Vec<u8> = (0..4 * BLOCK_SIZE).map(|i| (i % 251) as u8).collect();
        (
            bytes.clone(),
            DiskFile::new(MemoryDisk { bytes, flushes: 0 }),
        )
    }

    #[test]
    fn reads_any_byte_range_and_stops_at_the_end() {
        let (bytes, mut disk) = numbered();
        for (offset, len) in [
            (0, 2048),
            (512, 512),
            (1, 1),
            (500, 600),
            (511, 2),
            (1537, 511),
        ] {
            assert_eq!(
                disk.read(offset as u64, len).unwrap(),
                bytes[offset..offset + len]
            );
        }
        assert_eq!(disk.read(2000, 512).unwrap(), bytes[2000..]);
        assert!(disk.read(2048, 512).unwrap().is_empty());
        assert!(disk.read(u64::MAX, 512).unwrap().is_empty());
    }

    #[test]
    fn writes_any_byte_range_and_leaves_the_rest() {
        for (offset, len) in [
            (0, 2048),
            (512, 512),
            (1, 1),
            (500, 600),
            (511, 2),
            (1537, 511),
        ] {
            let (mut bytes, mut disk) = numbered();
            disk.write(offset as u64, &vec![0xee; len]).unwrap();
            bytes[offset..offset + len].fill(0xee);
            assert_eq!(disk.device().bytes, bytes, "{len} bytes at {offset}");
        }
    }

    #[test]
    fn refuses_a_write_past_the_end() {
        let (bytes, mut disk) = numbered();
        assert!(disk.write(2047, &[1, 2]).is_err());
        assert!(disk.write(u64::MAX, &[1, 2]).is_err());
        assert_eq!(disk.device().bytes, bytes);
    }

    #[test]
    fn a_flush_reaches_the_disk() {
        let (_, mut disk) = numbered();
        disk.flush().unwrap();
        assert_eq!(disk.device().flushes, 1);
    }
}
