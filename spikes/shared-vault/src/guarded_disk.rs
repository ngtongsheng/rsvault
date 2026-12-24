//! A disk that shows its filesystem only while its owner mounts it.
//!
//! macOS lets whoever sits at the console unmount the volume of another user and mount it again elsewhere. A
//! mounted filesystem does not need its boot region any more, so that is hidden once the owner has it open, and
//! a second mount finds nothing. They can also have the disk erased. So once the volume is no longer mounted for
//! its owner, nothing is written.

use std::io;

use crate::block::{BLOCK_SIZE, BlockDevice};

/// exFAT's main and backup boot regions, 12 sectors each, at the start of the partition.
const BOOT_REGIONS: u64 = 24;
/// The bytes of the main boot sector that a mounted exFAT changes: VolumeFlags and PercentInUse.
const CHANGED_WHILE_MOUNTED: [usize; 3] = [106, 107, 112];
const VOLUME_FLAGS: usize = 106;
/// Set while a mounted volume has changes that are not complete on the disk.
const VOLUME_DIRTY: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The partition table; the partition cannot be read or written.
    NoPartition,
    Everything,
    /// All but the boot regions, which read as zeros and keep their content. Written only while mounted.
    NoBootRegion,
}

/// Whether the volume is mounted for its owner.
pub type IsMounted = Box<dyn Fn() -> bool + Send>;

pub struct GuardedDisk<D> {
    disk: D,
    partition_start: u64,
    shown: Shown,
    is_mounted: IsMounted,
    /// The volume's own dirty mark. An unmount clears it, so while it is set there is no need to ask `is_mounted`.
    dirty: bool,
}

impl<D: BlockDevice> GuardedDisk<D> {
    pub fn new(mut disk: D, shown: Shown, is_mounted: IsMounted) -> io::Result<Self> {
        let mut mbr = [0; BLOCK_SIZE];
        disk.read_blocks(0, &mut mbr)?;
        let start = u32::from_le_bytes([mbr[454], mbr[455], mbr[456], mbr[457]]);
        if mbr[510..] != [0x55, 0xaa] || start == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no MBR partition on the disk",
            ));
        }
        Ok(Self {
            disk,
            partition_start: start.into(),
            shown,
            is_mounted,
            dirty: false,
        })
    }

    pub fn show(&mut self, shown: Shown) {
        self.shown = shown;
    }

    /// The blocks that read as zeros now.
    fn hidden(&self) -> std::ops::Range<u64> {
        let start = self.partition_start;
        match self.shown {
            Shown::NoPartition => start..u64::MAX,
            Shown::Everything => start..start,
            Shown::NoBootRegion => start..start + BOOT_REGIONS,
        }
    }

    /// Whether `buf` may be written at `lba`.
    fn may_write(&mut self, lba: u64, buf: &[u8]) -> io::Result<bool> {
        match self.shown {
            Shown::NoPartition => return Ok(false),
            Shown::Everything => return Ok(true),
            Shown::NoBootRegion => {}
        }
        if !self.dirty && !(self.is_mounted)() {
            return Ok(false);
        }
        for (lba, block) in (lba..).zip(buf.chunks(BLOCK_SIZE)) {
            if lba < self.partition_start + BOOT_REGIONS && !self.keeps_boot_region(lba, block)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `block` changes nothing at `lba` but what a mounted exFAT has to.
    fn keeps_boot_region(&mut self, lba: u64, block: &[u8]) -> io::Result<bool> {
        let mut stored = [0; BLOCK_SIZE];
        self.disk.read_blocks(lba, &mut stored)?;
        if lba == self.partition_start {
            for byte in CHANGED_WHILE_MOUNTED {
                stored[byte] = block[byte];
            }
        }
        Ok(stored == *block)
    }
}

impl<D: BlockDevice> BlockDevice for GuardedDisk<D> {
    fn block_count(&self) -> u64 {
        self.disk.block_count()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        // An error, not zeros: those would stay in the caches of macOS.
        if self.shown == Shown::NoPartition && lba >= self.partition_start {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the partition is not shown yet",
            ));
        }
        self.disk.read_blocks(lba, buf)?;
        let hidden = self.hidden();
        for (lba, block) in (lba..).zip(buf.chunks_mut(BLOCK_SIZE)) {
            if hidden.contains(&lba) {
                block.fill(0);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        if !self.may_write(lba, buf)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refused to write {} bytes at sector {lba}", buf.len()),
            ));
        }
        self.disk.write_blocks(lba, buf)?;
        if let Some(boot) = self.partition_start.checked_sub(lba)
            && let Some(sector) = buf.chunks(BLOCK_SIZE).nth(boot as usize)
        {
            self.dirty = sector[VOLUME_FLAGS] & VOLUME_DIRTY != 0;
            eprintln!("volume flags {:#x}", sector[VOLUME_FLAGS]);
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const START: u64 = 2;

    struct MemoryDisk(Vec<u8>);

    impl BlockDevice for MemoryDisk {
        fn block_count(&self) -> u64 {
            (self.0.len() / BLOCK_SIZE) as u64
        }

        fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
            let start = lba as usize * BLOCK_SIZE;
            buf.copy_from_slice(&self.0[start..start + buf.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
            let start = lba as usize * BLOCK_SIZE;
            self.0[start..start + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn disk(shown: Shown) -> GuardedDisk<MemoryDisk> {
        mountable_disk(shown, Arc::new(AtomicBool::new(true)))
    }

    /// Every sector is filled with its number; sector 0 is an MBR.
    fn mountable_disk(shown: Shown, mounted: Arc<AtomicBool>) -> GuardedDisk<MemoryDisk> {
        let mut bytes: Vec<u8> = (0..32).flat_map(|lba| [lba; BLOCK_SIZE]).collect();
        bytes[454..458].copy_from_slice(&(START as u32).to_le_bytes());
        bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
        let is_mounted = Box::new(move || mounted.load(Ordering::SeqCst));
        GuardedDisk::new(MemoryDisk(bytes), shown, is_mounted).unwrap()
    }

    /// The first byte of every sector, read in one go.
    fn seen(disk: &mut GuardedDisk<MemoryDisk>) -> Vec<u8> {
        let mut bytes = vec![0; 32 * BLOCK_SIZE];
        disk.read_blocks(0, &mut bytes).unwrap();
        bytes.iter().step_by(BLOCK_SIZE).copied().collect()
    }

    #[test]
    fn hides_the_partition_then_only_its_boot_regions() {
        let mut disk = disk(Shown::NoPartition);
        let mut expected = vec![0; 32];
        expected[1] = 1;
        assert_eq!(seen(&mut disk), expected);
        assert!(disk.read_blocks(START, &mut [0; BLOCK_SIZE]).is_err());

        disk.show(Shown::Everything);
        assert_eq!(seen(&mut disk), (0..32).collect::<Vec<u8>>());

        disk.show(Shown::NoBootRegion);
        expected.splice(26.., 26..32);
        assert_eq!(seen(&mut disk), expected);
    }

    #[test]
    fn refuses_every_write_to_a_hidden_partition() {
        let mut disk = disk(Shown::NoPartition);
        assert!(disk.write_blocks(START, &[2; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(31, &[0xee; BLOCK_SIZE]).is_err());
        disk.show(Shown::Everything);
        assert_eq!(seen(&mut disk), (0..32).collect::<Vec<u8>>());
    }

    #[test]
    fn a_hidden_boot_sector_takes_only_the_flags_of_a_mounted_volume() {
        let mut disk = disk(Shown::NoBootRegion);
        let mut dirty = [START as u8; BLOCK_SIZE];
        dirty[106] = 0xaa;
        disk.write_blocks(START, &dirty).unwrap();
        // A formatted, a zeroed and a renumbered sector, and one that reaches in from the sector before.
        assert!(disk.write_blocks(START, &[0xee; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(START, &[0; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(START + 12, &dirty).is_err());
        assert!(disk.write_blocks(1, &[0; 2 * BLOCK_SIZE]).is_err());
        disk.write_blocks(26, &[0xee; BLOCK_SIZE]).unwrap();

        disk.show(Shown::Everything);
        let mut stored = [0; BLOCK_SIZE];
        disk.read_blocks(START, &mut stored).unwrap();
        assert_eq!(stored, dirty);
        let mut expected: Vec<u8> = (0..32).collect();
        expected[26] = 0xee;
        assert_eq!(seen(&mut disk), expected);
    }

    #[test]
    fn takes_no_writes_once_unmounted() {
        let mounted = Arc::new(AtomicBool::new(true));
        let mut disk = mountable_disk(Shown::NoBootRegion, Arc::clone(&mounted));
        let mut flags = [START as u8; BLOCK_SIZE];
        flags[VOLUME_FLAGS] = VOLUME_DIRTY;
        disk.write_blocks(START, &flags).unwrap();
        // The unmount: the last data is still on its way, then the mark is cleared.
        mounted.store(false, Ordering::SeqCst);
        disk.write_blocks(30, &[0xee; BLOCK_SIZE]).unwrap();
        flags[VOLUME_FLAGS] = 0;
        disk.write_blocks(START, &flags).unwrap();

        assert!(disk.write_blocks(31, &[0xee; BLOCK_SIZE]).is_err());
        flags[VOLUME_FLAGS] = VOLUME_DIRTY;
        assert!(disk.write_blocks(START, &flags).is_err());
        mounted.store(true, Ordering::SeqCst);
        disk.write_blocks(31, &[0xee; BLOCK_SIZE]).unwrap();
    }

    #[test]
    fn the_partition_table_stays() {
        let mut disk = disk(Shown::NoBootRegion);
        assert!(disk.write_blocks(0, &[0; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(1, &[0; BLOCK_SIZE]).is_err());
    }
}
