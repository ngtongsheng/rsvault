//! A disk that shows its filesystem only while its owner mounts it.
//!
//! macOS lets whoever sits at the console unmount the volume of another user and mount it again elsewhere. A
//! mounted filesystem does not need its boot region any more, so that is hidden once the owner has it open, and
//! a second mount finds nothing. They can also have the disk erased. So once the volume is no longer mounted for
//! its owner, nothing is written.
//!
//! On macOS 27 only Disk Arbitration mounts exFAT, and it cannot be told for certain whose request it follows. So until
//! the volume is seen mounted for its owner and nowhere else, what the files hold reads as zeros. Not as an error: the
//! layer that attaches the image reads 1 MiB at a time, and an error next to what a mount needs would fail that too.

use std::collections::BTreeSet;
use std::io;
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::exfat_metadata::sectors_for_a_mount;

/// The unit in which macOS reads and caches an attached image, in sectors.
pub const CACHE_UNIT: u64 = (1 << 20) / BLOCK_SIZE as u64;

/// exFAT's main and backup boot regions, 12 sectors each, at the start of the partition.
const BOOT_REGIONS: u64 = 24;
/// The bytes of the main boot sector that a mounted exFAT changes: VolumeFlags and PercentInUse.
const CHANGED_WHILE_MOUNTED: [usize; 3] = [106, 107, 112];
const VOLUME_FLAGS: usize = 106;
/// Set while a mounted volume has changes that are not complete on the disk.
const VOLUME_DIRTY: u8 = 2;

/// How long after the volume was last known to be mounted it may still be written. The last writes of an unmount come
/// when macOS no longer lists the volume, and after the dirty mark is cleared.
const LATE_WRITES: Duration = Duration::from_secs(1);
/// The same while the dirty mark is set. A volume that already had it when it was mounted, after a crash, keeps it.
const LATE_WRITES_DIRTY: Duration = Duration::from_secs(60);

/// Whether the volume is mounted for its owner.
pub type IsMounted = Box<dyn Fn() -> bool + Send>;

/// What the disk shows of the files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Files {
    /// The volume is not known to be mounted for its owner, or caches are not clear yet: zeros.
    Withheld,
    Shown,
    /// The volume was taken away from its owner: errors.
    Gone,
}

pub struct GuardedDisk<D> {
    disk: D,
    partition_start: u64,
    files: Files,
    /// What a mount reads, shown while the files are withheld.
    needed: Vec<Range<u64>>,
    /// The cache units in which something was withheld from a reader.
    withheld: BTreeSet<u64>,
    /// The boot regions read as zeros and keep their content, and the disk is written only while mounted.
    closed: bool,
    is_mounted: IsMounted,
    /// The volume's own dirty mark. An unmount clears it, so while it is set `is_mounted` is asked only now and then.
    dirty: bool,
    last_mounted: Instant,
}

impl<D: BlockDevice> GuardedDisk<D> {
    pub fn new(mut disk: D, is_mounted: IsMounted) -> io::Result<Self> {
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
            files: Files::Shown,
            needed: Vec::new(),
            withheld: BTreeSet::new(),
            closed: false,
            is_mounted,
            dirty: false,
            last_mounted: Instant::now(),
        })
    }

    /// The volume is mounted for its owner: hides the boot regions from now on, and takes the writes of the volume. It has
    /// some at once, which hold up reads of the same cache unit, so they cannot wait until the files are shown.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Whether the volume was not closed properly, so that macOS repairs it before a mount.
    pub fn needs_repair(&mut self) -> io::Result<bool> {
        let mut boot = [0; BLOCK_SIZE];
        self.disk.read_blocks(self.partition_start, &mut boot)?;
        Ok(boot[VOLUME_FLAGS] & VOLUME_DIRTY != 0)
    }

    /// Shows only what a mount needs until `show_files`.
    pub fn withhold_files(&mut self) -> io::Result<()> {
        self.needed = sectors_for_a_mount(&mut self.disk, self.partition_start)?;
        self.files = Files::Withheld;
        Ok(())
    }

    /// Shows the files, unless the volume was taken away meanwhile. Returns the cache units that may still hold zeros in
    /// their place.
    pub fn show_files(&mut self) -> io::Result<BTreeSet<u64>> {
        if self.files == Files::Gone {
            return Err(io::Error::other("the volume was taken away"));
        }
        self.files = Files::Shown;
        Ok(std::mem::take(&mut self.withheld))
    }

    /// The volume is no longer mounted for its owner: nothing of it is shown from now on.
    pub fn take_away(&mut self) {
        self.files = Files::Gone;
    }

    /// Whether `lba` holds what a mount does not need: files, folders below the first, and what is outside of the volume.
    fn holds_files(&self, lba: u64) -> bool {
        lba != 0 && !self.needed.iter().any(|needed| needed.contains(&lba))
    }

    /// Whether `buf` may be written at `lba`.
    fn may_write(&mut self, lba: u64, buf: &[u8]) -> io::Result<bool> {
        if self.files == Files::Withheld && !self.closed {
            // A mount marks the volume as in use. Anything else is for the owner's volume to write, once it is known.
            for (lba, block) in (lba..).zip(buf.chunks(BLOCK_SIZE)) {
                if !self.keeps_boot_region(lba, block)? {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
            }
            return Ok(true);
        }
        if !self.closed {
            return Ok(true);
        }
        let late = match self.dirty {
            true => LATE_WRITES_DIRTY,
            false => LATE_WRITES,
        };
        if self.last_mounted.elapsed() >= late {
            if !(self.is_mounted)() {
                return Ok(false);
            }
            self.last_mounted = Instant::now();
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
        if self.files == Files::Gone {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refused to read: the volume was taken away",
            ));
        }
        self.disk.read_blocks(lba, buf)?;
        let hidden = self.partition_start..self.partition_start + BOOT_REGIONS;
        for (lba, block) in (lba..).zip(buf.chunks_mut(BLOCK_SIZE)) {
            if self.closed && hidden.contains(&lba) {
                block.fill(0);
            }
            if self.files == Files::Withheld && self.holds_files(lba) {
                block.fill(0);
                self.withheld.insert(lba / CACHE_UNIT);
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
            self.last_mounted = Instant::now();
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

    fn disk() -> GuardedDisk<MemoryDisk> {
        mountable_disk(Arc::new(AtomicBool::new(true)))
    }

    /// Every sector is filled with its number; sector 0 is an MBR.
    fn mountable_disk(mounted: Arc<AtomicBool>) -> GuardedDisk<MemoryDisk> {
        let mut bytes: Vec<u8> = (0..32).flat_map(|lba| [lba; BLOCK_SIZE]).collect();
        bytes[454..458].copy_from_slice(&(START as u32).to_le_bytes());
        bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
        let is_mounted = Box::new(move || mounted.load(Ordering::SeqCst));
        GuardedDisk::new(MemoryDisk(bytes), is_mounted).unwrap()
    }

    /// The first byte of every sector, read in one go.
    fn seen(disk: &mut GuardedDisk<MemoryDisk>) -> Vec<u8> {
        let mut bytes = vec![0; 32 * BLOCK_SIZE];
        disk.read_blocks(0, &mut bytes).unwrap();
        bytes.iter().step_by(BLOCK_SIZE).copied().collect()
    }

    #[test]
    fn hides_the_boot_regions_once_closed() {
        let mut disk = disk();
        let mut expected: Vec<u8> = (0..32).collect();
        assert_eq!(seen(&mut disk), expected);

        disk.close();
        expected[2..26].fill(0);
        assert_eq!(seen(&mut disk), expected);
    }

    #[test]
    fn a_hidden_boot_sector_takes_only_the_flags_of_a_mounted_volume() {
        let mut disk = disk();
        disk.close();
        let mut dirty = [START as u8; BLOCK_SIZE];
        dirty[106] = 0xaa;
        disk.write_blocks(START, &dirty).unwrap();
        // A formatted, a zeroed and a renumbered sector, and one that reaches in from the sector before.
        assert!(disk.write_blocks(START, &[0xee; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(START, &[0; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(START + 12, &dirty).is_err());
        assert!(disk.write_blocks(1, &[0; 2 * BLOCK_SIZE]).is_err());
        disk.write_blocks(26, &[0xee; BLOCK_SIZE]).unwrap();

        let stored = &disk.disk.0;
        assert_eq!(stored[2 * BLOCK_SIZE..3 * BLOCK_SIZE], dirty);
        assert_eq!(stored[14 * BLOCK_SIZE], 14);
        assert_eq!(stored[26 * BLOCK_SIZE], 0xee);
    }

    #[test]
    fn takes_no_writes_once_unmounted() {
        let mounted = Arc::new(AtomicBool::new(true));
        let mut disk = mountable_disk(Arc::clone(&mounted));
        disk.close();
        let mut flags = [START as u8; BLOCK_SIZE];
        flags[VOLUME_FLAGS] = VOLUME_DIRTY;
        disk.write_blocks(START, &flags).unwrap();
        // The unmount: the last data comes before and after the mark is cleared.
        mounted.store(false, Ordering::SeqCst);
        disk.last_mounted -= LATE_WRITES;
        disk.write_blocks(30, &[0xee; BLOCK_SIZE]).unwrap();
        flags[VOLUME_FLAGS] = 0;
        disk.write_blocks(START, &flags).unwrap();
        disk.write_blocks(30, &[0xef; BLOCK_SIZE]).unwrap();
        disk.last_mounted -= LATE_WRITES;

        assert!(disk.write_blocks(31, &[0xee; BLOCK_SIZE]).is_err());
        flags[VOLUME_FLAGS] = VOLUME_DIRTY;
        assert!(disk.write_blocks(START, &flags).is_err());
        mounted.store(true, Ordering::SeqCst);
        disk.write_blocks(31, &[0xee; BLOCK_SIZE]).unwrap();

        // A mark that stays does not keep the disk open for good.
        disk.write_blocks(START, &flags).unwrap();
        mounted.store(false, Ordering::SeqCst);
        disk.last_mounted -= LATE_WRITES_DIRTY;
        assert!(disk.write_blocks(31, &[0xee; BLOCK_SIZE]).is_err());
    }

    /// An exFAT volume of 16 sectors at `START`, with clusters of one sector from sector 6 of the disk on: cluster 2 is
    /// the allocation bitmap, 3 the upcase table, 4 and 6 the root folder, 5 a file. Every other sector is 0xff.
    fn exfat_disk() -> GuardedDisk<MemoryDisk> {
        let mut bytes = vec![0xff; 32 * BLOCK_SIZE];
        let mut put = |sector: usize, at: usize, value: &[u8]| {
            bytes[sector * BLOCK_SIZE + at..][..value.len()].copy_from_slice(value);
        };
        put(0, 454, &(START as u32).to_le_bytes());
        put(0, 510, &[0x55, 0xaa]);
        put(2, 3, b"EXFAT   ");
        put(2, 80, &2u32.to_le_bytes());
        put(2, 88, &4u32.to_le_bytes());
        put(2, 92, &12u32.to_le_bytes());
        put(2, 96, &4u32.to_le_bytes());
        put(2, 106, &[0, 0]);
        put(2, 108, &[9, 0]);
        put(4, 4 * 4, &6u32.to_le_bytes());
        put(8, 0, &[0; BLOCK_SIZE]);
        for entry in 0..16 {
            put(8, entry * 32, &[0x05]);
        }
        put(10, 0, &[0; BLOCK_SIZE]);
        put(10, 0, &[0x81]);
        put(10, 20, &2u32.to_le_bytes());
        put(10, 32, &[0x82]);
        put(10, 52, &3u32.to_le_bytes());
        let mut disk = GuardedDisk::new(MemoryDisk(bytes), Box::new(|| true)).unwrap();
        disk.withhold_files().unwrap();
        disk
    }

    #[test]
    fn withholds_all_but_what_a_mount_needs_until_shown() {
        let mut disk = exfat_disk();
        let stored = disk.disk.0.clone();
        let mut read = vec![0; stored.len()];
        disk.read_blocks(0, &mut read).unwrap();
        for lba in 0..32 {
            let sector = lba * BLOCK_SIZE..(lba + 1) * BLOCK_SIZE;
            match lba {
                // The table, the volume up to its clusters, both tables and the root folder.
                0 | 2..=8 | 10 => assert_eq!(read[sector.clone()], stored[sector], "{lba}"),
                _ => assert_eq!(read[sector], [0; BLOCK_SIZE], "{lba}"),
            }
        }

        assert_eq!(disk.show_files().unwrap(), BTreeSet::from([0]));
        disk.read_blocks(0, &mut read).unwrap();
        assert_eq!(read, stored);
        assert!(disk.show_files().unwrap().is_empty());
    }

    #[test]
    fn before_the_owner_has_it_only_the_flags_are_written() {
        let mut disk = exfat_disk();
        let mut boot = disk.disk.0[2 * BLOCK_SIZE..3 * BLOCK_SIZE].to_vec();
        boot[VOLUME_FLAGS] = VOLUME_DIRTY;
        assert!(!disk.needs_repair().unwrap());
        disk.write_blocks(START, &boot).unwrap();
        assert!(disk.needs_repair().unwrap());
        boot[3] = 0;
        assert!(disk.write_blocks(START, &boot).is_err());
        let refused = |disk: &mut GuardedDisk<MemoryDisk>| {
            let written = disk.write_blocks(30, &[1; BLOCK_SIZE]);
            written.map_err(|e| e.kind())
        };
        assert_eq!(refused(&mut disk), Err(io::ErrorKind::WouldBlock));
        disk.close();
        assert_eq!(refused(&mut disk), Ok(()));
    }

    #[test]
    fn shows_nothing_once_the_volume_is_taken_away() {
        let mut disk = exfat_disk();
        disk.show_files().unwrap();
        disk.take_away();
        assert!(disk.read_blocks(9, &mut [0; BLOCK_SIZE]).is_err());
        assert!(disk.show_files().is_err());
        assert!(disk.read_blocks(9, &mut [0; BLOCK_SIZE]).is_err());
    }

    #[test]
    fn the_partition_table_stays() {
        let mut disk = disk();
        disk.close();
        assert!(disk.write_blocks(0, &[0; BLOCK_SIZE]).is_err());
        assert!(disk.write_blocks(1, &[0; BLOCK_SIZE]).is_err());
    }
}
