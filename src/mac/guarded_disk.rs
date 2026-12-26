//! The unlocked disk as macOS gets to see it, which depends on who has the volume.
//!
//! macOS lets whoever sits at the console unmount the volume of another user, mount it again elsewhere, and erase the
//! disk. A mounted filesystem does not need its boot regions any more, so they are hidden once the owner has it open, and
//! a second mount finds nothing. Once the volume is no longer mounted for its owner, nothing is read or written.
//!
//! An erase writes as root, asks nobody when nothing is mounted, and can be on its way when a volume is taken away by
//! force. So a write that a mounted volume never makes, to the partition table, the boot regions or behind the partition,
//! ends all writing: disk tools start with those.
//!
//! On macOS 27 only Disk Arbitration mounts exFAT, and it cannot be told for certain whose request it follows. So until
//! the volume is known to be mounted for its owner and nowhere else, what the files hold reads as zeros, and nothing but
//! the volume's flags is written. Zeros and not an error: the layer that attaches the image reads 1 MiB at a time, and an
//! error next to what a mount needs would fail that too.

use std::collections::BTreeSet;
use std::io::{self, ErrorKind};
use std::ops::Range;
use std::time::{Duration, Instant};

use super::exfat_metadata::{label_of_empty_volume, sectors_for_a_mount};
use super::new_disk::{PARTITION_START, UNUSED_END, only_partition, partition_table};
use super::overlay::Overlay;
use crate::block::{BLOCK_SIZE, BlockDevice};

/// The unit in which macOS reads and caches an attached image, in sectors.
pub const CACHE_UNIT: u64 = (1 << 20) / BLOCK_SIZE as u64;

/// exFAT's main and backup boot regions, 12 sectors each, at the start of the partition.
const BOOT_REGIONS: u64 = 24;
/// The bytes of the main boot sector that a mounted exFAT changes: VolumeFlags and PercentInUse.
const CHANGED_WHILE_MOUNTED: [usize; 3] = [106, 107, 112];
const VOLUME_FLAGS: usize = 106;
/// Set while a mounted volume has changes that are not complete on the disk.
const VOLUME_DIRTY: u8 = 2;

/// The guard is asked again where the volume is once its last answer is this old.
const ASK_AFTER: Duration = Duration::from_millis(100);
/// Nothing is written on the word of an older answer.
const TRUST_FOR: Duration = Duration::from_millis(500);

/// What has to be done on the attached disk before the volume can be mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// The vault was never turned on.
    Format,
    /// The volume was not closed properly.
    Repair,
}

struct Preparing {
    work: Work,
    overlay: Overlay,
    /// Every write is refused, so that what is looked at stays as it is.
    frozen: bool,
    /// A write that the work does not make: somebody has the disk erased.
    foreign: bool,
}

enum Stage {
    Preparing(Preparing),
    /// The volume is not known to be mounted for its owner: zeros in place of the files.
    Offered,
    /// Mounted for its owner, but zeros may still be in caches, so the files stay withheld.
    Owned(Watch),
    Shown(Watch),
    /// Its owner is unmounting it. Until then it is as before, as the volume may still read and write to end properly.
    Closing {
        until: Instant,
    },
    /// No longer mounted for its owner: nothing is read or written.
    Left,
}

/// What the guard said last about the owner's volume.
struct Watch {
    /// Asks the guard to say it again.
    ask: Box<dyn Fn() + Send>,
    confirmed: Instant,
    asked: Option<Instant>,
}

pub struct GuardedDisk<D> {
    disk: D,
    partition_start: u64,
    partition_end: u64,
    stage: Stage,
    /// What a mount reads, shown while the files are withheld.
    needed: Vec<Range<u64>>,
    /// The cache units in which something was withheld from a reader.
    withheld: BTreeSet<u64>,
    /// Somebody wrote to the volume before its owner had it.
    disturbed: bool,
}

fn refused(why: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, why.into())
}

impl<D: BlockDevice> GuardedDisk<D> {
    /// `never_formatted` says that the vault file holds nothing yet. Only then is a disk formatted; one that cannot be
    /// read otherwise is an error.
    pub fn new(mut disk: D, never_formatted: bool) -> io::Result<Self> {
        let preparing = |work, overlay| {
            Stage::Preparing(Preparing {
                work,
                overlay,
                frozen: false,
                foreign: false,
            })
        };
        let mut needed = Vec::new();
        let (partition, stage) = if never_formatted {
            let mut overlay = Overlay::default();
            let sectors = disk.block_count();
            overlay.write(0, &partition_table(sectors)?);
            let partition = PARTITION_START.into()..sectors - u64::from(UNUSED_END);
            (partition, preparing(Work::Format, overlay))
        } else {
            let partition = only_partition(&mut disk)?;
            let start = partition.start;
            needed = sectors_for_a_mount(&mut disk, start)?;
            let mut boot = [0; BLOCK_SIZE];
            disk.read_blocks(start, &mut boot)?;
            let stage = match boot[VOLUME_FLAGS] & VOLUME_DIRTY {
                0 => Stage::Offered,
                _ => preparing(Work::Repair, Overlay::default()),
            };
            (partition, stage)
        };
        Ok(Self {
            disk,
            partition_start: partition.start,
            partition_end: partition.end,
            stage,
            needed,
            withheld: BTreeSet::new(),
            disturbed: false,
        })
    }

    /// What `prepared` waits for. None when the volume can be mounted as it is.
    pub fn work(&self) -> Option<Work> {
        match &self.stage {
            Stage::Preparing(preparing) => Some(preparing.work),
            _ => None,
        }
    }

    /// Takes no more writes, so that the result of the work can be checked.
    pub fn freeze(&mut self) {
        if let Stage::Preparing(preparing) = &mut self.stage {
            preparing.frozen = true;
        }
    }

    /// The work is done and was checked: writes its changes to the vault, and offers the volume with the files withheld.
    /// A new volume has to be empty and carry `label`.
    pub fn prepared(&mut self, label: &str) -> io::Result<()> {
        let start = self.partition_start;
        let Stage::Preparing(Preparing { work, foreign, .. }) = &self.stage else {
            return Ok(());
        };
        let (work, foreign) = (*work, *foreign);
        let changed_by_others = || {
            io::Error::other(
                "another program changed the disk while the vault was opened; nothing was saved, try again",
            )
        };
        if foreign {
            return Err(changed_by_others());
        }
        // Read through the changes.
        let needed = sectors_for_a_mount(self, start)?;
        if work == Work::Format && label_of_empty_volume(self, start)?.as_deref() != Some(label) {
            return Err(changed_by_others());
        }
        if let Stage::Preparing(done) = std::mem::replace(&mut self.stage, Stage::Offered) {
            done.overlay.commit(&mut self.disk, &[start, 0])?;
        }
        self.needed = needed;
        Ok(())
    }

    /// The cache units that hold the boot regions.
    pub fn boot_units(&self) -> BTreeSet<u64> {
        let end = self.partition_start + BOOT_REGIONS - 1;
        (self.partition_start / CACHE_UNIT..=end / CACHE_UNIT).collect()
    }

    /// The volume is mounted for its owner: hides the boot regions from now on, and takes the writes of the volume. `ask`
    /// has the guard say again that it is there, with [`GuardedDisk::confirm`].
    pub fn owned(&mut self, ask: Box<dyn Fn() + Send>) -> io::Result<()> {
        if !matches!(self.stage, Stage::Offered) {
            return Err(refused("the volume was taken away"));
        }
        if self.disturbed {
            return Err(refused(
                "another program tried to change the volume while the vault was opened; try again",
            ));
        }
        self.stage = Stage::Owned(Watch {
            ask,
            confirmed: Instant::now(),
            asked: None,
        });
        Ok(())
    }

    /// The guard sees the volume at its folder.
    pub fn confirm(&mut self) {
        if let Stage::Owned(watch) | Stage::Shown(watch) = &mut self.stage {
            watch.confirmed = Instant::now();
            watch.asked = None;
        }
    }

    /// Shows the files, unless the volume was taken away meanwhile. Returns the cache units that may still hold zeros in
    /// their place.
    pub fn show_files(&mut self) -> io::Result<BTreeSet<u64>> {
        self.stage = match std::mem::replace(&mut self.stage, Stage::Left) {
            Stage::Owned(watch) => Stage::Shown(watch),
            _ => return Err(refused("the volume was taken away")),
        };
        Ok(std::mem::take(&mut self.withheld))
    }

    /// Its owner is unmounting the volume, and it is no longer listed. The last writes of that may still come, for no longer
    /// than `limit`.
    pub fn closing(&mut self, limit: Duration) {
        self.stage = match &self.stage {
            Stage::Shown(_) => Stage::Closing {
                until: Instant::now() + limit,
            },
            _ => Stage::Left,
        };
    }

    /// The volume is no longer mounted for its owner. Nothing is read or written any more.
    pub fn take_away(&mut self) {
        self.stage = Stage::Left;
    }

    /// Whether the volume was unmounted.
    pub fn is_left(&self) -> bool {
        matches!(self.stage, Stage::Closing { .. } | Stage::Left)
    }

    /// Whether `lba` holds what a mount does not need: files, folders below the first, and what is outside of the volume.
    fn holds_files(&self, lba: u64) -> bool {
        lba != 0 && !self.needed.iter().any(|needed| needed.contains(&lba))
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

    /// Whether every block before `end` stays as it is but for the volume's flags.
    fn keeps_boot_regions(&mut self, lba: u64, buf: &[u8], end: u64) -> io::Result<bool> {
        for (lba, block) in (lba..end).zip(buf.chunks(BLOCK_SIZE)) {
            if !self.keeps_boot_region(lba, block)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether a write goes on behind the partition.
    fn is_behind(&self, lba: u64, buf: &[u8]) -> bool {
        lba + (buf.len() / BLOCK_SIZE) as u64 > self.partition_end
    }

    /// Fails unless `buf` may be written to the vault at `lba` now. `WouldBlock` means to ask again a little later.
    fn check_write(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        let boot_end = self.partition_start + BOOT_REGIONS;
        match &self.stage {
            Stage::Preparing(_) => return Err(refused("the disk is being prepared")),
            Stage::Offered => {
                // A mount marks the volume as in use. Its owner writes nothing else before the vault is on, so
                // anything else comes from somebody who mounted it for a moment, and must not reach the owner's volume.
                if self.keeps_boot_regions(lba, buf, u64::MAX)? {
                    return Ok(());
                }
                self.disturbed = true;
                return Err(refused("the volume is not known to be the owner's"));
            }
            Stage::Closing { until } if Instant::now() >= *until => self.stage = Stage::Left,
            _ => {}
        }
        if matches!(self.stage, Stage::Left) {
            return Err(refused("the volume was taken away"));
        }
        if self.is_behind(lba, buf) || !self.keeps_boot_regions(lba, buf, boot_end)? {
            self.stage = Stage::Left;
            return Err(refused(
                "it is not from a mounted volume, so nothing is written any more",
            ));
        }
        if let Stage::Owned(watch) | Stage::Shown(watch) = &mut self.stage {
            let age = watch.confirmed.elapsed();
            if age > ASK_AFTER && watch.asked.is_none_or(|asked| asked.elapsed() > TRUST_FOR) {
                watch.asked = Some(Instant::now());
                (watch.ask)();
            }
            if age > TRUST_FOR {
                return Err(ErrorKind::WouldBlock.into());
            }
        }
        Ok(())
    }

    /// Keeps `buf` in memory, or fails if the work does not write there.
    fn prepare(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        let boot_end = self.partition_start + BOOT_REGIONS;
        let expected = match &self.stage {
            Stage::Preparing(preparing) if preparing.frozen => {
                return Err(refused("the disk is being checked"));
            }
            // An erase writes the partition table, and the boot regions with all they hold.
            Stage::Preparing(preparing) if preparing.work == Work::Format => {
                lba >= self.partition_start
            }
            _ => self.keeps_boot_regions(lba, buf, boot_end)?,
        } && !self.is_behind(lba, buf);
        if let Stage::Preparing(preparing) = &mut self.stage {
            if !expected {
                preparing.foreign = true;
                return Err(refused("somebody else writes to the disk"));
            }
            preparing.overlay.write(lba, buf);
        }
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for GuardedDisk<D> {
    fn block_count(&self) -> u64 {
        self.disk.block_count()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let (hide_boot, withhold) = match &self.stage {
            Stage::Preparing(preparing) => {
                self.disk.read_blocks(lba, buf)?;
                preparing.overlay.cover(lba, buf);
                return Ok(());
            }
            Stage::Offered => (false, true),
            Stage::Owned(_) => (true, true),
            Stage::Shown(_) => (true, false),
            Stage::Closing { until } if Instant::now() < *until => (true, false),
            Stage::Closing { .. } | Stage::Left => {
                return Err(refused("the volume was taken away"));
            }
        };
        self.disk.read_blocks(lba, buf)?;
        let boot = self.partition_start..self.partition_start + BOOT_REGIONS;
        for (lba, block) in (lba..).zip(buf.chunks_mut(BLOCK_SIZE)) {
            if hide_boot && boot.contains(&lba) {
                block.fill(0);
            }
            if withhold && self.holds_files(lba) {
                block.fill(0);
                self.withheld.insert(lba / CACHE_UNIT);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        if self.work().is_some() {
            return self.prepare(lba, buf);
        }
        self.check_write(lba, buf)?;
        self.disk.write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const START: u64 = 2;
    const LIMIT: Duration = Duration::from_secs(60);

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

    /// An exFAT volume of 38 sectors at `START`, with clusters of one sector from sector 28 of the disk on: cluster 2 is
    /// the allocation bitmap, 3 the upcase table, 4 and 6 the root folder, 5 a file. Every other sector is 0xff.
    fn exfat_bytes(flags: u8) -> Vec<u8> {
        let mut bytes = vec![0xff; 40 * BLOCK_SIZE];
        let mut put = |sector: usize, at: usize, value: &[u8]| {
            bytes[sector * BLOCK_SIZE + at..][..value.len()].copy_from_slice(value);
        };
        put(0, 0, &partition_table(1 << 12).unwrap());
        // The random number of the disk.
        put(0, 440, &[0; 4]);
        put(0, 454, &(START as u32).to_le_bytes());
        put(0, 458, &38u32.to_le_bytes());
        put(2, 3, b"EXFAT   ");
        put(2, 80, &24u32.to_le_bytes());
        put(2, 88, &26u32.to_le_bytes());
        put(2, 92, &12u32.to_le_bytes());
        put(2, 96, &4u32.to_le_bytes());
        put(2, 106, &[flags, 0]);
        put(2, 108, &[9, 0]);
        put(26, 4 * 4, &6u32.to_le_bytes());
        put(30, 0, &[0; BLOCK_SIZE]);
        for entry in 0..16 {
            put(30, entry * 32, &[0x05]);
        }
        put(32, 0, &[0; BLOCK_SIZE]);
        put(32, 0, &[0x81]);
        put(32, 20, &2u32.to_le_bytes());
        put(32, 32, &[0x82]);
        put(32, 52, &3u32.to_le_bytes());
        bytes
    }

    const FILE: u64 = 31;

    fn offered() -> GuardedDisk<MemoryDisk> {
        GuardedDisk::new(MemoryDisk(exfat_bytes(0)), false).unwrap()
    }

    fn shown() -> GuardedDisk<MemoryDisk> {
        let mut disk = offered();
        disk.owned(Box::new(|| ())).unwrap();
        disk.show_files().unwrap();
        disk
    }

    fn all(disk: &mut GuardedDisk<MemoryDisk>) -> Vec<u8> {
        let mut bytes = vec![0; 40 * BLOCK_SIZE];
        disk.read_blocks(0, &mut bytes).unwrap();
        bytes
    }

    fn write(disk: &mut GuardedDisk<MemoryDisk>, lba: u64, byte: u8) -> Result<(), ErrorKind> {
        disk.write_blocks(lba, &[byte; BLOCK_SIZE])
            .map_err(|e| e.kind())
    }

    /// The boot sector with other flags.
    fn boot(flags: u8) -> Vec<u8> {
        exfat_bytes(flags)[2 * BLOCK_SIZE..3 * BLOCK_SIZE].to_vec()
    }

    #[test]
    fn withholds_all_but_what_a_mount_needs_until_shown() {
        let mut disk = offered();
        let stored = disk.disk.0.clone();
        let read = all(&mut disk);
        for lba in 0..40 {
            let sector = lba * BLOCK_SIZE..(lba + 1) * BLOCK_SIZE;
            match lba {
                // The table, the volume up to its clusters, both tables and the root folder.
                0 | 2..=30 | 32 => assert_eq!(read[sector.clone()], stored[sector], "{lba}"),
                _ => assert_eq!(read[sector], [0; BLOCK_SIZE], "{lba}"),
            }
        }

        disk.owned(Box::new(|| ())).unwrap();
        assert_eq!(disk.show_files().unwrap(), BTreeSet::from([0]));
        let read = all(&mut disk);
        // The boot regions are hidden, all else is there.
        assert_eq!(read[2 * BLOCK_SIZE..26 * BLOCK_SIZE], [0; 24 * BLOCK_SIZE]);
        assert_eq!(read[26 * BLOCK_SIZE..], stored[26 * BLOCK_SIZE..]);
    }

    #[test]
    fn before_the_owner_has_it_only_the_flags_are_written() {
        let mut disk = offered();
        disk.write_blocks(START, &boot(VOLUME_DIRTY)).unwrap();
        disk.write_blocks(START, &boot(0)).unwrap();
        disk.owned(Box::new(|| ())).unwrap();

        let mut disk = offered();
        let before = disk.disk.0.clone();
        // The allocation table, the root folder and a file.
        for lba in [26, 30, FILE] {
            assert_eq!(write(&mut disk, lba, 1), Err(ErrorKind::PermissionDenied));
        }
        assert_eq!(disk.disk.0, before);
        // What the writer put in the caches of macOS could show up in the owner's volume.
        assert!(disk.owned(Box::new(|| ())).is_err());
    }

    #[test]
    fn a_hidden_boot_sector_takes_only_the_flags_of_a_mounted_volume() {
        let mut disk = shown();
        disk.write_blocks(START, &boot(VOLUME_DIRTY)).unwrap();
        write(&mut disk, FILE, 0xee).unwrap();
        let mut expected = exfat_bytes(VOLUME_DIRTY);
        expected[FILE as usize * BLOCK_SIZE..][..BLOCK_SIZE].fill(0xee);
        assert_eq!(disk.disk.0, expected);
    }

    #[test]
    fn the_first_write_of_an_erase_ends_all_writing() {
        let mut stored = exfat_bytes(0);
        // Two sectors behind the partition.
        stored.extend([0xff; 2 * BLOCK_SIZE]);
        // The partition table, a formatted and a zeroed boot sector, the backup, what reaches in from before, the end of the
        // disk, and what reaches out to it.
        let erases = [
            (0, 1, 0),
            (START, 1, 0xee),
            (START, 1, 0),
            (START + 12, 1, 1),
            (1, 2, 0),
            (41, 1, 0),
            (39, 2, 0),
        ];
        for closing in [false, true] {
            for (lba, sectors, byte) in erases {
                let mut disk = GuardedDisk::new(MemoryDisk(stored.clone()), false).unwrap();
                disk.owned(Box::new(|| ())).unwrap();
                disk.show_files().unwrap();
                if closing {
                    disk.closing(LIMIT);
                }
                let erase = vec![byte; sectors * BLOCK_SIZE];
                assert!(disk.write_blocks(lba, &erase).is_err(), "{lba}");
                assert!(write(&mut disk, FILE, 0).is_err(), "{lba}");
                assert_eq!(disk.disk.0, stored, "{lba}");
            }
        }
    }

    #[test]
    fn nothing_is_read_or_written_once_it_was_taken_away() {
        let mut disk = shown();
        disk.take_away();
        assert!(disk.read_blocks(FILE, &mut [0; BLOCK_SIZE]).is_err());
        assert_eq!(write(&mut disk, FILE, 2), Err(ErrorKind::PermissionDenied));
        assert!(disk.show_files().is_err());
        // Not even when its owner closes it just then.
        disk.closing(LIMIT);
        assert!(write(&mut disk, FILE, 2).is_err());
    }

    #[test]
    fn the_volume_goes_on_while_its_owner_closes_it() {
        let mut disk = shown();
        disk.closing(LIMIT);
        let mut read = [0; BLOCK_SIZE];
        disk.read_blocks(FILE, &mut read).unwrap();
        assert_eq!(read, [0xff; BLOCK_SIZE]);
        disk.read_blocks(START, &mut read).unwrap();
        assert_eq!(read, [0; BLOCK_SIZE], "the boot regions stay hidden");
        write(&mut disk, FILE, 1).unwrap();
        disk.take_away();
        assert!(disk.read_blocks(FILE, &mut read).is_err());
        assert!(write(&mut disk, FILE, 1).is_err());

        let mut disk = shown();
        disk.closing(Duration::ZERO);
        assert!(disk.read_blocks(FILE, &mut read).is_err());
        assert!(write(&mut disk, FILE, 1).is_err());
    }

    #[test]
    fn a_volume_that_goes_before_the_vault_is_on_ends_the_opening() {
        let mut disk = offered();
        disk.owned(Box::new(|| ())).unwrap();
        write(&mut disk, FILE, 1).unwrap();
        disk.closing(LIMIT);
        assert!(write(&mut disk, FILE, 2).is_err());

        let mut disk = offered();
        disk.take_away();
        assert!(disk.write_blocks(START, &boot(0)).is_err());
        assert!(disk.owned(Box::new(|| ())).is_err());
    }

    #[test]
    fn a_write_waits_for_the_guard_when_its_last_word_is_old() {
        let asked = Arc::new(AtomicUsize::new(0));
        let mut disk = offered();
        let count = Arc::clone(&asked);
        disk.owned(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
        disk.show_files().unwrap();
        write(&mut disk, FILE, 1).unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 0);

        let Stage::Shown(watch) = &mut disk.stage else {
            panic!("the files are shown");
        };
        watch.confirmed -= 2 * TRUST_FOR;
        for _ in 0..2 {
            assert_eq!(write(&mut disk, FILE, 2), Err(ErrorKind::WouldBlock));
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        disk.confirm();
        write(&mut disk, FILE, 3).unwrap();
    }

    #[test]
    fn a_repair_reaches_the_vault_only_when_it_is_done() {
        let dirty = exfat_bytes(VOLUME_DIRTY);
        let mut disk = GuardedDisk::new(MemoryDisk(dirty.clone()), false).unwrap();
        assert_eq!(disk.work(), Some(Work::Repair));
        write(&mut disk, FILE, 7).unwrap();
        disk.write_blocks(START, &boot(0)).unwrap();
        let read = all(&mut disk);
        assert_eq!(read[FILE as usize * BLOCK_SIZE], 7);
        assert_eq!(disk.disk.0, dirty);
        disk.freeze();
        assert!(write(&mut disk, FILE, 8).is_err());

        disk.prepared("").unwrap();
        assert_eq!(disk.work(), None);
        assert_eq!(disk.disk.0[FILE as usize * BLOCK_SIZE], 7);
        assert_eq!(all(&mut disk)[FILE as usize * BLOCK_SIZE], 0, "withheld");
    }

    #[test]
    fn an_erase_during_a_repair_changes_nothing() {
        let dirty = exfat_bytes(VOLUME_DIRTY);
        for lba in [0, START, START + 12] {
            let mut disk = GuardedDisk::new(MemoryDisk(dirty.clone()), false).unwrap();
            write(&mut disk, 26, 0).unwrap();
            assert!(write(&mut disk, lba, 0).is_err());
            disk.freeze();
            assert!(disk.prepared("").is_err());
            assert_eq!(disk.disk.0, dirty);
        }
    }

    #[test]
    fn a_disk_with_something_else_is_never_formatted() {
        for bytes in [vec![0xab; 40 * BLOCK_SIZE], vec![0; 40 * BLOCK_SIZE]] {
            assert!(GuardedDisk::new(MemoryDisk(bytes), false).is_err());
        }
        let mut no_volume = exfat_bytes(0);
        no_volume[2 * BLOCK_SIZE + 3] = b'N';
        assert!(GuardedDisk::new(MemoryDisk(no_volume), false).is_err());
    }

    #[test]
    fn a_new_disk_stays_new_until_it_is_formatted() {
        let blank = vec![0; 4096 * BLOCK_SIZE];
        let mut disk = GuardedDisk::new(MemoryDisk(blank.clone()), true).unwrap();
        assert_eq!(disk.work(), Some(Work::Format));
        let mut table = [0; BLOCK_SIZE];
        disk.read_blocks(0, &mut table).unwrap();
        assert_eq!(table[510..], [0x55, 0xaa]);
        write(&mut disk, u64::from(PARTITION_START), 1).unwrap();
        disk.freeze();
        assert!(disk.prepared("a").is_err());
        assert_eq!(disk.disk.0, blank);
    }
}
