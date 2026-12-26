//! The disk of a shared vault, whose volume stays without a filesystem until the service has closed it to other accounts.
//!
//! exFAT keeps no access lists, and Windows lets every account at a new volume from its first moment. So at each login of
//! the initiator, the first one and one after a lost connection, the partition's first sector reads as a marker instead
//! of what makes it an exFAT volume. The marker is new each time, so the service also knows which volume is this disk's.

use std::io;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::shared_disk::{PARTITION_START, only_partition, partition_table};
use crate::windows::held_sector::HeldSector;

/// No filesystem starts like this.
const MARKER: &[u8; 16] = b"vvault, closed: ";
const RANDOM: usize = 16;

pub type Marker = [u8; BLOCK_SIZE];

fn new_marker() -> io::Result<Marker> {
    let mut marker = [0; BLOCK_SIZE];
    marker[..MARKER.len()].copy_from_slice(MARKER);
    getrandom::fill(&mut marker[MARKER.len()..][..RANDOM]).map_err(io::Error::other)?;
    Ok(marker)
}

pub struct HiddenVolume<D> {
    disk: HeldSector<D>,
    /// The partition's first sector.
    first: u64,
    /// What that sector reads as, while the volume is hidden.
    marker: Option<Marker>,
    never_formatted: bool,
}

impl<D: BlockDevice> HiddenVolume<D> {
    /// `never_formatted` says that the vault file holds nothing yet: the disk gets a partition table, which reaches the
    /// file with [`HiddenVolume::formatted`]. Any other disk without the one partition of a shared vault is refused.
    pub fn new(disk: D, never_formatted: bool) -> io::Result<Self> {
        let mut disk = HeldSector::new(disk);
        let first = if never_formatted {
            let table = partition_table(disk.block_count())?;
            disk.hold()?;
            disk.write_blocks(0, &table)?;
            PARTITION_START.into()
        } else {
            only_partition(&mut disk)?.start
        };
        Ok(Self {
            disk,
            first,
            marker: Some(new_marker()?),
            never_formatted,
        })
    }

    /// The marker, while the volume is hidden.
    pub fn marker(&self) -> Option<&Marker> {
        self.marker.as_ref()
    }

    /// Shows the volume that was found closed under `marker`. Fails after another login, as its volume may be a new one.
    pub fn show(&mut self, marker: &Marker) -> io::Result<()> {
        if self.marker.as_ref() != Some(marker) {
            return Err(io::Error::other(
                "Windows connected to the disk again while the vault was opened; try again",
            ));
        }
        self.marker = None;
        Ok(())
    }

    /// Whether the volume has to be formatted before anybody gets it.
    pub fn never_formatted(&self) -> bool {
        self.never_formatted
    }

    /// The volume is formatted and still closed: from now on the vault file has a partition table.
    pub fn formatted(&mut self) -> io::Result<()> {
        self.disk.commit()?;
        self.never_formatted = false;
        Ok(())
    }

    /// Where the partition's first sector is in a transfer of `len` bytes at `lba`.
    fn offset_of_first(&self, lba: u64, len: usize) -> Option<usize> {
        let sector = usize::try_from(self.first.checked_sub(lba)?).ok()?;
        let offset = sector.checked_mul(BLOCK_SIZE)?;
        (offset < len).then_some(offset)
    }
}

impl<D: BlockDevice> BlockDevice for HiddenVolume<D> {
    fn block_count(&self) -> u64 {
        self.disk.block_count()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.disk.read_blocks(lba, buf)?;
        if let Some(marker) = &self.marker
            && let Some(offset) = self.offset_of_first(lba, buf.len())
        {
            buf[offset..][..BLOCK_SIZE].copy_from_slice(marker);
        }
        Ok(())
    }

    /// The first sector stays as it is while it is hidden. A program that read the marker must never write it back, also
    /// not later: the volume would be gone.
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        if let Some(offset) = self.offset_of_first(lba, buf.len())
            && (self.marker.is_some() || buf[offset..].starts_with(MARKER))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the volume is not known to be closed to other accounts",
            ));
        }
        self.disk.write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }

    fn logged_in(&mut self) -> io::Result<()> {
        // Hidden even if there is no new marker: then this connection ends.
        self.marker = Some([0; BLOCK_SIZE]);
        self.marker = Some(new_marker()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    const SECTORS: usize = 4096;
    const FIRST: u64 = PARTITION_START as u64;
    const BOOT: [u8; BLOCK_SIZE] = [0xeb; BLOCK_SIZE];

    #[derive(Clone)]
    struct MemoryDisk(Rc<RefCell<Vec<u8>>>);

    impl BlockDevice for MemoryDisk {
        fn block_count(&self) -> u64 {
            (self.0.borrow().len() / BLOCK_SIZE) as u64
        }
        fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
            let at = lba as usize * BLOCK_SIZE;
            buf.copy_from_slice(&self.0.borrow()[at..at + buf.len()]);
            Ok(())
        }
        fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
            let at = lba as usize * BLOCK_SIZE;
            self.0.borrow_mut()[at..at + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn blank() -> MemoryDisk {
        MemoryDisk(Rc::new(RefCell::new(vec![0; SECTORS * BLOCK_SIZE])))
    }

    /// A disk with a volume, as after its first `off`.
    fn formatted() -> HiddenVolume<MemoryDisk> {
        let mut disk = blank();
        let table = partition_table(SECTORS as u64).unwrap();
        disk.write_blocks(0, &table).unwrap();
        disk.write_blocks(FIRST, &BOOT).unwrap();
        HiddenVolume::new(disk, false).unwrap()
    }

    fn sector(disk: &mut impl BlockDevice, lba: u64) -> [u8; BLOCK_SIZE] {
        let mut sector = [0; BLOCK_SIZE];
        disk.read_blocks(lba, &mut sector).unwrap();
        sector
    }

    #[test]
    fn the_first_sector_shows_only_once_the_volume_is_closed() {
        let mut disk = formatted();
        let marker = *disk.marker().unwrap();
        assert_eq!(sector(&mut disk, FIRST), marker);
        // Also in the middle of a longer read, whose other sectors are right.
        let mut around = vec![0; 3 * BLOCK_SIZE];
        disk.read_blocks(FIRST - 1, &mut around).unwrap();
        assert_eq!(around[BLOCK_SIZE..2 * BLOCK_SIZE], marker);
        assert!(!around.windows(4).any(|bytes| bytes == [0xeb; 4]));

        disk.show(&marker).unwrap();
        assert_eq!(sector(&mut disk, FIRST), BOOT);
    }

    #[test]
    fn every_login_hides_the_volume_again() {
        let mut disk = formatted();
        let first = *disk.marker().unwrap();
        disk.logged_in().unwrap();
        disk.show(&first).unwrap_err();
        let second = *disk.marker().unwrap();
        disk.show(&second).unwrap();
        disk.logged_in().unwrap();
        assert_ne!(sector(&mut disk, FIRST), BOOT);
        disk.show(&second).unwrap_err();
    }

    #[test]
    fn a_hidden_volume_keeps_its_first_sector() {
        let mut disk = formatted();
        let marker = *disk.marker().unwrap();
        disk.write_blocks(FIRST, &[1; BLOCK_SIZE]).unwrap_err();
        disk.write_blocks(FIRST - 1, &[1; 2 * BLOCK_SIZE])
            .unwrap_err();
        disk.write_blocks(FIRST + 1, &[1; BLOCK_SIZE]).unwrap();
        disk.show(&marker).unwrap();
        // What a filesystem would do that had read the marker.
        disk.write_blocks(FIRST, &marker).unwrap_err();
        assert_eq!(sector(&mut disk, FIRST), BOOT);
        disk.write_blocks(FIRST, &[1; BLOCK_SIZE]).unwrap();
        assert_eq!(sector(&mut disk, FIRST), [1; BLOCK_SIZE]);
    }

    #[test]
    fn a_new_disk_has_no_table_in_the_file_until_it_is_formatted() {
        let mut file = blank();
        let mut disk = HiddenVolume::new(file.clone(), true).unwrap();
        assert!(disk.never_formatted());
        let table = sector(&mut disk, 0);
        assert_eq!(table[510..], [0x55, 0xaa]);
        disk.flush().unwrap();
        assert_eq!(sector(&mut file, 0), [0; BLOCK_SIZE]);
        disk.formatted().unwrap();
        assert!(!disk.never_formatted());
        assert_eq!(sector(&mut file, 0), table);
    }

    #[test]
    fn a_disk_with_something_else_is_refused() {
        let mut disk = blank();
        disk.write_blocks(0, &BOOT).unwrap();
        assert!(HiddenVolume::new(disk, false).is_err());
        assert!(HiddenVolume::new(blank(), false).is_err());
    }
}
