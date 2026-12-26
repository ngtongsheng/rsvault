//! The disk of a shared vault, the same on Windows and macOS: its partition table and the volume's name.

use std::io;
use std::ops::Range;

use crate::block::{BLOCK_SIZE, BlockDevice};

/// Where the one partition starts, in sectors. Windows puts it there on a small disk too.
pub const PARTITION_START: u32 = 128;
/// Left out at the end, in sectors. Disk tools wipe the end of a disk too, where a full volume would have a file.
pub const UNUSED_END: u32 = 2048;
/// The type of an exFAT or NTFS partition.
const PARTITION_TYPE: u8 = 7;
/// "Use the sector numbers": the old address of a sector that it cannot express.
const NO_CHS: [u8; 3] = [0xfe, 0xff, 0xff];
const ENTRIES: usize = 446;
const ENTRY_SIZE: usize = 16;
/// The longest name of an exFAT volume.
const LONGEST_LABEL: usize = 11;

/// The first sector of a disk of `sectors` sectors, with one partition.
pub fn partition_table(sectors: u64) -> io::Result<[u8; BLOCK_SIZE]> {
    let length = sectors
        .checked_sub(u64::from(PARTITION_START + UNUSED_END))
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::other("the vault is too small or too large to open on Windows and Mac")
        })?;
    let mut table = [0; BLOCK_SIZE];
    // Tells the disk from others with the same table.
    let signature = getrandom::u32().map_err(io::Error::other)?;
    table[440..444].copy_from_slice(&signature.to_le_bytes());
    let entry = &mut table[ENTRIES..][..ENTRY_SIZE];
    entry[1..4].copy_from_slice(&NO_CHS);
    entry[4] = PARTITION_TYPE;
    entry[5..8].copy_from_slice(&NO_CHS);
    entry[8..12].copy_from_slice(&PARTITION_START.to_le_bytes());
    entry[12..].copy_from_slice(&length.to_le_bytes());
    table[510..].copy_from_slice(&[0x55, 0xaa]);
    Ok(table)
}

/// The sectors of the only partition of `disk`. Anything but one partition that fits on the disk is an error.
pub fn only_partition(disk: &mut impl BlockDevice) -> io::Result<Range<u64>> {
    let mut table = [0; BLOCK_SIZE];
    disk.read_blocks(0, &mut table)?;
    let number = |at: usize| {
        u64::from(u32::from_le_bytes([
            table[at],
            table[at + 1],
            table[at + 2],
            table[at + 3],
        ]))
    };
    let (start, length) = (number(ENTRIES + 8), number(ENTRIES + 12));
    let others = &table[ENTRIES + ENTRY_SIZE..510];
    let sound = table[510..] == [0x55, 0xaa]
        && table[ENTRIES + 4] == PARTITION_TYPE
        && start > 0
        && length > 0
        && start + length <= disk.block_count()
        && others.iter().all(|byte| *byte == 0);
    if sound {
        Ok(start..start + length)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the disk in the vault does not have the one partition that Vault makes; nothing was changed",
        ))
    }
}

/// The volume's name, which a Mac shows to every account: as much of the vault's name as fits.
pub fn label(vault: &str) -> &str {
    let end = vault.len().min(LONGEST_LABEL);
    vault[..end].trim_end_matches('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::FileDevice;

    fn disk_with(name: &str, change: impl FnOnce(&mut [u8; BLOCK_SIZE])) -> io::Result<Range<u64>> {
        let path = std::env::temp_dir().join(format!("vvault-{}-{name}", std::process::id()));
        std::fs::write(&path, vec![0; 4096 * BLOCK_SIZE])?;
        let mut disk = FileDevice::open(&path)?;
        let mut table = partition_table(4096)?;
        change(&mut table);
        disk.write_blocks(0, &table)?;
        let partition = only_partition(&mut disk);
        std::fs::remove_file(path)?;
        partition
    }

    #[test]
    fn reads_back_its_own_table_and_no_other() {
        assert_eq!(disk_with("table-own", |_| ()).unwrap(), 128..2048);
        disk_with("table-second", |table| table[466] = 7).unwrap_err();
        disk_with("table-long", |table| table[460] = 0xff).unwrap_err();
        disk_with("table-mark", |table| table[510] = 0).unwrap_err();
        disk_with("table-type", |table| table[450] = 0x83).unwrap_err();
    }

    #[test]
    fn a_disk_that_the_table_cannot_describe_is_refused() {
        partition_table(1 << 33).unwrap_err();
        partition_table(100).unwrap_err();
    }

    #[test]
    fn a_label_has_at_most_11_characters() {
        assert_eq!(label("photos"), "photos");
        assert_eq!(label("holiday-pictures"), "holiday-pic");
        assert_eq!(label("holiday-20-a"), "holiday-20");
    }
}
