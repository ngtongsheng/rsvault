//! Which sectors macOS needs to mount an exFAT volume. The rest is what the files hold, and the folders below the first.
//! And whether a volume is a new one.

use std::io;
use std::ops::Range;

use crate::block::{BLOCK_SIZE, BlockDevice};

const END_OF_FOLDER: u8 = 0;
const ALLOCATION_BITMAP: u8 = 0x81;
const UPCASE_TABLE: u8 = 0x82;
const LABEL: u8 = 0x83;
/// Set in the first byte of an entry that is in use.
const IN_USE: u8 = 0x80;
const ENTRY_SIZE: usize = 32;
/// More clusters than any of the three chains here can have in a sound volume.
const LONGEST_CHAIN: usize = 1 << 16;

fn number(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |number, byte| number << 8 | u64::from(*byte))
}

struct Volume<'a, D> {
    disk: &'a mut D,
    /// Sectors of the disk where the file allocation table and the clusters start.
    fat: u64,
    heap: u64,
    sectors_per_cluster: u64,
    clusters: u64,
}

impl<D: BlockDevice> Volume<'_, D> {
    fn sectors_of(&self, cluster: u64) -> Range<u64> {
        let start = self.heap + (cluster - 2) * self.sectors_per_cluster;
        start..start + self.sectors_per_cluster
    }

    /// The clusters that follow each other in the allocation table, from `first`.
    fn chain(&mut self, first: u64) -> io::Result<Vec<u64>> {
        let mut chain = Vec::new();
        let mut cluster = first;
        while (2..self.clusters + 2).contains(&cluster) {
            if chain.len() == LONGEST_CHAIN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a chain of clusters does not end",
                ));
            }
            chain.push(cluster);
            let mut sector = [0; BLOCK_SIZE];
            let at = cluster as usize * 4;
            self.disk
                .read_blocks(self.fat + (at / BLOCK_SIZE) as u64, &mut sector)?;
            cluster = number(&sector[at % BLOCK_SIZE..][..4]);
        }
        Ok(chain)
    }

    /// The entries of the folder in these clusters, up to its end.
    fn entries(&mut self, clusters: &[u64]) -> io::Result<Vec<[u8; ENTRY_SIZE]>> {
        let mut entries = Vec::new();
        for &cluster in clusters {
            let sectors = self.sectors_of(cluster);
            let mut bytes = vec![0; (sectors.end - sectors.start) as usize * BLOCK_SIZE];
            self.disk.read_blocks(sectors.start, &mut bytes)?;
            for entry in bytes.as_chunks::<ENTRY_SIZE>().0 {
                if entry[0] == END_OF_FOLDER {
                    return Ok(entries);
                }
                entries.push(*entry);
            }
        }
        Ok(entries)
    }
}

/// The volume at `partition_start` and the first cluster of its root folder.
fn volume<D: BlockDevice>(disk: &mut D, partition_start: u64) -> io::Result<(Volume<'_, D>, u64)> {
    let mut boot = [0; BLOCK_SIZE];
    disk.read_blocks(partition_start, &mut boot)?;
    let clusters = number(&boot[92..96]);
    let heap = partition_start + number(&boot[88..92]);
    let fits = |shift: u8| heap + (clusters << shift) <= disk.block_count();
    if boot[3..11] != *b"EXFAT   " || boot[108] != 9 || boot[109] > 16 || !fits(boot[109]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the vault does not hold an exFAT volume that Vault can read; nothing was changed",
        ));
    }
    let volume = Volume {
        disk,
        fat: partition_start + number(&boot[80..84]),
        heap,
        sectors_per_cluster: 1 << boot[109],
        clusters,
    };
    Ok((volume, number(&boot[96..100])))
}

/// The sectors of the disk that a mount reads: the boot regions, the allocation table, the allocation bitmap, the
/// upcase table and the root folder.
pub fn sectors_for_a_mount(
    disk: &mut impl BlockDevice,
    partition_start: u64,
) -> io::Result<Vec<Range<u64>>> {
    let (mut volume, root) = volume(disk, partition_start)?;
    let mut clusters = volume.chain(root)?;
    let mut tables = Vec::new();
    for entry in volume.entries(&clusters)? {
        if let ALLOCATION_BITMAP | UPCASE_TABLE = entry[0] {
            tables.push(number(&entry[20..24]));
        }
    }
    for first in tables {
        clusters.extend(volume.chain(first)?);
    }
    let mut needed: Vec<_> = clusters
        .iter()
        .map(|&cluster| volume.sectors_of(cluster))
        .collect();
    needed.push(partition_start..volume.heap);
    Ok(needed)
}

/// The name of a volume without any file, or `None` if there is one.
pub fn label_of_empty_volume(
    disk: &mut impl BlockDevice,
    partition_start: u64,
) -> io::Result<Option<String>> {
    let (mut volume, root) = volume(disk, partition_start)?;
    let clusters = volume.chain(root)?;
    let mut label = String::new();
    for entry in volume.entries(&clusters)? {
        match entry[0] {
            LABEL => {
                let units = entry[2..2 + 2 * usize::from(entry[1].min(11))]
                    .as_chunks::<2>()
                    .0;
                label = String::from_utf16_lossy(
                    &units
                        .iter()
                        .map(|unit| u16::from_le_bytes(*unit))
                        .collect::<Vec<_>>(),
                );
            }
            ALLOCATION_BITMAP | UPCASE_TABLE => {}
            kind if kind & IN_USE == 0 => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::FileDevice;

    /// A volume at sector 2 with clusters of one sector, whose root folder is cluster 4 and has these entries.
    fn volume_with(name: &str, entries: &[&[u8]]) -> io::Result<Option<String>> {
        let mut bytes = vec![0; 64 * BLOCK_SIZE];
        let boot = &mut bytes[2 * BLOCK_SIZE..];
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[80] = 2;
        boot[88] = 4;
        boot[92] = 12;
        boot[96] = 4;
        boot[108] = 9;
        for (at, entry) in entries.iter().enumerate() {
            bytes[8 * BLOCK_SIZE + at * ENTRY_SIZE..][..entry.len()].copy_from_slice(entry);
        }
        let path = std::env::temp_dir().join(format!("vvault-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes)?;
        let label = label_of_empty_volume(&mut FileDevice::open(&path)?, 2);
        std::fs::remove_file(path)?;
        label
    }

    #[test]
    fn tells_an_empty_volume_and_its_name() {
        let label: &[u8] = &[LABEL, 2, b'h', 0, b'i', 0, b'x', 0];
        let deleted: &[u8] = &[0x05];
        let tables: [&[u8]; 2] = [&[ALLOCATION_BITMAP], &[UPCASE_TABLE]];
        let empty = volume_with("empty", &[label, tables[0], tables[1], deleted]).unwrap();
        assert_eq!(empty.as_deref(), Some("hi"));
        let file: &[u8] = &[0x85];
        assert_eq!(volume_with("file", &[label, file]).unwrap(), None);
    }
}
