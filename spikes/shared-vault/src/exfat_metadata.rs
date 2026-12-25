//! Which sectors macOS needs to mount an exFAT volume. The rest is what the files hold, and the folders below the first.

use std::io;
use std::ops::Range;

use crate::block::{BLOCK_SIZE, BlockDevice};

const END_OF_FOLDER: u8 = 0;
const ALLOCATION_BITMAP: u8 = 0x81;
const UPCASE_TABLE: u8 = 0x82;
const ENTRY_SIZE: usize = 32;
/// More clusters than any of the three chains here can have in a sound volume of a test.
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
}

/// The sectors of the disk that a mount reads: the boot regions, the allocation table, the allocation bitmap, the
/// upcase table and the root folder.
pub fn sectors_for_a_mount(
    disk: &mut impl BlockDevice,
    partition_start: u64,
) -> io::Result<Vec<Range<u64>>> {
    let mut boot = [0; BLOCK_SIZE];
    disk.read_blocks(partition_start, &mut boot)?;
    if boot[3..11] != *b"EXFAT   " || boot[108] != 9 || boot[109] > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an exFAT volume with sectors of 512 bytes",
        ));
    }
    let heap = partition_start + number(&boot[88..92]);
    let mut volume = Volume {
        disk,
        fat: partition_start + number(&boot[80..84]),
        heap,
        sectors_per_cluster: 1 << boot[109],
        clusters: number(&boot[92..96]),
    };

    let mut clusters = volume.chain(number(&boot[96..100]))?;
    let mut tables = Vec::new();
    'root: for &cluster in &clusters {
        let sectors = volume.sectors_of(cluster);
        let mut entries = vec![0; (sectors.end - sectors.start) as usize * BLOCK_SIZE];
        volume.disk.read_blocks(sectors.start, &mut entries)?;
        for entry in entries.chunks(ENTRY_SIZE) {
            match entry[0] {
                END_OF_FOLDER => break 'root,
                ALLOCATION_BITMAP | UPCASE_TABLE => tables.push(number(&entry[20..24])),
                _ => {}
            }
        }
    }
    for first in tables {
        clusters.extend(volume.chain(first)?);
    }
    let mut needed: Vec<_> = clusters
        .iter()
        .map(|&cluster| volume.sectors_of(cluster))
        .collect();
    needed.push(partition_start..heap);
    Ok(needed)
}
