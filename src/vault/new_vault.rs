//! Tells a vault that was never turned on from one that was used and is damaged. Only the first may be formatted.
//!
//! `create` writes encrypted zeros to the first data sector, whatever the fill. Damage cannot make those, as it does not
//! know the key. The first `on` replaces them with the partition table as its last step, so one that was interrupted starts
//! again. Zeros in the file itself prove nothing: a bad copy leaves them too.

use std::io;

use super::EncryptedDevice;
use crate::block::{BLOCK_SIZE, BlockDevice};

const ZEROS: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];
/// The end of every partition table.
const TABLE_MARK: [u8; 2] = [0x55, 0xaa];
/// How much of the file is looked at in one read.
const CHUNK_SECTORS: u64 = (4 << 20) / BLOCK_SIZE as u64;

impl<D: BlockDevice> EncryptedDevice<D> {
    /// True for a vault that was never turned on, false for one with a partition table. Any other was used and is damaged:
    /// that is an error, and the file stays as it is.
    pub fn is_new(&mut self) -> io::Result<bool> {
        let mut sector = ZEROS;
        let first = self.inner_lba(0, BLOCK_SIZE)?;
        self.inner.read_blocks(first, &mut sector)?;
        if sector == ZEROS {
            // `create --quick` up to v0.4.1 wrote nothing here.
            if !self.is_zero_in_the_file()? {
                return Err(damaged());
            }
            // Before anything else is written, or an interrupted format would look like damage.
            self.write_blocks(0, &ZEROS)?;
            self.flush()?;
            return Ok(true);
        }
        self.cipher.decrypt(0, &mut sector);
        if sector == ZEROS {
            return Ok(true);
        }
        if sector[BLOCK_SIZE - TABLE_MARK.len()..] != TABLE_MARK {
            return Err(damaged());
        }
        Ok(false)
    }

    /// Whether nothing was ever written to the data area. Ends at the first byte that says otherwise.
    fn is_zero_in_the_file(&mut self) -> io::Result<bool> {
        let mut chunk = vec![0; CHUNK_SECTORS as usize * BLOCK_SIZE];
        let mut lba = 0;
        while lba < self.data_sectors {
            let sectors = CHUNK_SECTORS.min(self.data_sectors - lba);
            let chunk = &mut chunk[..sectors as usize * BLOCK_SIZE];
            let inner_lba = self.inner_lba(lba, chunk.len())?;
            self.inner.read_blocks(inner_lba, chunk)?;
            if chunk.iter().any(|byte| *byte != 0) {
                return Ok(false);
            }
            lba += sectors;
        }
        Ok(true)
    }
}

fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the start of the disk in this vault is damaged, so it was not turned on, and nothing was changed. Your files may \
         still be in it: keep the vault file, and use a backup of it if you have one. If you never had files in it, because \
         its first `on` with Vault 0.4.1 or older was interrupted, delete it and create it again",
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::super::crypto::{SectorCipher, random_master_key};
    use super::super::{DATA_OFFSET, Fill, HEADER_BLOCKS, VaultKind, fill_data_area};
    use super::*;

    /// More than one chunk.
    const SECTORS: u64 = CHUNK_SECTORS + 8;
    const DATA: usize = DATA_OFFSET as usize;

    struct MemoryDisk(Vec<u8>);

    impl BlockDevice for MemoryDisk {
        fn block_count(&self) -> u64 {
            (self.0.len() / BLOCK_SIZE) as u64
        }

        fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
            buf.copy_from_slice(&self.0[lba as usize * BLOCK_SIZE..][..buf.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
            self.0[lba as usize * BLOCK_SIZE..][..buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    type Vault = EncryptedDevice<MemoryDisk>;

    /// A vault in memory, with the data area that `create` writes for `fill`. `None`: that of `--quick` up to v0.4.1.
    fn vault(kind: VaultKind, fill: Option<Fill>) -> Vault {
        let cipher = SectorCipher::new(&random_master_key().unwrap()).unwrap();
        let mut file = Cursor::new(vec![0; (HEADER_BLOCKS + SECTORS) as usize * BLOCK_SIZE]);
        if let Some(fill) = fill {
            fill_data_area(&mut file, &cipher, SECTORS, fill).unwrap();
        }
        EncryptedDevice {
            inner: MemoryDisk(file.into_inner()),
            cipher,
            data_sectors: SECTORS,
            kind,
            primary_header_damaged: false,
        }
    }

    const KINDS: [VaultKind; 2] = [VaultKind::Ntfs, VaultKind::Shared];
    const FILLS: [Option<Fill>; 3] = [Some(Fill::Random), Some(Fill::Sparse), None];

    /// Writes a volume, and last the partition table, as the first `on` does.
    fn turn_on_and_use(vault: &mut Vault) {
        assert!(vault.is_new().unwrap());
        // Around the end of the first MiB and at the end of the disk.
        for lba in [128, 2047, 2048, SECTORS - 1] {
            vault.write_blocks(lba, &[0xee; BLOCK_SIZE]).unwrap();
        }
        let mut table = [0; BLOCK_SIZE];
        table[446..462].fill(7);
        table[510..].copy_from_slice(&TABLE_MARK);
        vault.write_blocks(0, &table).unwrap();
    }

    fn assert_refused_and_unchanged(vault: &mut Vault, what: &str) {
        let before = vault.inner.0.clone();
        let error = vault.is_new().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("nothing was changed"));
        assert!(vault.inner.0 == before, "{what}");
    }

    #[test]
    fn rm_04_a_vault_is_new_until_it_has_its_partition_table() {
        for (kind, fill) in KINDS.iter().flat_map(|k| FILLS.map(|fill| (*k, fill))) {
            let mut vault = vault(kind, fill);
            assert!(vault.is_new().unwrap(), "{kind:?} {fill:?}");
            assert!(vault.is_new().unwrap(), "asked again");
            turn_on_and_use(&mut vault);
            let before = vault.inner.0.clone();
            assert!(!vault.is_new().unwrap(), "{kind:?} {fill:?}");
            assert!(vault.inner.0 == before);
        }
    }

    #[test]
    fn rm_04_an_interrupted_first_format_starts_again() {
        for (kind, fill) in KINDS.iter().flat_map(|k| FILLS.map(|fill| (*k, fill))) {
            let mut vault = vault(kind, fill);
            assert!(vault.is_new().unwrap());
            vault.write_blocks(128, &[0xee; BLOCK_SIZE]).unwrap();
            assert!(vault.is_new().unwrap(), "{kind:?} {fill:?}");
        }
    }

    #[test]
    fn rm_04_a_used_vault_with_a_damaged_start_is_refused() {
        type Damage = fn(&mut [u8]);
        let damages: [(&str, Damage); 5] = [
            ("first sector zero", |data| data[..BLOCK_SIZE].fill(0)),
            ("first MiB zero", |data| data[..1 << 20].fill(0)),
            ("all but the last sector zero", |data| {
                let last = data.len() - BLOCK_SIZE;
                data[..last].fill(0);
            }),
            ("first sector overwritten", |data| {
                data[..BLOCK_SIZE].fill(0x41)
            }),
            // A changed byte garbles the 16 that are encrypted with it.
            ("mark of the table flipped", |data| {
                data[BLOCK_SIZE - 1] ^= 1
            }),
        ];
        for (kind, fill) in KINDS.iter().flat_map(|k| FILLS.map(|fill| (*k, fill))) {
            for (what, damage) in damages {
                let mut vault = vault(kind, fill);
                turn_on_and_use(&mut vault);
                damage(&mut vault.inner.0[DATA..]);
                assert_refused_and_unchanged(&mut vault, what);
            }
        }
    }

    #[test]
    fn rm_04_a_first_format_that_an_older_version_left_is_refused() {
        // Looks like a used vault whose first sector was lost.
        let mut vault = vault(VaultKind::Ntfs, None);
        vault.write_blocks(128, &[0xee; BLOCK_SIZE]).unwrap();
        assert_refused_and_unchanged(&mut vault, "without the encrypted zeros");
    }
}
