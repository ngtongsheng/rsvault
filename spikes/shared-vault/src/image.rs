//! Raw disk image to vault and back, and the sector view every spike command opens a vault through.

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::block::{BLOCK_SIZE, BlockDevice, FileDevice};
use crate::vault::{self, EncryptedDevice, Fill, KdfParams, VaultKind};

/// Where the data area starts in a vault file (`docs/format.md`).
const DATA_OFFSET: u64 = 1 << 20;
const ZERO_SECTOR: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];

/// An unlocked vault in which a sector never written reads as zeros.
///
/// A sparse vault holds such a sector as zeros in the file, and plain decryption would turn them into noise,
/// breaking the parts of an imported filesystem that are zero. Only the spike reads vaults this way: the
/// released rsvault does not, so an imported vault must be opened through this type.
pub struct SparseDisk {
    vault: EncryptedDevice,
    sealed: File,
}

impl SparseDisk {
    pub fn open(path: &Path, password: &[u8]) -> Result<Self, Box<dyn Error>> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self {
            vault: vault::unlock(file, password)?,
            sealed: File::open(path)?,
        })
    }
}

impl BlockDevice for SparseDisk {
    fn block_count(&self) -> u64 {
        self.vault.block_count()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        // Reads first: it rejects a range outside the data area.
        self.vault.read_blocks(lba, buf)?;
        let mut sealed = vec![0; buf.len()];
        self.sealed
            .seek(SeekFrom::Start(DATA_OFFSET + lba * BLOCK_SIZE as u64))?;
        self.sealed.read_exact(&mut sealed)?;
        let (plain, _) = buf.as_chunks_mut::<BLOCK_SIZE>();
        let (sealed, _) = sealed.as_chunks::<BLOCK_SIZE>();
        for (plain, sealed) in plain.iter_mut().zip(sealed) {
            if *sealed == ZERO_SECTOR {
                *plain = ZERO_SECTOR;
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        self.vault.write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.vault.flush()
    }
}

/// Creates a vault at `to` (fails if it exists) holding the content of the raw disk image `from`. With
/// `Fill::Random` every sector is sealed, as in a real vault; with `Fill::Sparse` zero sectors are skipped and
/// only `SparseDisk` reads the result correctly.
pub fn import(
    from: &Path,
    to: &Path,
    password: &[u8],
    kdf: KdfParams,
    fill: Fill,
) -> Result<(), Box<dyn Error>> {
    let mut image = FileDevice::open(from)?;
    let sectors = image.block_count();
    vault::create(to, password, sectors, VaultKind::NATIVE, kdf, fill)?;

    let mut disk = SparseDisk::open(to, password)?;
    let mut sector = ZERO_SECTOR;
    for lba in 0..sectors {
        image.read_blocks(lba, &mut sector)?;
        if sector != ZERO_SECTOR {
            disk.write_blocks(lba, &sector)?;
        }
    }
    disk.flush()?;
    Ok(())
}

/// Writes the vault's disk to the raw image `to`, which must not exist.
pub fn export(from: &Path, to: &Path, password: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut disk = SparseDisk::open(from, password)?;
    let mut image = BufWriter::new(OpenOptions::new().write(true).create_new(true).open(to)?);
    let mut sector = ZERO_SECTOR;
    for lba in 0..disk.block_count() {
        disk.read_blocks(lba, &mut sector)?;
        image.write_all(&sector)?;
    }
    image.flush()?;
    Ok(())
}

/// What `info` reports about the disk in a vault.
pub struct Layout {
    pub sectors: u64,
    pub partition_type: u8,
    pub partition_start: u32,
    /// Name field of the partition's boot sector, such as `EXFAT` or `NTFS`.
    pub filesystem: String,
}

/// Reads the first MBR partition entry and the boot sector it points to.
pub fn layout(path: &Path, password: &[u8]) -> Result<Layout, Box<dyn Error>> {
    let mut disk = SparseDisk::open(path, password)?;
    let mut mbr = ZERO_SECTOR;
    disk.read_blocks(0, &mut mbr)?;
    if mbr[510..] != [0x55, 0xaa] {
        return Err("no MBR on the disk".into());
    }
    let entry = &mbr[446..462];
    let partition_start = u32::from_le_bytes(entry[8..12].try_into()?);
    let mut boot = ZERO_SECTOR;
    disk.read_blocks(partition_start.into(), &mut boot)?;
    Ok(Layout {
        sectors: disk.block_count(),
        partition_type: entry[4],
        partition_start,
        filesystem: String::from_utf8_lossy(&boot[3..11]).trim_end().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const CHEAP: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    /// What the Mac mount relies on: plain `unlock`, as in a release, reads a dense vault.
    #[test]
    fn a_dense_import_reads_back_without_the_sparse_view() {
        let dir = std::env::temp_dir().join(format!("shared-vault-dense-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [from, to] = ["in.img", "vault.rsv"].map(|name| dir.join(name));
        let mut image = vec![0; 64 * BLOCK_SIZE];
        image[BLOCK_SIZE..2 * BLOCK_SIZE].fill(0x11);
        fs::write(&from, &image).unwrap();

        import(&from, &to, b"dummy", CHEAP, Fill::Random).unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&to).unwrap();
        let mut disk = vault::unlock(file, b"dummy").unwrap();
        let mut read = vec![0; image.len()];
        disk.read_blocks(0, &mut read).unwrap();
        drop(disk);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read, image);
    }

    #[test]
    fn import_then_export_gives_the_same_bytes() {
        let dir = std::env::temp_dir().join(format!("shared-vault-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [from, vault, to] = ["in.img", "vault.rsv", "out.img"].map(|name| dir.join(name));

        // Zero sectors between written ones, and a non-zero last sector.
        let mut image = vec![0; 64 * BLOCK_SIZE];
        image[..BLOCK_SIZE].fill(0x11);
        image[63 * BLOCK_SIZE..].fill(0x22);
        fs::write(&from, &image).unwrap();

        import(&from, &vault, b"dummy", CHEAP, Fill::Sparse).unwrap();
        export(&vault, &to, b"dummy").unwrap();

        let exported = fs::read(&to).unwrap();
        let sealed = fs::read(&vault).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(exported, image);
        // The zero sectors were skipped, not encrypted.
        let gap = DATA_OFFSET as usize + BLOCK_SIZE..DATA_OFFSET as usize + 63 * BLOCK_SIZE;
        assert!(sealed[gap].iter().all(|&byte| byte == 0));
    }
}
