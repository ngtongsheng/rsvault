//! Encrypted vault file: `create` writes a new vault, `unlock` opens one as a `BlockDevice` of plaintext
//! sectors. Format: `docs/format.md`.

mod crypto;
mod header;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::block::{BLOCK_SIZE, BlockDevice, FileDevice};
pub use crypto::KdfParams;
use crypto::{MasterKey, SectorCipher};
pub use header::VaultKind;
use header::{AAD_LEN, BACKUP_LEN, DATA_OFFSET, HEADER_LEN, Header};

const HEADER_BLOCKS: u64 = DATA_OFFSET / BLOCK_SIZE as u64;
const BACKUP_BLOCKS: u64 = BACKUP_LEN / BLOCK_SIZE as u64;

#[derive(Debug)]
pub enum VaultError {
    Io(io::Error),
    NotAVault,
    UnsupportedVersion(u16),
    UnsupportedFactor(u8),
    /// The vault was created for another OS's mount adapter.
    WrongOs(&'static str),
    BadHeader(String),
    /// The wrapped key did not verify: wrong password, or the header was changed.
    WrongPasswordOrTampered,
    Random(getrandom::Error),
    Kdf(String),
    Lock(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "vault I/O failed: {e}"),
            Self::NotAVault => f.write_str("not a vvault file"),
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported vault format version {v}, recreate the vault"
                )
            }
            Self::UnsupportedFactor(code) => {
                write!(
                    f,
                    "vault needs unlock factor {code}, which this vvault does not support"
                )
            }
            Self::WrongOs(adapter) => {
                write!(
                    f,
                    "vault was made for another OS (adapter {adapter}); open it there"
                )
            }
            Self::BadHeader(why) => write!(f, "corrupt vault header: {why}"),
            Self::WrongPasswordOrTampered => {
                f.write_str("wrong password, or the vault header was modified")
            }
            Self::Random(e) => write!(f, "OS random number generator failed: {e}"),
            Self::Kdf(why) => write!(f, "key derivation failed: {why}"),
            Self::Lock(why) => write!(f, "locking key memory failed: {why}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for VaultError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// What `create` leaves in the data area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fill {
    /// Encrypted zero sectors, so unused space looks like written data.
    Random,
    /// Nothing written: fast, but unused sectors read as zeros on disk.
    Sparse,
}

/// Multiple of the sector size, large enough that per-write overhead does not matter.
const FILL_CHUNK_LEN: usize = 4 << 20;

fn fill_data_area(file: &mut File, cipher: &SectorCipher, data_sectors: u64) -> io::Result<()> {
    let chunk_sectors = (FILL_CHUNK_LEN / BLOCK_SIZE) as u64;
    let mut buf = vec![0; FILL_CHUNK_LEN];
    file.seek(SeekFrom::Start(DATA_OFFSET))?;
    let mut sector = 0;
    while sector < data_sectors {
        let sectors = chunk_sectors.min(data_sectors - sector);
        let chunk = &mut buf[..sectors as usize * BLOCK_SIZE];
        chunk.fill(0);
        cipher.encrypt(sector, chunk);
        file.write_all(chunk)?;
        sector += sectors;
    }
    Ok(())
}

/// Creates a new vault at `path` (fails if it exists) holding `data_sectors` 512-byte sectors.
pub fn create(
    path: &Path,
    password: &[u8],
    data_sectors: u64,
    kind: VaultKind,
    kdf: KdfParams,
    fill: Fill,
) -> Result<(), VaultError> {
    let file_len = data_sectors
        .checked_mul(BLOCK_SIZE as u64)
        .and_then(|data| data.checked_add(DATA_OFFSET + BACKUP_LEN))
        .filter(|_| data_sectors > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid vault size: {data_sectors} sectors"),
            )
        })?;

    let master = crypto::random_master_key()?;
    let (guest_fs, adapter) = kind.tags();
    let mut header = Header {
        guest_fs,
        adapter,
        kdf,
        salt: crypto::random_bytes()?,
        nonce: crypto::random_bytes()?,
        data_offset: DATA_OFFSET,
        data_sectors,
        wrapped_key: [0; crypto::WRAPPED_KEY_LEN],
    };
    let aad = header.encode();
    header.wrapped_key = crypto::wrap_master_key(
        &master,
        password,
        &header.salt,
        kdf,
        &header.nonce,
        &aad[..AAD_LEN],
    )?;

    let encoded = header.encode();
    let cipher = if fill == Fill::Random {
        Some(SectorCipher::new(&master)?)
    } else {
        None
    };
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let written = (|| {
        file.set_len(file_len)?;
        if let Some(cipher) = &cipher {
            fill_data_area(&mut file, cipher, data_sectors)?;
        }
        // Headers go last, so an interrupted fill does not leave a file that unlocks.
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&encoded)?;
        file.seek(SeekFrom::Start(file_len - BACKUP_LEN))?;
        file.write_all(&encoded)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        drop(file);
        // A fill can run out of disk; do not leave a partial file that blocks a retry.
        fs::remove_file(path).map_err(|remove| {
            io::Error::new(
                e.kind(),
                format!(
                    "{e}; removing the partial {} failed: {remove}",
                    path.display()
                ),
            )
        })?;
        return Err(e.into());
    }
    Ok(())
}

/// Reads the header copy at `offset`; `None` when the file ends before it.
fn read_header_copy(file: &mut File, offset: u64) -> io::Result<Option<[u8; HEADER_LEN]>> {
    let mut bytes = [0; HEADER_LEN];
    file.seek(SeekFrom::Start(offset))?;
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// Runs the pre-key-derivation checks and the AEAD on one header copy.
fn open_header_copy(
    bytes: &[u8; HEADER_LEN],
    password: &[u8],
) -> Result<(Header, VaultKind, MasterKey), VaultError> {
    let header = Header::decode(bytes)?;
    let kind = header.kind()?;
    // macOS has no driver that writes NTFS.
    if kind == VaultKind::Ntfs && !cfg!(windows) {
        return Err(VaultError::WrongOs(header.adapter.name()));
    }
    let master = crypto::unwrap_master_key(
        &header.wrapped_key,
        password,
        &header.salt,
        header.kdf,
        &header.nonce,
        &bytes[..AAD_LEN],
    )?;
    Ok((header, kind, master))
}

/// Verifies `password` against the vault header and opens the data area for sector I/O. Falls back to the
/// backup header when the primary does not open; `EncryptedDevice::primary_header_damaged` reports that.
///
/// Takes an open handle, so the caller decides under whose rights the file is opened (the service opens it as
/// the client) and nothing can swap the file between that check and the I/O. Unlocking only reads; sector
/// writes need a handle open for reading and writing.
pub fn unlock(mut file: File, password: &[u8]) -> Result<EncryptedDevice, VaultError> {
    let file_len = file.metadata()?.len();
    let primary = read_header_copy(&mut file, 0)?.ok_or(VaultError::NotAVault)?;
    let backup = match file_len.checked_sub(BACKUP_LEN) {
        Some(offset) if offset >= DATA_OFFSET => read_header_copy(&mut file, offset)?,
        _ => None,
    };
    let (opened, primary_header_damaged) = match open_header_copy(&primary, password) {
        Ok(opened) => (opened, false),
        // An identical backup would fail the same way, so it costs no second key derivation.
        Err(primary_err) => match backup.filter(|backup| *backup != primary) {
            None => return Err(primary_err),
            Some(backup) => match open_header_copy(&backup, password) {
                Ok(opened) => (opened, true),
                // The backup reached the tag, so its verdict says more than a damaged primary's.
                Err(VaultError::WrongPasswordOrTampered) => {
                    return Err(VaultError::WrongPasswordOrTampered);
                }
                Err(_) => return Err(primary_err),
            },
        },
    };
    let (header, kind, master) = opened;
    if header.data_offset != DATA_OFFSET {
        return Err(VaultError::BadHeader(format!(
            "data offset {}, expected {DATA_OFFSET}",
            header.data_offset
        )));
    }
    if header.data_sectors == 0 {
        return Err(VaultError::BadHeader("data size is zero".into()));
    }

    let inner = FileDevice::new(file)?;
    let expected_blocks = header
        .data_sectors
        .checked_add(HEADER_BLOCKS + BACKUP_BLOCKS);
    if expected_blocks != Some(inner.block_count()) {
        return Err(VaultError::BadHeader(format!(
            "file holds {} blocks, header says {} data sectors between {HEADER_BLOCKS} header and \
             {BACKUP_BLOCKS} backup blocks",
            inner.block_count(),
            header.data_sectors
        )));
    }
    Ok(EncryptedDevice {
        inner,
        cipher: SectorCipher::new(&master)?,
        data_sectors: header.data_sectors,
        kind,
        primary_header_damaged,
    })
}

/// Usable bytes of a vault file of `file_len` bytes; `None` when it is too short to be one.
pub fn usable_bytes(file_len: u64) -> Option<u64> {
    file_len.checked_sub(DATA_OFFSET + BACKUP_LEN)
}

/// Plaintext view of an unlocked vault's data area. LBA 0 is the first data sector.
pub struct EncryptedDevice {
    inner: FileDevice,
    cipher: SectorCipher,
    data_sectors: u64,
    kind: VaultKind,
    primary_header_damaged: bool,
}

impl EncryptedDevice {
    /// Which filesystem the disk holds, or gets when it is formatted.
    pub fn kind(&self) -> VaultKind {
        self.kind
    }

    /// True when the primary header did not open and the backup did. Unlock does not rewrite the primary.
    pub fn primary_header_damaged(&self) -> bool {
        self.primary_header_damaged
    }

    /// Whether nothing was ever written at `lba`: the file holds zeros there, as after `Fill::Sparse`, or encrypted zeros.
    pub fn is_blank(&mut self, lba: u64) -> io::Result<bool> {
        let mut sector = [0; BLOCK_SIZE];
        let inner_lba = self.inner_lba(lba, BLOCK_SIZE)?;
        self.inner.read_blocks(inner_lba, &mut sector)?;
        let sparse = sector == [0; BLOCK_SIZE];
        self.cipher.decrypt(lba, &mut sector);
        Ok(sparse || sector == [0; BLOCK_SIZE])
    }

    /// Maps a data LBA to the file, refusing ranges that would reach the backup header.
    fn inner_lba(&self, lba: u64, len: usize) -> io::Result<u64> {
        let blocks = (len / BLOCK_SIZE) as u64;
        if lba
            .checked_add(blocks)
            .is_none_or(|end| end > self.data_sectors)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{len} bytes at lba {lba} fall outside {} sectors",
                    self.data_sectors
                ),
            ));
        }
        Ok(lba + HEADER_BLOCKS)
    }
}

impl BlockDevice for EncryptedDevice {
    fn block_count(&self) -> u64 {
        self.data_sectors
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let inner_lba = self.inner_lba(lba, buf.len())?;
        self.inner.read_blocks(inner_lba, buf)?;
        self.cipher.decrypt(lba, buf);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        if !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} bytes is not a whole number of sectors", buf.len()),
            ));
        }
        let inner_lba = self.inner_lba(lba, buf.len())?;
        let mut sectors = buf.to_vec();
        self.cipher.encrypt(lba, &mut sectors);
        self.inner.write_blocks(inner_lba, &sectors)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
