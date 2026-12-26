//! Header encode/decode. Byte layout: `docs/format.md`.

use serde::Serialize;

use super::VaultError;
use super::crypto::{KdfParams, NONCE_LEN, SALT_LEN, WRAPPED_KEY_LEN};

pub const MAGIC: &[u8; 8] = b"RSVAULT2";
/// Magic of format version 1, recognised only to tell the user to recreate the vault.
const MAGIC_V1: &[u8; 8] = b"RSVAULT1";
pub const VERSION: u16 = 2;
/// Factor code for password-only key derivation, the only one supported.
const FACTOR_NONE: u8 = 0;
/// The header owns the first 1 MiB; data starts here.
pub const DATA_OFFSET: u64 = 1 << 20;
/// The last 1 MiB of the file holds a byte-identical copy of the header at its start.
pub const BACKUP_LEN: u64 = DATA_OFFSET;
/// Every field before the wrapped key; authenticated as AEAD associated data.
pub const AAD_LEN: usize = 97;
pub const HEADER_LEN: usize = AAD_LEN + WRAPPED_KEY_LEN;

/// Filesystem the vault's disk is formatted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestFs {
    Ntfs,
    /// Reserved: never written by a release, as is [`Adapter::MacosFuse`].
    Apfs,
    ExFat,
}

/// How the OS presents the vault as a folder; [`Adapter::Any`] leaves that to the system that opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    WindowsIscsi,
    MacosFuse,
    Any,
}

/// What a vault is, as told by its filesystem and adapter together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultKind {
    /// NTFS inside; opens on Windows only.
    Ntfs,
    /// exFAT inside; opens on Windows and macOS.
    Shared,
}

impl VaultKind {
    /// The kind a new vault gets on this system when nobody asks for another.
    pub const NATIVE: Self = if cfg!(windows) {
        Self::Ntfs
    } else {
        Self::Shared
    };

    /// Whether this system can turn it on: macOS has no driver that writes NTFS.
    pub fn opens_here(self) -> bool {
        cfg!(windows) || self == Self::Shared
    }

    pub(super) fn tags(self) -> (GuestFs, Adapter) {
        match self {
            Self::Ntfs => (GuestFs::Ntfs, Adapter::WindowsIscsi),
            Self::Shared => (GuestFs::ExFat, Adapter::Any),
        }
    }
}

impl GuestFs {
    fn code(self) -> u8 {
        match self {
            Self::Ntfs => 1,
            Self::Apfs => 2,
            Self::ExFat => 3,
        }
    }

    fn from_code(code: u8) -> Result<Self, VaultError> {
        match code {
            1 => Ok(Self::Ntfs),
            2 => Ok(Self::Apfs),
            3 => Ok(Self::ExFat),
            _ => Err(VaultError::BadHeader(format!(
                "unknown guest filesystem {code}"
            ))),
        }
    }
}

impl Adapter {
    fn code(self) -> u8 {
        match self {
            Self::WindowsIscsi => 1,
            Self::MacosFuse => 2,
            Self::Any => 3,
        }
    }

    fn from_code(code: u8) -> Result<Self, VaultError> {
        match code {
            1 => Ok(Self::WindowsIscsi),
            2 => Ok(Self::MacosFuse),
            3 => Ok(Self::Any),
            _ => Err(VaultError::BadHeader(format!("unknown adapter {code}"))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::WindowsIscsi => "windows-iscsi",
            Self::MacosFuse => "macos-fuse",
            Self::Any => "any",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    pub guest_fs: GuestFs,
    pub adapter: Adapter,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Checked only after the AEAD tag verifies, so tampering here reads as the shared error.
    pub data_offset: u64,
    pub data_sectors: u64,
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
}

impl Header {
    /// The pairs that exist: NTFS with windows-iscsi and exFAT with any system. The reserved macos-fuse adapter reads
    /// as made for another OS, every other mix as damage.
    pub fn kind(&self) -> Result<VaultKind, VaultError> {
        match (self.guest_fs, self.adapter) {
            (GuestFs::Ntfs, Adapter::WindowsIscsi) => Ok(VaultKind::Ntfs),
            (GuestFs::ExFat, Adapter::Any) => Ok(VaultKind::Shared),
            (GuestFs::Ntfs | GuestFs::Apfs, Adapter::MacosFuse) => {
                Err(VaultError::WrongOs(self.adapter.name()))
            }
            (guest_fs, adapter) => Err(VaultError::BadHeader(format!(
                "guest filesystem {} does not go with adapter {}",
                guest_fs.code(),
                adapter.name()
            ))),
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        let fields: [&[u8]; 13] = [
            MAGIC,
            &VERSION.to_le_bytes(),
            &[FACTOR_NONE],
            &[self.guest_fs.code()],
            &[self.adapter.code()],
            &self.kdf.m_cost_kib.to_le_bytes(),
            &self.kdf.t_cost.to_le_bytes(),
            &self.kdf.p_cost.to_le_bytes(),
            &self.salt,
            &self.nonce,
            &self.data_offset.to_le_bytes(),
            &self.data_sectors.to_le_bytes(),
            &self.wrapped_key,
        ];
        let mut pos = 0;
        for field in fields {
            out[pos..pos + field.len()].copy_from_slice(field);
            pos += field.len();
        }
        out
    }

    /// Parses the header and rejects what cannot be unlocked here before any key derivation runs:
    /// another format, an unsupported factor, unknown tags. The caller verifies the AEAD tag.
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Result<Self, VaultError> {
        let mut reader = Reader { bytes, pos: 0 };
        match &reader.take::<8>() {
            magic if magic == MAGIC => {}
            magic if magic == MAGIC_V1 => return Err(VaultError::UnsupportedVersion(1)),
            _ => return Err(VaultError::NotAVault),
        }
        let version = u16::from_le_bytes(reader.take());
        if version != VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let [factor] = reader.take();
        if factor != FACTOR_NONE {
            return Err(VaultError::UnsupportedFactor(factor));
        }
        let [guest_fs] = reader.take();
        let [adapter] = reader.take();
        Ok(Self {
            guest_fs: GuestFs::from_code(guest_fs)?,
            adapter: Adapter::from_code(adapter)?,
            kdf: KdfParams {
                m_cost_kib: u32::from_le_bytes(reader.take()),
                t_cost: u32::from_le_bytes(reader.take()),
                p_cost: u32::from_le_bytes(reader.take()),
            },
            salt: reader.take(),
            nonce: reader.take(),
            data_offset: u64::from_le_bytes(reader.take()),
            data_sectors: u64::from_le_bytes(reader.take()),
            wrapped_key: reader.take(),
        })
    }
}

struct Reader<'a> {
    bytes: &'a [u8; HEADER_LEN],
    pos: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let field = self.bytes[self.pos..self.pos + N]
            .try_into()
            .expect("field lies inside the fixed-size header");
        self.pos += N;
        field
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            guest_fs: GuestFs::Ntfs,
            adapter: Adapter::WindowsIscsi,
            kdf: KdfParams {
                m_cost_kib: 0x0102_0304,
                t_cost: 3,
                p_cost: 4,
            },
            salt: [0xaa; SALT_LEN],
            nonce: [0xbb; NONCE_LEN],
            data_offset: DATA_OFFSET,
            data_sectors: 2048,
            wrapped_key: [0xcc; WRAPPED_KEY_LEN],
        }
    }

    #[test]
    fn header_round_trips_and_matches_documented_offsets() {
        let header = sample();
        let bytes = header.encode();
        assert_eq!(&bytes[0..8], b"RSVAULT2");
        assert_eq!(&bytes[8..10], &[2, 0]);
        assert_eq!(&bytes[10..13], &[0, 1, 1]);
        assert_eq!(&bytes[13..17], &[4, 3, 2, 1]);
        assert_eq!(&bytes[17..21], &3u32.to_le_bytes());
        assert_eq!(&bytes[21..25], &4u32.to_le_bytes());
        assert_eq!(&bytes[25..57], &[0xaa; 32]);
        assert_eq!(&bytes[57..81], &[0xbb; 24]);
        assert_eq!(&bytes[81..89], &(1u64 << 20).to_le_bytes());
        assert_eq!(&bytes[89..97], &2048u64.to_le_bytes());
        assert_eq!(&bytes[97..177], &[0xcc; 80]);
        assert_eq!(Header::decode(&bytes).unwrap(), header);
    }

    #[test]
    fn macos_tags_round_trip() {
        let header = Header {
            guest_fs: GuestFs::Apfs,
            adapter: Adapter::MacosFuse,
            ..sample()
        };
        let bytes = header.encode();
        assert_eq!(&bytes[11..13], &[2, 2]);
        assert_eq!(Header::decode(&bytes).unwrap(), header);
    }

    #[test]
    fn shared_tags_round_trip() {
        let header = Header {
            guest_fs: GuestFs::ExFat,
            adapter: Adapter::Any,
            ..sample()
        };
        let bytes = header.encode();
        assert_eq!(&bytes[11..13], &[3, 3]);
        assert_eq!(Header::decode(&bytes).unwrap(), header);
        assert_eq!(header.kind().unwrap(), VaultKind::Shared);
    }

    #[test]
    fn unknown_tags_are_rejected() {
        for offset in [11, 12] {
            let mut bytes = sample().encode();
            bytes[offset] = 0;
            assert!(matches!(
                Header::decode(&bytes),
                Err(VaultError::BadHeader(_))
            ));
        }
    }
}
