//! What a vault file is, as far as its header tells without the password.

use std::path::Path;

use super::header::{BACKUP_LEN, DATA_OFFSET, HEADER_LEN, Header};
use super::{VaultError, VaultKind, open_vault_file, read_header_copy};
use crate::block::BLOCK_SIZE;

/// The kind of the vault file at `path`, from the first header copy that fits the file. Nothing here is authenticated:
/// it says what to offer, and only `unlock` says that the file is sound.
pub fn inspect(path: &Path) -> Result<VaultKind, VaultError> {
    let mut file = open_vault_file(path, false)?;
    let length = file.metadata()?.len();
    let check = |bytes: [u8; HEADER_LEN]| {
        let header = Header::decode(&bytes)?;
        let kind = header.kind()?;
        let whole = header
            .data_sectors
            .checked_mul(BLOCK_SIZE as u64)
            .and_then(|data| data.checked_add(DATA_OFFSET + BACKUP_LEN));
        if header.data_offset != DATA_OFFSET || header.data_sectors == 0 || whole != Some(length) {
            return Err(VaultError::BadHeader(
                "the file is not as long as its header says".into(),
            ));
        }
        Ok(kind)
    };
    let primary = read_header_copy(&mut file, 0)?.ok_or(VaultError::NotAVault)?;
    check(primary).or_else(|error| {
        let Some(offset) = length
            .checked_sub(BACKUP_LEN)
            .filter(|&offset| offset >= DATA_OFFSET)
        else {
            return Err(error);
        };
        read_header_copy(&mut file, offset)?
            .and_then(|backup| check(backup).ok())
            .ok_or(error)
    })
}
