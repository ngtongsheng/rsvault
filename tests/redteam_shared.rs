//! Prepared shared-vault files handed to `unlock`/`inspect`. Each test crafts a vault
//! with a known password, then tampers the stored bytes an attacker controls and asserts the secure outcome:
//! a crafted header never opens silently, never makes key derivation allocate or spin without bound, and a size
//! that does not match the file is refused. Single-copy damage is recovered from the intact backup, by design.
//!
//! These are the review's "shown by a test" evidence. They assert the behaviour that held; none is a disabled
//! test waiting on a fix, as the review found no header/size weakness to fix.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use vvault::block::{BLOCK_SIZE, BlockDevice};
use vvault::vault::{self, Fill, KdfParams, VaultError, VaultKind};

const PASSWORD: &[u8] = b"correct horse battery staple";
const BACKUP_LEN: u64 = 1 << 20;
/// Data sectors for a small, fast vault. The shared minimum is checked by `ops`, not by `unlock`.
const DATA_SECTORS: u64 = 64;

/// Cheap Argon2 so the tests run fast; `unlock` accepts any parameters within the caps.
fn cheap() -> KdfParams {
    KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    }
}

fn temp(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("vvault-rtshared-{}-{name}.rsv", std::process::id()));
    let _ = fs::remove_file(&path);
    path
}

/// A fresh shared vault at a temp path.
fn make(name: &str) -> PathBuf {
    let path = temp(name);
    vault::create(
        &path,
        PASSWORD,
        DATA_SECTORS,
        VaultKind::Shared,
        cheap(),
        Fill::Sparse,
    )
    .unwrap();
    path
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

/// The offset of the same header byte in the backup copy at the end of the file.
fn backup_offset(len: usize, header_offset: usize) -> usize {
    len - BACKUP_LEN as usize + header_offset
}

/// Tampers one header byte in both the primary and the backup copy, so there is no intact copy to fall back to.
fn tamper_both(path: &Path, header_offset: usize, mutate: impl Fn(u8) -> u8) {
    let mut bytes = read(path);
    let len = bytes.len();
    bytes[header_offset] = mutate(bytes[header_offset]);
    let back = backup_offset(len, header_offset);
    bytes[back] = mutate(bytes[back]);
    write(path, &bytes);
}

fn open(path: &Path, password: &[u8]) -> Result<vault::EncryptedDevice, VaultError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    vault::unlock(file, password)
}

/// A header field flipped in both copies never opens: the AEAD tag covers it, so it reads as the shared error
/// and not as a silent success.
#[test]
fn rm_both_headers_tampered_never_open_silently() {
    // Salt (offset 25) is AEAD-authenticated; flipping it in both copies fails the tag.
    let path = make("both-salt");
    tamper_both(&path, 25, |b| b ^ 0x01);
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::WrongPasswordOrTampered)
    ));
    fs::remove_file(&path).unwrap();
}

/// Damage in only the primary is recovered from the intact backup, and the caller is told the primary is damaged.
/// This is the documented backup behaviour, confirmed here so a regression that drops it would be caught.
#[test]
fn rm_single_header_damage_recovers_from_backup() {
    let path = make("primary-only");
    let mut bytes = read(&path);
    bytes[25] ^= 0x01; // primary salt only
    write(&path, &bytes);
    let device = open(&path, PASSWORD).expect("opens from the backup");
    assert!(device.primary_header_damaged());
    fs::remove_file(&path).unwrap();
}

/// An unknown guest-filesystem code in both copies is refused before any key derivation.
#[test]
fn rm_unknown_guest_fs_code_is_refused() {
    let path = make("fs-code");
    tamper_both(&path, 11, |_| 9); // guest_fs @ offset 11
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::BadHeader(_))
    ));
    fs::remove_file(&path).unwrap();
}

/// A non-zero extra-factor code is refused as unsupported, not treated as password-only.
#[test]
fn rm_nonzero_factor_is_unsupported() {
    let path = make("factor");
    tamper_both(&path, 10, |_| 1); // factor @ offset 10
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::UnsupportedFactor(1))
    ));
    fs::remove_file(&path).unwrap();
}

/// A crafted Argon2 memory cost far above the cap is rejected by the bounds check before Argon2 runs, so a
/// prepared header cannot make unlock allocate gigabytes. The test returns promptly.
#[test]
fn rm_oversized_argon_cost_is_bounds_rejected() {
    let path = make("argon");
    // m_cost (u32 @ offset 13) = 0xFFFF_FFFF KiB (~4 TiB): refused as out of range, no allocation.
    tamper_both(&path, 13, |_| 0xFF);
    tamper_both(&path, 14, |_| 0xFF);
    tamper_both(&path, 15, |_| 0xFF);
    tamper_both(&path, 16, |_| 0xFF);
    match open(&path, PASSWORD) {
        Err(VaultError::BadHeader(why)) => assert!(why.contains("out of range"), "{why}"),
        Err(other) => panic!("expected a bounds error, got {other:?}"),
        Ok(_) => panic!("an out-of-range Argon2 cost must not open"),
    }
    fs::remove_file(&path).unwrap();
}

/// A file whose length does not match the header's data size is refused: the length check runs after the tag, so
/// this is reached only with an authentic header over a file that was grown or shrunk.
#[test]
fn rm_file_length_must_match_the_header() {
    let path = make("grown");
    let mut bytes = read(&path);
    bytes.extend_from_slice(&[0; 512]); // one extra sector past the backup
    write(&path, &bytes);
    assert!(matches!(
        open(&path, PASSWORD),
        Err(VaultError::BadHeader(_))
    ));
    fs::remove_file(&path).unwrap();
}

/// A file too short to hold a header is not mistaken for a vault.
#[test]
fn rm_truncated_file_is_not_a_vault() {
    let path = make("short");
    write(&path, &[0; 64]);
    assert!(matches!(open(&path, PASSWORD), Err(VaultError::NotAVault)));
    assert!(vault::inspect(&path).is_err());
    fs::remove_file(&path).unwrap();
}

/// `inspect` reports the kind without the password, and rejects a header whose data size does not fit the file.
#[test]
fn rm_inspect_reports_kind_and_rejects_bad_size() {
    let path = make("inspect");
    assert_eq!(vault::inspect(&path).unwrap(), VaultKind::Shared);
    let mut bytes = read(&path);
    bytes.truncate(bytes.len() - 512); // file now shorter than the header claims
    write(&path, &bytes);
    assert!(vault::inspect(&path).is_err());
    fs::remove_file(&path).unwrap();
}

/// Not a check by itself: `scripts/mac/redteam/18-hostile-disk.sh` uses it to put a prepared disk into a vault.
#[test]
#[ignore = "a tool for scripts/mac/redteam/18-hostile-disk.sh"]
fn put_a_disk_into_a_vault() {
    let path = |name| PathBuf::from(std::env::var_os(name).unwrap());
    let disk = read(&path("REDTEAM_DISK"));
    let mut device = open(&path("REDTEAM_VAULT"), b"redteam-pw").unwrap();
    assert_eq!(disk.len() as u64, device.block_count() * BLOCK_SIZE as u64);
    for (chunk, at) in disk
        .chunks(1 << 20)
        .zip((0..).step_by((1 << 20) / BLOCK_SIZE))
    {
        device.write_blocks(at, chunk).unwrap();
    }
    device.flush().unwrap();
}
