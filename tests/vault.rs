//! Vault create/unlock and sector I/O through the public API. Files live under the temp dir only.

use std::fs::{self, File, OpenOptions};
use std::path::PathBuf;

use vvault::block::{BLOCK_SIZE, BlockDevice};
use vvault::vault::{self, Fill, KdfParams, VaultError, VaultKind};

const PASSWORD: &[u8] = b"dummy password";
const DATA_OFFSET: usize = 1 << 20;
/// The backup header region at file end, same size as the primary's.
const BACKUP_LEN: usize = DATA_OFFSET;
const HEADER_LEN: usize = 177;
/// Header bytes checked before key derivation (magic, version, factor, guest_fs, adapter), each with its own
/// error; every later byte is covered by the AEAD tag.
const PLAIN_CHECKED: usize = 13;
/// Argon2id parameters end here; a flip in them may fail the bounds check instead of the tag.
const KDF_END: usize = 25;
const SECTORS: u64 = 64;

/// Cheap parameters so the tamper test can run Argon2id once per header byte.
const TEST_KDF: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

/// A fresh vault path under the temp dir, removed on drop.
struct TempVault(PathBuf);

impl TempVault {
    fn create(name: &str) -> Self {
        Self::create_with(name, TEST_KDF)
    }

    fn create_with(name: &str, kdf: KdfParams) -> Self {
        Self::create_filled(name, SECTORS, kdf, Fill::Sparse)
    }

    fn create_filled(name: &str, sectors: u64, kdf: KdfParams, fill: Fill) -> Self {
        Self::create_as(name, sectors, VaultKind::NATIVE, kdf, fill)
    }

    fn create_of_kind(name: &str, kind: VaultKind) -> Self {
        Self::create_as(name, SECTORS, kind, TEST_KDF, Fill::Sparse)
    }

    fn create_as(name: &str, sectors: u64, kind: VaultKind, kdf: KdfParams, fill: Fill) -> Self {
        let path =
            std::env::temp_dir().join(format!("vvault-test-{}-{name}.rsv", std::process::id()));
        let _ = fs::remove_file(&path);
        vault::create(&path, PASSWORD, sectors, kind, kdf, fill).unwrap();
        Self(path)
    }

    fn open(&self) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.0)
            .unwrap()
    }

    fn unlock(&self, password: &[u8]) -> Result<vault::EncryptedDevice, VaultError> {
        vault::unlock(self.open(), password)
    }
}

/// File offset of the backup header.
fn backup_offset(bytes: &[u8]) -> usize {
    bytes.len() - BACKUP_LEN
}

/// Applies `patch` to both header copies, so the backup cannot rescue the unlock.
fn patch_both(bytes: &mut [u8], patch: impl Fn(&mut [u8])) {
    let backup = backup_offset(bytes);
    patch(&mut bytes[..HEADER_LEN]);
    patch(&mut bytes[backup..backup + HEADER_LEN]);
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn pattern(seed: u8) -> Vec<u8> {
    (0..BLOCK_SIZE)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

#[test]
fn sectors_round_trip_across_reopen() {
    let vault = TempVault::create("roundtrip");
    let written = [pattern(1), pattern(2)].concat();
    {
        let mut device = vault.unlock(PASSWORD).unwrap();
        assert_eq!(device.block_count(), SECTORS);
        device.write_blocks(SECTORS - 2, &written).unwrap();
        device.flush().unwrap();
    }
    let mut device = vault.unlock(PASSWORD).unwrap();
    let mut read = vec![0; written.len()];
    device.read_blocks(SECTORS - 2, &mut read).unwrap();
    assert_eq!(read, written);
    assert!(device.read_blocks(SECTORS - 1, &mut read).is_err());
}

#[test]
fn create_refuses_to_overwrite() {
    let vault = TempVault::create("overwrite");
    let err = vault::create(
        &vault.0,
        PASSWORD,
        SECTORS,
        VaultKind::NATIVE,
        TEST_KDF,
        Fill::Sparse,
    )
    .unwrap_err();
    assert!(matches!(err, VaultError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists));
}

#[test]
fn wrong_password_is_a_clear_error() {
    let vault = TempVault::create("wrong-password");
    let err = vault.unlock(b"not the password").err().unwrap();
    assert!(matches!(err, VaultError::WrongPasswordOrTampered));
    assert_eq!(
        err.to_string(),
        "wrong password, or the vault header was modified"
    );
}

/// Unlocks a copy of the vault with `patch` applied to its whole file bytes.
fn unlock_raw_patched(
    vault: &TempVault,
    password: &[u8],
    patch: impl FnOnce(&mut Vec<u8>),
) -> Result<vault::EncryptedDevice, VaultError> {
    let mut bytes = fs::read(&vault.0).unwrap();
    patch(&mut bytes);
    let patched = TempVault(vault.0.with_extension("patched.rsv"));
    fs::write(&patched.0, &bytes).unwrap();
    patched.unlock(password)
}

/// Unlocks a copy of the vault with `patch` applied to both header copies.
fn unlock_patched(vault: &TempVault, patch: impl Fn(&mut [u8])) -> VaultError {
    unlock_raw_patched(vault, PASSWORD, |b| patch_both(b, patch))
        .err()
        .unwrap()
}

#[test]
fn an_ntfs_vault_starts_with_v2_magic_and_windows_tags() {
    let vault = TempVault::create_of_kind("magic", VaultKind::Ntfs);
    let raw = fs::read(&vault.0).unwrap();
    assert_eq!(&raw[0..8], b"RSVAULT2");
    assert_eq!(&raw[8..10], &2u16.to_le_bytes());
    assert_eq!(&raw[10..13], &[0, 1, 1], "factor none, NTFS, windows-iscsi");
}

#[test]
fn any_header_byte_flip_fails_unlock() {
    let vault = TempVault::create("tamper");
    let original = fs::read(&vault.0).unwrap();
    for i in 0..HEADER_LEN {
        let mut tampered = original.clone();
        patch_both(&mut tampered, |h| h[i] ^= 0x01);
        fs::write(&vault.0, &tampered).unwrap();
        let err = vault
            .unlock(PASSWORD)
            .err()
            .unwrap_or_else(|| panic!("unlock succeeded after flipping header byte {i}"));
        let expected = match i {
            0..8 => matches!(err, VaultError::NotAVault),
            8..10 => matches!(err, VaultError::UnsupportedVersion(_)),
            10 => matches!(err, VaultError::UnsupportedFactor(_)),
            11..PLAIN_CHECKED => matches!(err, VaultError::BadHeader(_)),
            PLAIN_CHECKED..KDF_END => matches!(
                err,
                VaultError::WrongPasswordOrTampered | VaultError::BadHeader(_)
            ),
            _ => matches!(err, VaultError::WrongPasswordOrTampered),
        };
        assert!(expected, "byte {i}: unexpected error {err:?}");
    }
    fs::write(&vault.0, &original).unwrap();
    assert!(vault.unlock(PASSWORD).is_ok());
}

#[test]
fn ciphertext_hides_plaintext_and_depends_on_lba() {
    let vault = TempVault::create("ciphertext");
    let plain = pattern(7);
    {
        let mut device = vault.unlock(PASSWORD).unwrap();
        device
            .write_blocks(0, &[plain.clone(), plain.clone()].concat())
            .unwrap();
        device.flush().unwrap();
    }
    let raw = fs::read(&vault.0).unwrap();
    let sector0 = &raw[DATA_OFFSET..DATA_OFFSET + BLOCK_SIZE];
    let sector1 = &raw[DATA_OFFSET + BLOCK_SIZE..DATA_OFFSET + 2 * BLOCK_SIZE];
    assert_ne!(sector0, plain.as_slice());
    assert_ne!(sector1, plain.as_slice());
    assert_ne!(sector0, sector1);
}

#[test]
fn file_is_preallocated_to_header_data_and_backup() {
    let vault = TempVault::create("size");
    let len = fs::metadata(&vault.0).unwrap().len();
    assert_eq!(
        len,
        (DATA_OFFSET + SECTORS as usize * BLOCK_SIZE + BACKUP_LEN) as u64
    );
}

#[test]
fn random_fill_covers_every_data_sector() {
    // More than one fill chunk, with a short last chunk.
    let sectors = (4 << 20) / BLOCK_SIZE as u64 + 3;
    let vault = TempVault::create_filled("fill-random", sectors, TEST_KDF, Fill::Random);
    let raw = fs::read(&vault.0).unwrap();
    let data = &raw[DATA_OFFSET..backup_offset(&raw)];
    let zero_sector = data
        .as_chunks::<BLOCK_SIZE>()
        .0
        .iter()
        .position(|sector| sector.iter().all(|&b| b == 0));
    assert_eq!(zero_sector, None);

    let mut device = vault.unlock(PASSWORD).unwrap();
    assert!(!device.primary_header_damaged());
    let mut plain = vec![0xff; data.len()];
    device.read_blocks(0, &mut plain).unwrap();
    assert!(plain.iter().all(|&b| b == 0), "fill is not encrypted zeros");
}

#[test]
fn sparse_create_writes_only_the_first_data_sector() {
    let vault = TempVault::create_filled("fill-sparse", SECTORS, TEST_KDF, Fill::Sparse);
    let raw = fs::read(&vault.0).unwrap();
    let (first, rest) = raw[DATA_OFFSET..backup_offset(&raw)].split_at(BLOCK_SIZE);
    assert!(first.iter().any(|&b| b != 0));
    assert!(rest.iter().all(|&b| b == 0));
    // Encrypted zeros: a release up to v0.4.1 takes that for a new vault too.
    let mut device = vault.unlock(PASSWORD).unwrap();
    let mut read = vec![0xff; BLOCK_SIZE];
    device.read_blocks(0, &mut read).unwrap();
    assert_eq!(read, [0; BLOCK_SIZE]);
}

#[test]
fn backup_is_an_identical_copy_at_file_end() {
    let vault = TempVault::create("backup-copy");
    let raw = fs::read(&vault.0).unwrap();
    let backup = backup_offset(&raw);
    assert_eq!(backup, DATA_OFFSET + SECTORS as usize * BLOCK_SIZE);
    assert_eq!(&raw[backup..backup + HEADER_LEN], &raw[..HEADER_LEN]);
}

#[test]
fn data_writes_never_reach_the_backup() {
    let vault = TempVault::create("backup-bounds");
    let before = fs::read(&vault.0).unwrap();
    {
        let mut device = vault.unlock(PASSWORD).unwrap();
        device.write_blocks(SECTORS - 1, &pattern(3)).unwrap();
        assert!(device.write_blocks(SECTORS, &pattern(4)).is_err());
        device.flush().unwrap();
    }
    let after = fs::read(&vault.0).unwrap();
    let backup = backup_offset(&after);
    assert_eq!(after[backup..], before[backup..]);
}

#[test]
fn zeroed_primary_unlocks_via_backup_with_a_warning() {
    let vault = TempVault::create("zeroed-primary");
    {
        let mut device = vault.unlock(PASSWORD).unwrap();
        assert!(!device.primary_header_damaged());
        device.write_blocks(5, &pattern(9)).unwrap();
        device.flush().unwrap();
    }
    let mut device = unlock_raw_patched(&vault, PASSWORD, |b| b[..DATA_OFFSET].fill(0)).unwrap();
    assert!(device.primary_header_damaged());
    assert_eq!(device.block_count(), SECTORS);
    let mut read = vec![0; BLOCK_SIZE];
    device.read_blocks(5, &mut read).unwrap();
    assert_eq!(read, pattern(9));
}

#[test]
fn primary_failing_its_tag_unlocks_via_backup() {
    let vault = TempVault::create("tag-primary");
    let device = unlock_raw_patched(&vault, PASSWORD, |b| b[100] ^= 0x01).unwrap();
    assert!(device.primary_header_damaged());
}

#[test]
fn unlock_does_not_rewrite_a_damaged_primary() {
    let vault = TempVault::create("no-rewrite");
    let mut raw = fs::read(&vault.0).unwrap();
    raw[..HEADER_LEN].fill(0);
    fs::write(&vault.0, &raw).unwrap();
    let device = vault.unlock(PASSWORD).unwrap();
    assert!(device.primary_header_damaged());
    drop(device);
    assert_eq!(fs::read(&vault.0).unwrap(), raw);
}

#[test]
fn zeroed_both_copies_fail_with_the_single_pre_backup_error() {
    let vault = TempVault::create("zeroed-both");
    let err = unlock_patched(&vault, |h| h.fill(0));
    assert!(matches!(err, VaultError::NotAVault), "{err:?}");
}

#[test]
fn wrong_password_with_a_damaged_primary_is_the_shared_error() {
    let vault = TempVault::create("zeroed-primary-wrong-password");
    for damage in [0, 100] {
        let err = unlock_raw_patched(&vault, b"not the password", |b| b[damage] ^= 0xff)
            .err()
            .unwrap();
        assert!(
            matches!(err, VaultError::WrongPasswordOrTampered),
            "damage at {damage}: {err:?}"
        );
    }
}

#[test]
fn v1_magic_says_recreate() {
    let vault = TempVault::create("v1");
    let err = unlock_patched(&vault, |b| b[0..8].copy_from_slice(b"RSVAULT1"));
    assert!(matches!(err, VaultError::UnsupportedVersion(1)));
    assert_eq!(
        err.to_string(),
        "unsupported vault format version 1, recreate the vault"
    );
}

#[test]
fn unknown_magic_is_not_a_vault() {
    let vault = TempVault::create("unknown-magic");
    let err = unlock_patched(&vault, |b| b[0..8].copy_from_slice(b"NOTVAULT"));
    assert!(matches!(err, VaultError::NotAVault));
}

#[test]
fn other_os_adapter_is_rejected_before_the_password() {
    let vault = TempVault::create_of_kind("adapter", VaultKind::Ntfs);
    let err = unlock_patched(&vault, |b| b[12] = 2);
    assert!(matches!(err, VaultError::WrongOs("macos-fuse")));
    assert!(err.to_string().contains("made for another OS"));
}

#[test]
fn a_shared_vault_is_marked_exfat_for_any_system_and_opens_here() {
    let vault = TempVault::create_of_kind("shared", VaultKind::Shared);
    let raw = fs::read(&vault.0).unwrap();
    assert_eq!(&raw[0..8], b"RSVAULT2");
    assert_eq!(&raw[8..10], &2u16.to_le_bytes());
    assert_eq!(&raw[10..13], &[0, 3, 3], "factor none, exFAT, any system");

    let mut device = vault.unlock(PASSWORD).unwrap();
    assert_eq!(device.kind(), VaultKind::Shared);
    device.write_blocks(1, &pattern(5)).unwrap();
    let mut read = vec![0; BLOCK_SIZE];
    device.read_blocks(1, &mut read).unwrap();
    assert_eq!(read, pattern(5));
}

/// A wrong password tells how far unlock got: only an accepted pair of filesystem and adapter reaches the key
/// derivation and its tag.
#[test]
fn only_ntfs_on_windows_and_exfat_anywhere_reach_the_password() {
    let vault = TempVault::create_of_kind("pairs", VaultKind::Ntfs);
    for (guest_fs, adapter) in (0..=4).flat_map(|fs| (0..=4).map(move |adapter| (fs, adapter))) {
        let err = unlock_raw_patched(&vault, b"not the password", |b| {
            patch_both(b, |h| h[11..13].copy_from_slice(&[guest_fs, adapter]));
        })
        .err()
        .unwrap();
        let expected = match (guest_fs, adapter) {
            (1, 1) if cfg!(not(windows)) => matches!(err, VaultError::WrongOs("windows-iscsi")),
            (1, 1) | (3, 3) => matches!(err, VaultError::WrongPasswordOrTampered),
            (1 | 2, 2) => matches!(err, VaultError::WrongOs("macos-fuse")),
            _ => matches!(err, VaultError::BadHeader(_)),
        };
        assert!(expected, "pair {guest_fs}/{adapter}: {err:?}");
    }
}

/// The header of an NTFS vault has not moved: apart from the key material it is what a release wrote.
#[test]
fn a_new_ntfs_vault_is_laid_out_as_by_v0_3_0() {
    let sectors = (V030_LEN / BLOCK_SIZE) as u64;
    let vault = TempVault::create_as("layout", sectors, VaultKind::Ntfs, TEST_KDF, Fill::Sparse);
    let raw = fs::read(&vault.0).unwrap();
    assert_eq!(raw.len(), DATA_OFFSET + V030_LEN + BACKUP_LEN);
    // Magic, version, factor, filesystem and adapter; then data offset and size.
    for field in [0..PLAIN_CHECKED, 81..97] {
        assert_eq!(raw[field.clone()], V030[field]);
    }
}

#[test]
fn nonzero_factor_is_unsupported() {
    let vault = TempVault::create("factor");
    for factor in [1, 2, 0xff] {
        let err = unlock_patched(&vault, |b| b[10] = factor);
        assert!(matches!(err, VaultError::UnsupportedFactor(f) if f == factor));
    }
}

#[test]
#[ignore = "timing for docs/bench.md: cargo test --release --test vault unlock_time -- --ignored --nocapture"]
fn unlock_time_at_default_params() {
    let vault = TempVault(std::env::temp_dir().join(format!(
        "vvault-test-{}-unlock-time.rsv",
        std::process::id()
    )));
    vault::create(
        &vault.0,
        PASSWORD,
        SECTORS,
        VaultKind::NATIVE,
        KdfParams::default(),
        Fill::Sparse,
    )
    .unwrap();
    let mut runs: Vec<_> = (0..5)
        .map(|_| {
            let started = std::time::Instant::now();
            vault.unlock(PASSWORD).unwrap();
            started.elapsed()
        })
        .collect();
    println!("unlock runs: {runs:.2?}");
    runs.sort();
    println!("unlock median: {:.2?}", runs[runs.len() / 2]);
}

/// A vault made by the released v0.3.0 (`create --quick --size 8M`, then its own library wrote [`pattern`] to the first
/// and last sector), cut to the parts that are not zero: header, first sector, last sector and backup header, each
/// padded to one block.
const V030: &[u8] = include_bytes!("fixtures/v0.3.0-vault.bin");
/// Usable bytes of [`V030`].
const V030_LEN: usize = 8 << 20;

/// [`V030`] with its zero parts put back.
fn v030_file() -> Vec<u8> {
    let parts = V030.as_chunks::<BLOCK_SIZE>().0;
    let [header, first, last, backup] = parts else {
        panic!("fixture holds {} blocks", parts.len());
    };
    let mut bytes = vec![0; DATA_OFFSET + V030_LEN + BACKUP_LEN];
    for (at, part) in [
        (0, header),
        (DATA_OFFSET, first),
        (DATA_OFFSET + V030_LEN - BLOCK_SIZE, last),
        (DATA_OFFSET + V030_LEN, backup),
    ] {
        bytes[at..at + BLOCK_SIZE].copy_from_slice(part);
    }
    bytes
}

/// New releases must keep opening it, with the header or the backup alone.
#[cfg(windows)]
#[test]
fn a_vault_made_by_v0_3_0_still_opens_and_reads_back() {
    let mut bytes = v030_file();
    let vault = TempVault(
        std::env::temp_dir().join(format!("vvault-test-{}-v0.3.0.rsv", std::process::id())),
    );

    for primary_lost in [false, true] {
        if primary_lost {
            bytes[..BLOCK_SIZE].fill(0);
        }
        fs::write(&vault.0, &bytes).unwrap();
        let mut device = vault.unlock(PASSWORD).unwrap();
        assert_eq!(device.kind(), VaultKind::Ntfs);
        assert_eq!(device.primary_header_damaged(), primary_lost);
        let sectors = device.block_count();
        assert_eq!(sectors, (V030_LEN / BLOCK_SIZE) as u64);
        for lba in [0, sectors - 1] {
            let mut read = vec![0; BLOCK_SIZE];
            device.read_blocks(lba, &mut read).unwrap();
            assert_eq!(read, pattern(lba as u8), "sector {lba}");
        }
    }
}

/// An NTFS vault is refused from its header alone: the wrong password here is never tried.
#[cfg(not(windows))]
#[test]
fn a_vault_made_by_v0_3_0_is_for_another_os_here() {
    let vault = TempVault(
        std::env::temp_dir().join(format!("vvault-test-{}-v0.3.0.rsv", std::process::id())),
    );
    fs::write(&vault.0, v030_file()).unwrap();
    for password in [PASSWORD, b"not the password"] {
        let err = vault.unlock(password).err().unwrap();
        assert!(
            matches!(err, VaultError::WrongOs("windows-iscsi")),
            "{err:?}"
        );
        assert!(err.to_string().contains("made for another OS"));
    }
}

#[test]
fn unlock_uses_the_handle_not_the_path() {
    let vault = TempVault::create("handle");
    let file = vault.open();
    let moved = vault.0.with_extension("moved");
    fs::rename(&vault.0, &moved).unwrap();
    let unlocked = vault::unlock(file, PASSWORD);
    fs::rename(&moved, &vault.0).unwrap();
    assert_eq!(unlocked.unwrap().block_count(), SECTORS);
}
