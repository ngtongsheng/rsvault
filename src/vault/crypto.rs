//! Key derivation, master-key wrapping and per-sector AES-256-XTS. Layout and rationale: `docs/format.md`.

use std::mem::size_of;
use std::ptr;
use std::sync::{Mutex, PoisonError};

use aes::Aes256;
use aes::cipher::KeyInit;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use region::LockGuard;
use xts_mode::{Xts128, get_tweak_default};
use zeroize::Zeroizing;

use super::VaultError;
use crate::block::BLOCK_SIZE;

pub const MASTER_KEY_LEN: usize = 64;
pub const KEK_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const WRAPPED_KEY_LEN: usize = MASTER_KEY_LEN + TAG_LEN;

/// Unlock refuses costs above these, as whoever can write a vault file chooses them. They are what every release wrote:
/// raise them together with [`KdfParams::default`].
const MAX_M_COST_KIB: u32 = 256 * 1024;
const MAX_T_COST: u32 = 3;
const MAX_P_COST: u32 = 4;

/// One key derivation at a time, so the service's memory use does not grow with the number of requests. Nothing is read
/// from a vault file while this is held.
static DERIVING: Mutex<()> = Mutex::new(());

#[cfg(test)]
thread_local! {
    /// Derivations this thread has run, to hold unlock to its cost by count: timing it depends on the machine.
    static DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Argon2id cost parameters as stored in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 256 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Heap slot kept behind a `Box` so its address never moves while locked.
/// Page alignment and a whole-page size keep each slot on its own pages, so unlocking one slot cannot
/// release another slot's lock (the allocator never shares the page with other objects).
///
/// Pages have 4096 bytes on Windows and 16384 on Apple silicon. Windows does not get the larger slot: a process there
/// may lock only about 200 KiB, which the service shares between all vaults that are on.
#[cfg_attr(windows, repr(align(4096)))]
#[cfg_attr(not(windows), repr(align(16384)))]
struct LockedSlot<T> {
    value: Option<T>,
}

/// Page-locked storage. `Drop` drops the value in place first (zeroizing it), then `guard` unlocks
/// the pages, then the boxed slot is freed.
struct Locked<T> {
    _guard: LockGuard,
    slot: Box<LockedSlot<T>>,
}

impl<T> Locked<T> {
    fn new(value: T) -> Result<Self, VaultError> {
        let slot = Box::new(LockedSlot { value: Some(value) });
        let guard = region::lock(ptr::from_ref(slot.as_ref()), size_of::<LockedSlot<T>>())
            .map_err(|e| VaultError::Lock(e.to_string()))?;
        Ok(Self {
            _guard: guard,
            slot,
        })
    }

    fn value(&self) -> &T {
        self.slot
            .value
            .as_ref()
            .expect("locked value is present until drop")
    }

    fn value_mut(&mut self) -> &mut T {
        self.slot
            .value
            .as_mut()
            .expect("locked value is present until drop")
    }
}

impl<T> Drop for Locked<T> {
    fn drop(&mut self) {
        self.slot.value = None;
    }
}

/// Master key bytes, page-locked and zeroized on drop.
pub struct MasterKey(Locked<Zeroizing<[u8; MASTER_KEY_LEN]>>);

impl MasterKey {
    fn zeroed() -> Result<Self, VaultError> {
        Locked::new(Zeroizing::new([0; MASTER_KEY_LEN])).map(Self)
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.value().as_slice()
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.value_mut().as_mut_slice()
    }
}

type Kek = Zeroizing<[u8; KEK_LEN]>;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(VaultError::Random)?;
    Ok(bytes)
}

pub fn random_master_key() -> Result<MasterKey, VaultError> {
    let mut key = MasterKey::zeroed()?;
    getrandom::fill(key.as_mut_slice()).map_err(VaultError::Random)?;
    Ok(key)
}

fn derive_kek(password: &[u8], salt: &[u8; SALT_LEN], kdf: KdfParams) -> Result<Kek, VaultError> {
    // Bounds checked before Argon2 runs: the params come from an unauthenticated header.
    let in_bounds = kdf.m_cost_kib <= MAX_M_COST_KIB
        && (1..=MAX_T_COST).contains(&kdf.t_cost)
        && (1..=MAX_P_COST).contains(&kdf.p_cost);
    if !in_bounds {
        return Err(VaultError::BadHeader(format!(
            "Argon2id parameters out of range: {kdf:?}"
        )));
    }
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEK_LEN))
        .map_err(|e| VaultError::BadHeader(format!("Argon2id parameters rejected: {e}")))?;
    let mut kek = Zeroizing::new([0; KEK_LEN]);
    let _deriving = DERIVING.lock().unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    DERIVATIONS.set(DERIVATIONS.get() + 1);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, kek.as_mut_slice())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(kek)
}

fn kek_cipher(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<XChaCha20Poly1305, VaultError> {
    let kek = derive_kek(password, salt, kdf)?;
    Ok(XChaCha20Poly1305::new((&*kek).into()))
}

/// Wraps the master key; `aad` binds every header field to the result.
pub fn wrap_master_key(
    master: &MasterKey,
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN], VaultError> {
    let payload = Payload {
        msg: master.as_slice(),
        aad,
    };

    let wrapped = kek_cipher(password, salt, kdf)?
        .encrypt(&XNonce::from(*nonce), payload)
        .map_err(|_| VaultError::Kdf("master key wrap failed".into()))?;
    wrapped
        .try_into()
        .map_err(|_| VaultError::Kdf("wrapped key has an unexpected length".into()))
}

pub fn unwrap_master_key(
    wrapped: &[u8; WRAPPED_KEY_LEN],
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<MasterKey, VaultError> {
    let payload = Payload {
        msg: wrapped.as_slice(),
        aad,
    };
    let plain = Zeroizing::new(
        kek_cipher(password, salt, kdf)?
            .decrypt(&XNonce::from(*nonce), payload)
            .map_err(|_| VaultError::WrongPasswordOrTampered)?,
    );
    let mut master = MasterKey::zeroed()?;
    master.as_mut_slice().copy_from_slice(&plain);
    Ok(master)
}

/// AES-256-XTS over 512-byte sectors; tweak = data sector number as little-endian u128.
/// The expanded key schedules are page-locked and zeroized on drop.
pub struct SectorCipher {
    xts: Locked<Xts128<Aes256>>,
}

impl SectorCipher {
    pub fn new(master: &MasterKey) -> Result<Self, VaultError> {
        let (data_key, tweak_key) = master.as_slice().split_at(MASTER_KEY_LEN / 2);
        let cipher = |key: &[u8]| {
            let key: &[u8; 32] = key.try_into().expect("XTS half key is 32 bytes");
            Aes256::new(key.into())
        };
        let xts = Locked::new(Xts128::new(cipher(data_key), cipher(tweak_key)))?;
        Ok(Self { xts })
    }

    /// `sectors` must be a whole number of sectors.
    pub fn encrypt(&self, first_sector: u64, sectors: &mut [u8]) {
        debug_assert!(sectors.len().is_multiple_of(BLOCK_SIZE));
        self.xts
            .value()
            .encrypt_area(sectors, BLOCK_SIZE, first_sector.into(), get_tweak_default);
    }

    /// `sectors` must be a whole number of sectors.
    pub fn decrypt(&self, first_sector: u64, sectors: &mut [u8]) {
        debug_assert!(sectors.len().is_multiple_of(BLOCK_SIZE));
        self.xts
            .value()
            .decrypt_area(sectors, BLOCK_SIZE, first_sector.into(), get_tweak_default);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// IEEE 1619-2007 XTS-AES-256 vector 10: 512-byte data unit, data unit sequence number 0xff.
    #[test]
    fn xts_aes_256_matches_ieee_1619_vector_10() {
        let mut master = MasterKey::zeroed().unwrap();
        master.as_mut_slice().copy_from_slice(&hex(concat!(
            "2718281828459045235360287471352662497757247093699959574966967627",
            "3141592653589793238462643383279502884197169399375105820974944592",
        )));
        let plaintext: Vec<u8> = (0..BLOCK_SIZE).map(|i| (i % 256) as u8).collect();
        let cipher = SectorCipher::new(&master).unwrap();

        let mut sector = plaintext.clone();
        cipher.encrypt(0xff, &mut sector);
        assert_eq!(sector, hex(VECTOR_10_CIPHERTEXT));
        cipher.decrypt(0xff, &mut sector);
        assert_eq!(sector, plaintext);
    }

    #[test]
    fn rt_04_the_default_cost_is_within_the_caps() {
        let kdf = KdfParams::default();
        assert!(kdf.m_cost_kib <= MAX_M_COST_KIB);
        assert!(kdf.t_cost <= MAX_T_COST);
        assert!(kdf.p_cost <= MAX_P_COST);
        derive_kek(b"dummy", &[0; SALT_LEN], kdf).unwrap();
    }

    /// Wrong password costs one key derivation on an intact vault (identical copies, backup skipped) and two when the
    /// primary fails its tag; never more (docs/format.md, header backup).
    #[test]
    fn wrong_password_costs_at_most_two_key_derivations() {
        use crate::vault::{Fill, VaultKind, create, unlock};
        use std::fs::{self, OpenOptions};
        use std::path::Path;

        let path = std::env::temp_dir().join(format!("vvault-kdf-{}.rsv", std::process::id()));
        let damaged = path.with_extension("damaged.rsv");
        let _ = fs::remove_file(&path);
        let cheap = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        create(&path, b"dummy", 64, VaultKind::NATIVE, cheap, Fill::Sparse).unwrap();
        let mut raw = fs::read(&path).unwrap();
        raw[100] ^= 0x01;
        fs::write(&damaged, &raw).unwrap();

        let derivations = |path: &Path, password: &[u8]| {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            let before = DERIVATIONS.get();
            let _ = unlock(file, password);
            DERIVATIONS.get() - before
        };
        let counts = [
            derivations(&path, b"dummy"),
            derivations(&path, b"wrong"),
            derivations(&damaged, b"wrong"),
        ];
        fs::remove_file(&path).unwrap();
        fs::remove_file(&damaged).unwrap();
        assert_eq!(counts, [1, 1, 2]);
    }

    /// Unlocking releases whole pages, so two keys on one page would leave the other one unlocked. Apple silicon pages
    /// are larger than the 4096 bytes of x86.
    #[test]
    fn two_key_slots_never_share_a_page() {
        let page = region::page::size();
        let keys: Vec<_> = (0..4)
            .map(|_| Locked::new(Zeroizing::new([7u8; MASTER_KEY_LEN])).unwrap())
            .collect();
        for key in &keys {
            let start = ptr::from_ref(key.slot.as_ref()).addr();
            assert_eq!(start % page, 0, "slot does not start a page of {page}");
            assert_eq!(
                size_of_val(key.slot.as_ref()) % page,
                0,
                "slot ends inside a page"
            );
        }
    }

    #[test]
    fn locked_key_releases_its_lock_on_drop() {
        for _ in 0..4096 {
            let key = Locked::new(Zeroizing::new([7u8; MASTER_KEY_LEN])).unwrap();
            assert_eq!(key.value().as_slice(), &[7u8; MASTER_KEY_LEN]);
        }
    }

    #[test]
    fn sector_cipher_releases_its_lock_on_drop() {
        let mut master = MasterKey::zeroed().unwrap();
        master.as_mut_slice().fill(3);
        for _ in 0..2048 {
            let cipher = SectorCipher::new(&master).unwrap();
            let mut sector = [0u8; BLOCK_SIZE];
            cipher.encrypt(0, &mut sector);
        }
    }

    #[test]
    fn locked_value_is_consumed_in_place_on_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Probe;
        impl Drop for Probe {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }

        let locked = Locked::new(Probe).unwrap();
        drop(locked);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }

    const VECTOR_10_CIPHERTEXT: &str = concat!(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b",
        "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd",
        "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0",
        "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca",
        "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0",
        "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f",
        "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec",
        "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a",
        "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1",
        "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae",
        "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29",
        "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac",
        "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f",
        "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385",
        "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa",
        "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151",
    );
}
