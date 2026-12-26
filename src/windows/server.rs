//! Serves one unlocked vault over iSCSI on 127.0.0.1 inside the service, until `off` stops it. Each vault on
//! has its own portal port.

use std::io;
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use crate::block::BlockDevice;
use crate::iscsi;
use crate::iscsi::chap::Chap;
use crate::vault::EncryptedDevice;
use crate::windows::held_sector::HeldSector;
use zeroize::Zeroizing;

/// Every target name of ours starts with this, those of earlier versions too.
pub const IQN_PREFIX: &str = "iqn.2026-12.local.vvault:";

/// Names one `on` in the target name and the disk serial number. Every local account can read both, so they must not
/// tell the vault's name.
fn new_target_id() -> io::Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(format!("target name: {e}")))?;
    Ok(format!("{:016x}", u64::from_le_bytes(random)))
}

/// 64 symbols, so each random byte's low 6 bits pick one with no bias.
const SECRET_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// 96 bits; the Microsoft initiator takes CHAP secrets of 12 to 16 bytes.
const SECRET_LEN: usize = 16;

/// A fresh CHAP credential for one `on`: only the service's own initiator connection learns it.
fn new_chap(iqn: &str) -> io::Result<Chap> {
    let mut random = Zeroizing::new([0u8; SECRET_LEN]);
    getrandom::fill(random.as_mut_slice())
        .map_err(|e| io::Error::other(format!("CHAP secret: {e}")))?;
    let secret = random
        .iter()
        .map(|byte| char::from(SECRET_ALPHABET[usize::from(byte & 0x3f)]))
        .collect();
    Ok(Chap {
        username: iqn.to_owned(),
        secret: Zeroizing::new(secret),
    })
}

/// The unlocked vault, shared by the target's connections and `stop`, which takes it away.
#[derive(Clone)]
struct SharedVault(Arc<Mutex<Option<HeldSector<EncryptedDevice>>>>);

impl SharedVault {
    fn device(&self) -> MutexGuard<'_, Option<HeldSector<EncryptedDevice>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn vault_is_off() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "vault is off")
}

impl BlockDevice for SharedVault {
    fn block_count(&self) -> u64 {
        self.device().as_ref().map_or(0, BlockDevice::block_count)
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .read_blocks(lba, buf)
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        self.device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.device().as_mut().ok_or_else(vault_is_off)?.flush()
    }
}

pub struct VaultServer {
    vault: SharedVault,
    iqn: String,
    port: u16,
    chap: Chap,
    stop: Arc<AtomicBool>,
    target: JoinHandle<io::Result<()>>,
}

impl VaultServer {
    /// Serves an unlocked vault under a fresh target name, on a loopback port that Windows picks: any account could hold
    /// a fixed one.
    pub fn start(device: EncryptedDevice) -> io::Result<Self> {
        let listener = iscsi::bind_loopback(0)?;
        let port = listener.local_addr()?.port();
        let vault = SharedVault(Arc::new(Mutex::new(Some(HeldSector::new(device)))));
        let stop = Arc::new(AtomicBool::new(false));
        let serial = new_target_id()?;
        let iqn = format!("{IQN_PREFIX}{serial}");
        let chap = new_chap(&iqn)?;
        let target = thread::spawn({
            let (vault, stop, iqn, chap) =
                (vault.clone(), Arc::clone(&stop), iqn.clone(), chap.clone());
            move || iscsi::serve_until(listener, &iqn, &serial, vault, chap, &stop)
        });
        Ok(Self {
            vault,
            iqn,
            port,
            chap,
            stop,
            target,
        })
    }

    pub fn iqn(&self) -> &str {
        &self.iqn
    }

    /// Keeps sector 0 out of the vault file until [`VaultServer::commit_sector_0`].
    pub fn hold_sector_0(&self) -> io::Result<()> {
        self.vault
            .device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .hold()
    }

    pub fn commit_sector_0(&self) -> io::Result<()> {
        self.vault
            .device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .commit()
    }

    /// The portal port this vault is served on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The credential the initiator must log in with.
    pub fn chap(&self) -> &Chap {
        &self.chap
    }

    /// Flushes and drops the device, which zeroises its keys, then closes the portal so the port is free
    /// for the next `on`. Call after the initiator has disconnected.
    pub fn stop(self) -> io::Result<()> {
        let flushed = match self.vault.device().take() {
            Some(mut device) => device.flush(),
            None => Ok(()),
        };
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the blocking accept. A refused connect means the target thread has already ended, and
        // joining it below reports why.
        let _wake = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        let served = self
            .target
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("iSCSI target thread panicked")));
        flushed.and(served)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::block::BLOCK_SIZE;
    use crate::vault::{self, Fill, KdfParams, VaultKind};
    use std::fs::{self, OpenOptions};
    use std::path::{Path, PathBuf};

    const PASSWORD: &[u8] = b"dummy password";

    fn new_vault(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("vvault-test-{}-{name}.rsv", std::process::id()));
        let _ = fs::remove_file(&path);
        let kdf = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        vault::create(&path, PASSWORD, 64, VaultKind::Ntfs, kdf, Fill::Random).unwrap();
        path
    }

    fn unlock(path: &Path) -> EncryptedDevice {
        let file = OpenOptions::new().read(true).write(true).open(path);
        vault::unlock(file.unwrap(), PASSWORD).unwrap()
    }

    #[test]
    fn rt_02_the_port_is_not_one_of_the_old_ten() {
        let path = new_vault("port");
        let server = VaultServer::start(unlock(&path)).unwrap();
        assert!(!(3260..=3269).contains(&server.port()));
        TcpStream::connect((Ipv4Addr::LOCALHOST, server.port())).unwrap();
        server.stop().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rt_14_target_and_serial_do_not_hold_the_vault_name() {
        let path = new_vault("holiday-photos");
        let server = VaultServer::start(unlock(&path)).unwrap();
        let id = server.iqn().strip_prefix(IQN_PREFIX).unwrap().to_owned();
        server.stop().unwrap();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");

        let again = VaultServer::start(unlock(&path)).unwrap();
        assert_ne!(again.iqn(), format!("{IQN_PREFIX}{id}"));
        again.stop().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rt_09_sector_0_reaches_the_file_only_when_committed() {
        const TABLE: [u8; BLOCK_SIZE] = [0x55; BLOCK_SIZE];
        const NEXT: [u8; BLOCK_SIZE] = [0xaa; BLOCK_SIZE];
        let path = new_vault("sector-0");
        let two_sectors = [TABLE, NEXT].concat();
        let sectors_in_file = || {
            let mut sectors = vec![0; 2 * BLOCK_SIZE];
            unlock(&path).read_blocks(0, &mut sectors).unwrap();
            sectors
        };

        // Not committed, as after a crash: the initiator saw the sector, the file never did.
        let server = VaultServer::start(unlock(&path)).unwrap();
        server.hold_sector_0().unwrap();
        let mut disk = server.vault.clone();
        disk.write_blocks(0, &two_sectors).unwrap();
        disk.flush().unwrap();
        let mut seen = vec![0; 2 * BLOCK_SIZE];
        disk.read_blocks(0, &mut seen).unwrap();
        assert_eq!(seen, two_sectors);
        server.stop().unwrap();
        assert_eq!(sectors_in_file(), [[0; BLOCK_SIZE], NEXT].concat());

        let server = VaultServer::start(unlock(&path)).unwrap();
        server.hold_sector_0().unwrap();
        server.vault.clone().write_blocks(0, &TABLE).unwrap();
        server.commit_sector_0().unwrap();
        assert_eq!(sectors_in_file(), two_sectors);
        // From then on writes go straight through.
        server.vault.clone().write_blocks(0, &NEXT).unwrap();
        assert_eq!(sectors_in_file()[..BLOCK_SIZE], NEXT);
        server.stop().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn chap_secrets_are_16_alphabet_symbols_and_fresh() {
        let first = new_chap("iqn.x").unwrap();
        let second = new_chap("iqn.x").unwrap();
        assert_eq!(first.username, "iqn.x");
        assert_eq!(first.secret.len(), SECRET_LEN);
        assert!(first.secret.bytes().all(|b| SECRET_ALPHABET.contains(&b)));
        assert_ne!(*first.secret, *second.secret);
    }
}
