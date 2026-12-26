//! Serves one unlocked vault over iSCSI on 127.0.0.1 inside the service, until `off` stops it. Each vault on
//! has its own portal port.

use std::io;
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use crate::block::BlockDevice;
use crate::iscsi;
use crate::iscsi::chap::Chap;
use crate::vault::{EncryptedDevice, VaultKind};
use crate::windows::held_sector::HeldSector;
use crate::windows::hidden_volume::{HiddenVolume, Marker};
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

/// The unlocked disk, by the kind of the vault.
enum VaultDisk {
    Ntfs(HeldSector<EncryptedDevice>),
    Shared(Box<HiddenVolume<EncryptedDevice>>),
}

impl VaultDisk {
    fn new(device: EncryptedDevice, is_new: bool) -> io::Result<Self> {
        Ok(match device.kind() {
            VaultKind::Ntfs => Self::Ntfs(HeldSector::new(device)),
            VaultKind::Shared => Self::Shared(Box::new(HiddenVolume::new(device, is_new)?)),
        })
    }

    fn ntfs(&mut self) -> io::Result<&mut HeldSector<EncryptedDevice>> {
        match self {
            Self::Ntfs(disk) => Ok(disk),
            Self::Shared(_) => Err(io::Error::other("not an NTFS vault")),
        }
    }

    fn shared(&mut self) -> io::Result<&mut HiddenVolume<EncryptedDevice>> {
        match self {
            Self::Shared(disk) => Ok(disk),
            Self::Ntfs(_) => Err(io::Error::other("not a shared vault")),
        }
    }

    fn blocks(&mut self) -> &mut dyn BlockDevice {
        match self {
            Self::Ntfs(disk) => disk,
            Self::Shared(disk) => disk.as_mut(),
        }
    }
}

struct Served {
    disk: Mutex<Option<VaultDisk>>,
    /// The initiator logged in, or the vault is off.
    changed: Condvar,
}

/// The unlocked vault, shared by the target's connections and `stop`, which takes it away.
#[derive(Clone)]
struct ServedVault(Arc<Served>);

impl ServedVault {
    fn new(disk: VaultDisk) -> Self {
        Self(Arc::new(Served {
            disk: Mutex::new(Some(disk)),
            changed: Condvar::new(),
        }))
    }

    fn device(&self) -> MutexGuard<'_, Option<VaultDisk>> {
        self.0.disk.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `work` on the disk of a shared vault that is on.
    fn with_shared<T>(
        &self,
        work: impl FnOnce(&mut HiddenVolume<EncryptedDevice>) -> io::Result<T>,
    ) -> io::Result<T> {
        work(self.device().as_mut().ok_or_else(vault_is_off)?.shared()?)
    }
}

fn vault_is_off() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "vault is off")
}

impl BlockDevice for ServedVault {
    fn block_count(&self) -> u64 {
        self.device()
            .as_mut()
            .map_or(0, |disk| disk.blocks().block_count())
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .blocks()
            .read_blocks(lba, buf)
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        self.device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .blocks()
            .write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .blocks()
            .flush()
    }

    fn logged_in(&mut self) -> io::Result<()> {
        let hidden = self
            .device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .blocks()
            .logged_in();
        self.0.changed.notify_all();
        hidden
    }
}

/// The volume of a shared vault, as the target serves it. Outlives the vault, and then says that it is off.
#[derive(Clone)]
pub struct SharedVolume {
    vault: ServedVault,
    iqn: String,
    port: u16,
}

impl SharedVolume {
    pub fn iqn(&self) -> &str {
        &self.iqn
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// What the partition's first sector reads as while the volume is hidden, or `None` when it shows.
    pub fn marker(&self) -> io::Result<Option<Marker>> {
        self.vault.with_shared(|disk| Ok(disk.marker().copied()))
    }

    /// See [`HiddenVolume::show`].
    pub fn show(&self, marker: &Marker) -> io::Result<()> {
        self.vault.with_shared(|disk| disk.show(marker))
    }

    pub fn never_formatted(&self) -> io::Result<bool> {
        self.vault.with_shared(|disk| Ok(disk.never_formatted()))
    }

    /// See [`HiddenVolume::formatted`].
    pub fn formatted(&self) -> io::Result<()> {
        self.vault.with_shared(HiddenVolume::formatted)
    }

    /// Waits until the initiator logs in again, which hides the volume. False once the vault is off.
    pub fn wait_until_hidden(&self) -> bool {
        let mut disk = self.vault.device();
        loop {
            match disk.as_mut().map(VaultDisk::shared) {
                Some(Ok(shared)) if shared.marker().is_none() => {}
                Some(Ok(_)) => return true,
                Some(Err(_)) | None => return false,
            }
            disk = self
                .vault
                .0
                .changed
                .wait(disk)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

pub struct VaultServer {
    vault: ServedVault,
    kind: VaultKind,
    is_new: bool,
    iqn: String,
    port: u16,
    chap: Chap,
    stop: Arc<AtomicBool>,
    target: JoinHandle<io::Result<()>>,
}

impl VaultServer {
    /// Serves an unlocked vault under a fresh target name, on a loopback port that Windows picks: any account could hold
    /// a fixed one. Refuses a vault that was used and has lost the start of its disk, before Windows gets to see it.
    pub fn start(mut device: EncryptedDevice) -> io::Result<Self> {
        let is_new = device.is_new()?;
        let listener = iscsi::bind_loopback(0)?;
        let port = listener.local_addr()?.port();
        let kind = device.kind();
        let vault = ServedVault::new(VaultDisk::new(device, is_new)?);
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
            kind,
            is_new,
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

    pub fn kind(&self) -> VaultKind {
        self.kind
    }

    /// Whether the vault had never been turned on. Only then may its disk be formatted.
    pub fn is_new(&self) -> bool {
        self.is_new
    }

    /// The volume of a shared vault; an error for any other.
    pub fn shared_volume(&self) -> io::Result<SharedVolume> {
        self.vault.with_shared(|_| Ok(()))?;
        Ok(SharedVolume {
            vault: self.vault.clone(),
            iqn: self.iqn.clone(),
            port: self.port,
        })
    }

    /// Keeps sector 0 out of the vault file until [`VaultServer::commit_sector_0`].
    pub fn hold_sector_0(&self) -> io::Result<()> {
        self.vault
            .device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .ntfs()?
            .hold()
    }

    pub fn commit_sector_0(&self) -> io::Result<()> {
        self.vault
            .device()
            .as_mut()
            .ok_or_else(vault_is_off)?
            .ntfs()?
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
            Some(mut disk) => disk.blocks().flush(),
            None => Ok(()),
        };
        self.vault.0.changed.notify_all();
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
pub mod tests {
    use super::*;

    use crate::block::BLOCK_SIZE;
    use crate::vault::{self, Fill, KdfParams, VaultKind};
    use std::fs::{self, OpenOptions};
    use std::path::{Path, PathBuf};

    const PASSWORD: &[u8] = b"dummy password";

    fn new_vault(name: &str) -> PathBuf {
        new_vault_of(name, VaultKind::Ntfs, 64)
    }

    /// Shared with the tests of `mount`.
    pub fn new_vault_of(name: &str, kind: VaultKind, sectors: u64) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("vvault-test-{}-{name}.rsv", std::process::id()));
        let _ = fs::remove_file(&path);
        let kdf = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        vault::create(&path, PASSWORD, sectors, kind, kdf, Fill::Random).unwrap();
        path
    }

    pub fn unlock(path: &Path) -> EncryptedDevice {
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
    fn a_shared_volume_is_hidden_until_shown_and_after_every_login() {
        const FIRST: u64 = crate::shared_disk::PARTITION_START as u64;
        let path = new_vault_of("hidden", VaultKind::Shared, 4096);
        let server = VaultServer::start(unlock(&path)).unwrap();
        assert_eq!(server.kind(), VaultKind::Shared);
        server.hold_sector_0().unwrap_err();
        let volume = server.shared_volume().unwrap();
        assert!(volume.never_formatted().unwrap());
        let mut disk = server.vault.clone();
        let mut first = [0; BLOCK_SIZE];

        disk.logged_in().unwrap();
        let marker = volume.marker().unwrap().unwrap();
        disk.read_blocks(FIRST, &mut first).unwrap();
        assert_eq!(first, marker);
        volume.show(&marker).unwrap();
        disk.read_blocks(FIRST, &mut first).unwrap();
        assert_eq!(first, [0; BLOCK_SIZE]);
        volume.formatted().unwrap();

        let waiting = thread::spawn({
            let volume = volume.clone();
            move || (volume.wait_until_hidden(), volume)
        });
        disk.logged_in().unwrap();
        let (hidden, volume) = waiting.join().unwrap();
        assert!(hidden);
        volume.show(&marker).unwrap_err();
        volume.show(&volume.marker().unwrap().unwrap()).unwrap();

        let waiting = thread::spawn(move || volume.wait_until_hidden());
        server.stop().unwrap();
        assert!(!waiting.join().unwrap());
        // It has its partition table now, so it is not new any more.
        let server = VaultServer::start(unlock(&path)).unwrap();
        assert!(!server.shared_volume().unwrap().never_formatted().unwrap());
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
