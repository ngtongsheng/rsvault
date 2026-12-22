//! Serves one unlocked vault over iSCSI on 127.0.0.1 inside the service, until `off` stops it. Each vault on
//! has its own portal port.

use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use rsvault::block::BlockDevice;
use rsvault::iscsi;
use rsvault::iscsi::chap::Chap;
use rsvault::vault::{self, EncryptedDevice};
use zeroize::Zeroizing;

use crate::output::Error;

/// Portal ports for vaults that are on, one each: up to 10 vaults on at once.
const VAULT_PORTS: RangeInclusive<u16> = 3260..=3269;

/// Binds the first port in `ports` that is free. A port in use, or one Windows reserves, is skipped.
fn bind_free_port(ports: RangeInclusive<u16>) -> io::Result<TcpListener> {
    let count = ports.len();
    for port in ports {
        match iscsi::bind_loopback(port) {
            Ok(listener) => return Ok(listener),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("{count} vaults are on; turn one off first"),
    ))
}

pub fn iqn(name: &str) -> String {
    format!("iqn.2026-12.local.rsvault:{name}")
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
struct SharedVault(Arc<Mutex<Option<EncryptedDevice>>>);

impl SharedVault {
    fn device(&self) -> MutexGuard<'_, Option<EncryptedDevice>> {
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
    port: u16,
    chap: Chap,
    primary_header_damaged: bool,
    stop: Arc<AtomicBool>,
    target: JoinHandle<io::Result<()>>,
}

impl VaultServer {
    /// Unlocks the vault in `file` (opened by the caller as the client) and serves it as `name` on the first
    /// free portal port; the password is not kept.
    pub fn start(name: &str, file: File, password: &[u8]) -> Result<Self, Error> {
        // Bind first: a busy port fails before Argon2 runs. A failed unlock drops the listener.
        let listener = bind_free_port(VAULT_PORTS)?;
        let port = listener.local_addr()?.port();
        let device = vault::unlock(file, password)?;
        let primary_header_damaged = device.primary_header_damaged();
        let vault = SharedVault(Arc::new(Mutex::new(Some(device))));
        let stop = Arc::new(AtomicBool::new(false));
        let chap = new_chap(&iqn(name))?;
        let target = thread::spawn({
            let (vault, stop, iqn, serial, chap) = (
                vault.clone(),
                Arc::clone(&stop),
                iqn(name),
                name.to_owned(),
                chap.clone(),
            );
            move || iscsi::serve_until(listener, &iqn, &serial, vault, chap, &stop)
        });
        Ok(Self {
            vault,
            port,
            chap,
            primary_header_damaged,
            stop,
            target,
        })
    }

    /// The portal port this vault is served on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The credential the initiator must log in with.
    pub fn chap(&self) -> &Chap {
        &self.chap
    }

    /// The vault opened from its backup header; the primary is damaged and was left as it is.
    pub fn primary_header_damaged(&self) -> bool {
        self.primary_header_damaged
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

    #[test]
    fn port_choice_skips_a_busy_port() {
        let first = *VAULT_PORTS.start();
        // Holds the first port if it is free; if the machine already uses it, it is busy either way.
        let _held = iscsi::bind_loopback(first);
        let listener = bind_free_port(VAULT_PORTS).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(VAULT_PORTS.contains(&port));
        assert_ne!(port, first);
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

    #[test]
    fn all_ports_busy_says_how_many_are_on() {
        let held = iscsi::bind_loopback(0).unwrap();
        let port = held.local_addr().unwrap().port();
        let error = bind_free_port(port..=port).unwrap_err();
        assert_eq!(error.to_string(), "1 vaults are on; turn one off first");
    }
}
