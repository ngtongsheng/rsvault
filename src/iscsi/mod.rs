//! Minimal iSCSI target (RFC 7143) serving one LUN to the Windows initiator on loopback.

pub mod chap;
mod connection;
pub mod login;
pub mod pdu;
pub mod scsi;
pub mod text;

use std::io::{self, BufReader};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::block::BlockDevice;
use chap::Chap;
use connection::{Connection, Target};

/// Binds the iSCSI port on 127.0.0.1 only; the vault must never be reachable off this machine.
pub fn bind_loopback(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

/// Serves `device` as LUN 0 of target `iqn` with unit serial `serial`, one thread per connection, until
/// accept fails. Only an initiator that proves `chap` gets a normal session; there is no unauthenticated mode.
pub fn serve<D: BlockDevice + Send + 'static>(
    listener: TcpListener,
    iqn: &str,
    serial: &str,
    device: D,
    chap: Chap,
) -> io::Result<()> {
    serve_until(listener, iqn, serial, device, chap, &AtomicBool::new(false))
}

/// Like [`serve`], but returns, closing the listener, at the first connection accepted after `stop` is set.
/// The owner sets `stop` and then connects once to wake the blocking accept.
pub fn serve_until<D: BlockDevice + Send + 'static>(
    listener: TcpListener,
    iqn: &str,
    serial: &str,
    device: D,
    chap: Chap,
    stop: &AtomicBool,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    let target = Arc::new(Target::new(
        iqn,
        serial,
        format!(
            "{}:{},{}",
            address.ip(),
            address.port(),
            login::TARGET_PORTAL_GROUP_TAG
        ),
        chap,
    ));
    let device = Arc::new(Mutex::new(device));
    for stream in listener.incoming() {
        let stream = stream?;
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let peer = stream.peer_addr()?;
        stream.set_nodelay(true)?;
        let reader = BufReader::new(stream.try_clone()?);
        let connection = Connection::new(reader, stream, Arc::clone(&target), Arc::clone(&device));
        thread::spawn(move || {
            eprintln!("{peer}: connected");
            match connection.run() {
                Ok(()) => eprintln!("{peer}: closed"),
                Err(e) => eprintln!("{peer}: {e}"),
            }
        });
    }
    Ok(())
}
