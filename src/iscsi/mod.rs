//! Minimal iSCSI target (RFC 7143) serving one LUN to the Windows initiator on loopback.

pub mod chap;
mod connection;
pub mod login;
pub mod pdu;
mod peer;
pub mod scsi;
pub mod text;
mod unproven;

use std::io::{self, BufReader};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::block::BlockDevice;
use chap::Chap;
use connection::{Connection, Target};
use peer::PeerReader;
use unproven::{Place, Unproven};

/// How long a peer may hold a connection without proving the CHAP secret.
const LOGIN_TIME: Duration = Duration::from_secs(10);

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
    serve_with(listener, iqn, serial, device, chap, stop, LOGIN_TIME)
}

fn serve_with<D: BlockDevice + Send + 'static>(
    listener: TcpListener,
    iqn: &str,
    serial: &str,
    device: D,
    chap: Chap,
    stop: &AtomicBool,
    login_time: Duration,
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
    let unproven = Arc::new(Unproven::default());
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            // The peer reset the connection before it was accepted; that must not end the target.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let place = unproven.admit();
        let (target, device) = (Arc::clone(&target), Arc::clone(&device));
        thread::spawn(move || {
            if let Err(e) = serve_stream(stream, target, device, login_time, place) {
                eprintln!("connection ended: {e}");
            }
        });
    }
    Ok(())
}

fn serve_stream<D: BlockDevice>(
    stream: TcpStream,
    target: Arc<Target>,
    device: Arc<Mutex<D>>,
    login_time: Duration,
    place: Place,
) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    eprintln!("{peer}: connected");
    stream.set_nodelay(true)?;
    let reader = BufReader::new(PeerReader::new(stream.try_clone()?, login_time, place)?);
    Connection::new(reader, stream, target, device)
        .run(|reader| reader.get_mut().lift_deadline())?;
    eprintln!("{peer}: closed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::connection::tests::{IQN, OneBlock, chap, chap_login, login_request};
    use super::pdu::{Pdu, opcode};
    use super::unproven::MAX_UNPROVEN;
    use super::*;
    use std::io::{Read, Write};
    use std::time::Instant;

    const SHORT: Duration = Duration::from_millis(300);
    const LONG: Duration = Duration::from_secs(60);
    /// How long to wait for what has to happen. Only a failure takes this long; a busy machine needs the room.
    const PATIENCE: Duration = Duration::from_secs(30);

    fn start(login_time: Duration) -> impl Fn() -> TcpStream {
        let listener = bind_loopback(0).unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let stop = AtomicBool::new(false);
            serve_with(listener, IQN, "test", OneBlock, chap(), &stop, login_time)
        });
        move || {
            let stream = TcpStream::connect(address).unwrap();
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            stream
        }
    }

    /// Whether the target hangs up on `client` within `wait`.
    fn closes_within(client: &mut TcpStream, wait: Duration) -> bool {
        let set = client.set_read_timeout(Some(wait));
        // What macOS answers for a connection that is already closed.
        if cfg!(target_os = "macos")
            && set
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::InvalidInput)
        {
            return true;
        }
        set.unwrap();
        match client.read(&mut [0; 1]) {
            Ok(n) => n == 0,
            Err(e) => matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ),
        }
    }

    fn ping(client: &mut TcpStream) {
        let mut ping = Pdu::new(opcode::NOP_OUT);
        ping.set_immediate();
        ping.set_u32(16, 1);
        ping.write_to(client).unwrap();
        assert_eq!(Pdu::read_from(client).unwrap().opcode(), opcode::NOP_IN);
    }

    #[test]
    fn a_full_list_drops_the_oldest_unproven_connection() {
        let connect = start(LONG);
        let mut held: Vec<_> = (0..MAX_UNPROVEN).map(|_| connect()).collect();
        assert!(!closes_within(&mut held[0], Duration::from_millis(100)));
        let mut newest = connect();
        assert!(closes_within(&mut held[0], PATIENCE));
        assert!(!closes_within(&mut held[1], Duration::from_millis(100)));
        assert!(!closes_within(&mut newest, Duration::from_millis(100)));
    }

    #[test]
    fn rt_12_an_authenticated_session_is_never_dropped_for_a_new_one() {
        let connect = start(LONG);
        let mut session = connect();
        chap_login(&mut session);
        // Answered only after the target has taken the session off the list.
        ping(&mut session);
        let mut silent: Vec<_> = (0..=MAX_UNPROVEN).map(|_| connect()).collect();
        assert!(closes_within(&mut silent[0], PATIENCE));
        ping(&mut session);
    }

    #[test]
    fn a_peer_that_trickles_its_login_is_cut_off() {
        let mut client = start(SHORT)();
        let started = Instant::now();
        // Each byte arrives well inside the time allowed, so only an overall deadline ends this.
        while started.elapsed() < SHORT * 3 && client.write_all(&[0x43]).is_ok() {
            thread::sleep(SHORT / 10);
        }
        assert!(closes_within(&mut client, PATIENCE));
    }

    #[test]
    fn a_discovery_session_keeps_the_deadline() {
        let mut client = start(SHORT)();
        login_request(
            &mut client,
            0x83, // T | CSG=0 | NSG=3
            &[
                ("InitiatorName", "iqn.test:client"),
                ("SessionType", "Discovery"),
                ("AuthMethod", "None"),
            ],
        );
        assert!(closes_within(&mut client, PATIENCE));
    }

    #[test]
    fn an_authenticated_session_may_stay_idle() {
        let mut client = start(SHORT)();
        chap_login(&mut client);
        ping(&mut client);
        thread::sleep(SHORT * 2);
        ping(&mut client);
    }
}
