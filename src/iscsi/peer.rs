//! The reading side of one initiator's socket, on probation until the peer has proved who it is.

use std::io::{self, Read};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use super::unproven::Place;

/// How soon a silent unauthenticated peer is looked at again: first at once, doubling while it stays silent. A login
/// must be over before a flood of newer connections takes its place, so the gaps between its requests must not cost
/// a full poll each.
const FIRST_POLL: Duration = Duration::from_micros(50);
const LONGEST_POLL: Duration = Duration::from_millis(10);

pub struct PeerReader {
    stream: TcpStream,
    /// Set until the peer is authenticated.
    probation: Option<Probation>,
}

struct Probation {
    /// One deadline for the whole phase, not a timeout per read, so sending a byte now and then does not extend it.
    deadline: Instant,
    place: Place,
}

impl PeerReader {
    /// Reads from `stream` until `allowed` has passed or `place` is taken by a newer connection. The socket does
    /// not block meanwhile: Windows lets no other thread wake a blocked read, and a peer that stops reading our
    /// replies then fails the write at once.
    pub(super) fn new(stream: TcpStream, allowed: Duration, place: Place) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            probation: Some(Probation {
                deadline: Instant::now() + allowed,
                place,
            }),
        })
    }

    /// The peer is authenticated: it gives up its place and may stay idle for as long as it likes.
    pub fn lift_deadline(&mut self) -> io::Result<()> {
        self.probation = None;
        self.stream.set_nonblocking(false)
    }
}

impl Read for PeerReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(probation) = &self.probation else {
            return self.stream.read(buf);
        };
        let mut wait = FIRST_POLL;
        loop {
            if probation.place.is_evicted() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "not authenticated, and a newer connection needs the place",
                ));
            }
            if Instant::now() >= probation.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "not authenticated in time",
                ));
            }
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(wait),
                result => return result,
            }
            wait = (wait * 2).min(LONGEST_POLL);
        }
    }
}
