//! The reading side of one initiator's socket, with a deadline until the peer has proved who it is.

use std::io::{self, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub struct PeerReader {
    stream: TcpStream,
    /// When an unauthenticated peer is cut off. One deadline for the whole phase, not a timeout per read, so
    /// sending a byte now and then does not extend it.
    deadline: Option<Instant>,
}

impl PeerReader {
    /// Reads from `stream` until `allowed` has passed. A peer that stops reading our replies is cut off too.
    pub fn new(stream: TcpStream, allowed: Duration) -> io::Result<Self> {
        stream.set_write_timeout(Some(allowed))?;
        Ok(Self {
            stream,
            deadline: Some(Instant::now() + allowed),
        })
    }

    /// The peer is authenticated: it may now stay idle for as long as it likes.
    pub fn lift_deadline(&mut self) -> io::Result<()> {
        self.deadline = None;
        self.stream.set_read_timeout(None)?;
        self.stream.set_write_timeout(None)
    }
}

impl Read for PeerReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "not authenticated in time",
                ));
            }
            self.stream.set_read_timeout(Some(left))?;
        }
        self.stream.read(buf)
    }
}
