//! Runs the programs of macOS that attach, mount and unmount. Each can wait for a disk that no longer answers, so none is
//! waited for without a limit.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const DF: &str = "/bin/df";
pub const DISKUTIL: &str = "/usr/sbin/diskutil";
pub const FSCK_EXFAT: &str = "/sbin/fsck_exfat";
pub const HDIUTIL: &str = "/usr/bin/hdiutil";
pub const ID: &str = "/usr/bin/id";
pub const LS: &str = "/bin/ls";
pub const MOUNT: &str = "/sbin/mount";
pub const NEWFS_EXFAT: &str = "/sbin/newfs_exfat";
pub const SW_VERS: &str = "/usr/bin/sw_vers";
pub const UMOUNT: &str = "/sbin/umount";

const LIMIT: Duration = Duration::from_secs(60);
/// How long [`retry`] goes on.
pub const RETRY_FOR: Duration = Duration::from_secs(20);
const RETRY_STEP: Duration = Duration::from_millis(50);

/// What `program` prints, or why it failed.
pub fn run(program: &str, args: &[&str]) -> io::Result<String> {
    run_within(LIMIT, program, args)
}

/// [`run`] for a program whose work grows with the size of the vault.
pub fn run_within(limit: Duration, program: &str, args: &[&str]) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (output, errors) = (read_all(child.stdout.take()), read_all(child.stderr.take()));
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            // Not waited for: a program that is stuck in the kernel does not end.
            let _ = child.kill();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{program} did not end within {} s; if this happens again, restart the Mac",
                    limit.as_secs()
                ),
            ));
        }
        thread::sleep(Duration::from_millis(2));
    };
    // A program that it started may hold the pipes open for longer.
    let text = |from: mpsc::Receiver<String>| from.recv_timeout(LIMIT).unwrap_or_default();
    let (output, errors) = (text(output), text(errors));
    if status.success() {
        return Ok(output);
    }
    let said = if errors.trim().is_empty() {
        output
    } else {
        errors
    };
    Err(io::Error::other(format!(
        "{program} failed ({status}): {}",
        said.trim()
    )))
}

fn read_all(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<String> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            // What came before an error is still worth showing.
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = send.send(String::from_utf8_lossy(&bytes).into_owned());
    });
    receive
}

/// Repeats `attempt` until it works or `limit` has passed, and then returns its last error.
pub fn retry_for<T>(limit: Duration, mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + limit;
    loop {
        match attempt() {
            Err(_) if Instant::now() < deadline => thread::sleep(RETRY_STEP),
            done => return done,
        }
    }
}

pub fn retry<T>(attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    retry_for(RETRY_FOR, attempt)
}

/// Paths go to programs as text and to the mount guard as one line.
pub fn text(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|path| !path.contains('\n'))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a path that Vault can use", path.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_the_output_or_the_reason() {
        assert_eq!(run("/bin/echo", &["a", "b"]).unwrap(), "a b\n");
        let failed = run("/bin/sh", &["-c", "echo why >&2; exit 3"]).unwrap_err();
        assert!(failed.to_string().contains("why"), "{failed}");
    }

    #[test]
    fn does_not_wait_for_ever() {
        let limit = Duration::from_millis(100);
        let error = run_within(limit, "/bin/sleep", &["20"]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
