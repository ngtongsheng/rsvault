//! The process that mounts the disk of one image for its owner and refuses what others ask of Disk Arbitration for it.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::PoisonError;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use super::disk_fs::UnlockedDisk;

/// Built from `mac/mount-guard.c`.
const MOUNT_GUARD: &str = env!("MOUNT_GUARD");
/// Longer than the guard waits for Disk Arbitration.
const ANSWER: Duration = Duration::from_secs(90);

/// Ends on drop. If this process dies, it goes on refusing until the disk is gone.
pub struct MountGuard {
    process: Child,
    requests: ChildStdin,
    answers: Receiver<String>,
}

impl MountGuard {
    /// Returns once it is asked before every mount. When the volume is taken away from its folder, or the guard ends,
    /// `served` shows nothing any more.
    pub fn start(image: &str, served: UnlockedDisk) -> io::Result<Self> {
        let mut process = Command::new(MOUNT_GUARD)
            .arg(image)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let (Some(requests), Some(output)) = (process.stdin.take(), process.stdout.take()) else {
            return Err(io::Error::other("the mount guard has no pipes"));
        };
        let (answer, answers) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if line == "gone" {
                    break;
                }
                // Fails when nobody waits for an answer any more.
                if answer.send(line).is_err() {
                    break;
                }
            }
            if let Some(disk) = served.get() {
                let mut disk = disk.lock().unwrap_or_else(PoisonError::into_inner);
                disk.device().take_away();
            }
        });
        let guard = Self {
            process,
            requests,
            answers,
        };
        guard.expect("ready")?;
        Ok(guard)
    }

    /// Mounts `partition`, such as `disk4s1`, at `folder` and nowhere else.
    pub fn mount(&mut self, partition: &str, folder: &str) -> io::Result<()> {
        self.requests
            .write_all(format!("{partition} {folder}\n").as_bytes())?;
        self.expect("mounted")
    }

    fn expect(&self, expected: &str) -> io::Result<()> {
        match self.answers.recv_timeout(ANSWER) {
            Ok(answer) if answer == expected => Ok(()),
            Ok(answer) => Err(io::Error::other(format!("the mount guard {answer}"))),
            Err(_) => Err(io::Error::other("the mount guard did not answer")),
        }
    }

    pub fn check(&mut self) -> io::Result<()> {
        match self.process.try_wait()? {
            None => Ok(()),
            Some(status) => Err(io::Error::other(format!("the mount guard ended: {status}"))),
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Err(e) = self.process.kill().and_then(|()| self.process.wait()) {
            eprintln!("could not end the mount guard: {e}");
        }
    }
}
