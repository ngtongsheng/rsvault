//! The process that mounts the disk of one image for its owner and refuses what others ask of Disk Arbitration for it:
//! `mount-guard.c`, a program of its own because it needs calls that this crate, without `unsafe`, cannot make.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::commands::{run_within, text};
use super::helper;
use super::log::Log;

/// Built by `build.rs` and installed next to the program.
const PROGRAM: &str = "vvault-mount-guard";
/// Longer than the guard waits for Disk Arbitration.
const ANSWER: Duration = Duration::from_secs(90);

/// What the guard says without being waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// The volume is at its folder; the answer to [`MountGuard::asker`].
    Here,
    /// The volume is no longer mounted at its folder.
    Gone,
    /// It is mounted for somebody else.
    Elsewhere,
    /// The guard itself ended.
    Ended,
}

/// Ends on drop. If this process dies, it goes on refusing until the disk is gone.
pub struct MountGuard {
    process: Child,
    /// `None` once the guard was left to itself.
    requests: Option<Requests>,
    answers: Receiver<String>,
    listener: Option<JoinHandle<()>>,
}

type Requests = Arc<Mutex<Option<ChildStdin>>>;

fn send(requests: &Requests, line: &str) -> io::Result<()> {
    match &mut *requests.lock().unwrap_or_else(PoisonError::into_inner) {
        Some(pipe) => pipe.write_all(line.as_bytes()),
        None => Err(io::Error::other("the mount guard was left")),
    }
}

/// The guard, looked for and checked once: it also answers for the mount table, which is read again and again.
pub fn program() -> io::Result<String> {
    static FOUND: OnceLock<String> = OnceLock::new();
    if let Some(found) = FOUND.get() {
        return Ok(found.clone());
    }
    let found = text(&helper::find(PROGRAM)?)?.to_owned();
    Ok(FOUND.get_or_init(|| found).clone())
}

/// Unmounts and detaches what a process that is gone left of `image`.
pub fn remove_left_over(image: &str) -> io::Result<()> {
    run_within(ANSWER, &program()?, &[image, "left-over"]).map(drop)
}

impl MountGuard {
    /// Returns once it is asked before every mount.
    pub fn start(image: &str, log: &Log, news: impl Fn(News) + Send + 'static) -> io::Result<Self> {
        let mut process = Command::new(program()?)
            .arg(image)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log.file()?)
            .spawn()?;
        let (Some(requests), Some(output)) = (process.stdin.take(), process.stdout.take()) else {
            return Err(io::Error::other("the mount guard has no pipes"));
        };
        let (answer, answers) = mpsc::channel();
        let listener = thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                match line.as_str() {
                    "here" => news(News::Here),
                    "gone" => news(News::Gone),
                    "elsewhere" => news(News::Elsewhere),
                    // Fails when nobody waits for an answer any more.
                    _ => drop(answer.send(line)),
                }
            }
            news(News::Ended);
        });
        let guard = Self {
            process,
            requests: Some(Arc::new(Mutex::new(Some(requests)))),
            answers,
            listener: Some(listener),
        };
        guard.expect("ready")?;
        Ok(guard)
    }

    /// Mounts `partition`, such as `disk4s1`, at `folder` and nowhere else.
    pub fn mount(&self, partition: &str, folder: &str) -> io::Result<()> {
        if let Some(requests) = &self.requests {
            send(requests, &format!("mount {partition} {folder}\n"))?;
        }
        self.expect("mounted")
    }

    /// Asks whether the volume is at its folder. The answer comes as [`News`].
    pub fn asker(&self) -> Box<dyn Fn() + Send> {
        let requests = self.requests.clone();
        Box::new(move || {
            // Without a guard there is other news.
            if let Some(requests) = &requests {
                let _ = send(requests, "look\n");
            }
        })
    }

    fn expect(&self, expected: &str) -> io::Result<()> {
        match self.answers.recv_timeout(ANSWER) {
            Ok(answer) if answer == expected => Ok(()),
            Ok(answer) => Err(io::Error::other(format!("the mount guard {answer}"))),
            Err(_) => Err(io::Error::other("the mount guard did not answer")),
        }
    }

    /// Fails if it has ended.
    pub fn check(&mut self) -> io::Result<()> {
        match self.process.try_wait()? {
            None => Ok(()),
            Some(status) => Err(io::Error::other(format!("the mount guard ended: {status}"))),
        }
    }

    /// Lets it do what it does when this process dies: refuse until the disk is gone, and have it go.
    pub fn leave(mut self) {
        if let Some(requests) = self.requests.take() {
            requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        self.listener = None;
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if self.requests.is_none() {
            return;
        }
        // Fails only if it has ended.
        let _ = self.process.kill();
        let _ = self.process.wait();
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rm_08_the_guard_takes_only_an_image_of_its_own_account() {
        let program = program().unwrap();
        // The name that ends the path of every image, and a folder of root.
        for foreign in [
            "disk.img",
            "nfs/disk.img",
            "/disk.img",
            "/usr/lib/nfs/disk.img",
        ] {
            let refused = run_within(Duration::from_secs(10), &program, &[foreign, "left-over"]);
            let refused = refused.unwrap_err().to_string();
            assert!(refused.contains("not the image of a vault"), "{refused}");
        }
    }
}
