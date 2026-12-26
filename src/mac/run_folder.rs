//! The folder of one opening of a vault, closed to other accounts: the NFS mount is in it, and a few small files tell
//! `status` and `off` about it. The process that serves the vault holds a lock on one of them, which ends with the
//! process however it ends.

use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::commands::{UMOUNT, retry, run, text};
use super::log::Log;
use super::mount_guard;
use super::mount_listing::MountTable;
use super::{platform, private_folder};

/// Spotlight leaves a folder with this ending alone.
const ALL: &str = "on.noindex";
/// In the folder of all: held by whoever opens a vault or cleans up after one.
const TURN: &str = "turn";
const NFS: &str = "nfs";
pub const IMAGE_NAME: &str = "disk.img";
/// Held by the process that serves the vault, whose number is in it.
const LOCK: &str = "lock";
/// The mount folder of the vault.
const FOLDER: &str = "folder";
/// The server's socket for the NFS client.
const SOCKET: &str = "socket";
const LOG: &str = "log";

/// Files that are there or not.
#[derive(Clone, Copy)]
pub enum Mark {
    /// The vault is on.
    On,
    /// `off` is about to unmount the volume.
    Closing,
    /// The unmount of `off` has ended, so no write of the volume can come any more.
    Unmounted,
    /// The volume is closed, and the vault file is being saved under another name, which can take long.
    Saving,
}

impl Mark {
    const ALL: [Self; 4] = [Self::On, Self::Closing, Self::Unmounted, Self::Saving];

    fn name(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Closing => "closing",
            Self::Unmounted => "unmounted",
            Self::Saving => "saving",
        }
    }
}

/// The folder of all run folders.
pub fn all() -> io::Result<PathBuf> {
    Ok(platform::app_dir()?.join(ALL))
}

/// One vault opens or is cleaned up after at a time: until a guard knows its own disk it refuses all that could be it.
pub struct Turn(#[expect(dead_code, reason = "held for its lock")] File);

/// Longer than `off` tries to unmount a volume that is in use.
const CLOSING_FOR: Duration = Duration::from_secs(10);

impl Turn {
    pub fn wait() -> io::Result<Self> {
        let all = all()?;
        private_folder::create(&all)?;
        let uid = private_folder::own_uid(&platform::app_dir()?)?;
        private_folder::only_ours(&all, uid)?;
        let file = File::create(all.join(TURN))?;
        file.lock()?;
        Ok(Self(file))
    }
}

/// Found by its name: `<vault>.<process>-<time>`.
#[derive(Clone)]
pub struct RunFolder {
    pub vault: String,
    path: PathBuf,
}

impl RunFolder {
    /// The folders of all vaults, those of processes that are gone too.
    pub fn find_all() -> io::Result<Vec<Self>> {
        let entries = match fs::read_dir(all()?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && let Some((vault, _)) = name.split_once('.')
            {
                found.push(Self {
                    vault: vault.to_owned(),
                    path: entry.path(),
                });
            }
        }
        Ok(found)
    }

    pub fn find(vault: &str) -> io::Result<Vec<Self>> {
        let mut found = Self::find_all()?;
        found.retain(|run| run.vault == vault);
        Ok(found)
    }

    /// A new one for this process, which holds its lock as long as the file is open.
    pub fn create(_turn: &Turn, vault: &str, folder: &Path) -> io::Result<(Self, File)> {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let process = std::process::id();
        // In letters that a URL keeps, as the guard finds the disk by this name in one.
        let path = all()?
            .canonicalize()?
            .join(format!("{vault}.{process}-{nanos}"));
        let mut closed = DirBuilder::new();
        closed.mode(0o700);
        // Fails if it exists.
        closed.create(&path)?;
        closed.create(path.join(NFS))?;
        let mut lock = File::create(path.join(LOCK))?;
        lock.lock()?;
        write!(lock, "{process}")?;
        fs::write(path.join(FOLDER), text(folder)?)?;
        let run = Self {
            vault: vault.to_owned(),
            path,
        };
        Ok((run, lock))
    }

    pub fn nfs(&self) -> PathBuf {
        self.path.join(NFS)
    }

    pub fn image(&self) -> PathBuf {
        self.nfs().join(IMAGE_NAME)
    }

    pub fn log(&self) -> io::Result<Log> {
        Log::create(&self.path.join(LOG))
    }

    /// The mount folder, or `None` if the process ended before it wrote that down.
    pub fn folder(&self) -> io::Result<Option<PathBuf>> {
        self.note(FOLDER)
    }

    fn note(&self, name: &str) -> io::Result<Option<PathBuf>> {
        match fs::read_to_string(self.path.join(name)) {
            Ok(path) if path.is_empty() => Ok(None),
            Ok(path) => Ok(Some(path.into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes down where the server listens, to remove that after a crash.
    pub fn note_socket(&self) -> io::Result<()> {
        let socket = MountTable::read()?
            .server_socket_at(&self.nfs())
            .ok_or_else(|| io::Error::other("the NFS mount is not in the mount table"))?;
        fs::write(self.path.join(SOCKET), text(&socket)?)
    }

    pub fn set(&self, mark: Mark) -> io::Result<()> {
        File::create(self.path.join(mark.name())).map(drop)
    }

    pub fn clear(&self, mark: Mark) -> io::Result<()> {
        remove_if_there(&self.path.join(mark.name()))
    }

    pub fn has(&self, mark: Mark) -> bool {
        self.path.join(mark.name()).exists()
    }

    /// Whether `off` is at work. It gives up before this long; an older mark is from one that was ended, and must not let
    /// somebody else's unmount pass for one of the owner.
    pub fn is_closing(&self) -> bool {
        fs::metadata(self.path.join(Mark::Closing.name()))
            .and_then(|mark| mark.modified())
            .is_ok_and(|set| set.elapsed().is_ok_and(|age| age < CLOSING_FOR))
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Whether the process that made it still runs.
    pub fn is_served(&self) -> io::Result<bool> {
        let lock = match File::open(self.path.join(LOCK)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            lock => lock?,
        };
        // Shared, so that two that look do not take each other for the process.
        match lock.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// Never recursive: a mount that is still there must not be emptied.
    pub fn remove(&self) -> io::Result<()> {
        if let Err(e) = fs::remove_dir(self.nfs())
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
        for name in [FOLDER, SOCKET, LOG]
            .into_iter()
            .chain(Mark::ALL.map(Mark::name))
        {
            remove_if_there(&self.path.join(name))?;
        }
        // Last, as `status` and `off` go by it.
        remove_if_there(&self.path.join(LOCK))?;
        fs::remove_dir(&self.path)
    }

    /// Takes away what a process that was killed, a logout or a restart left behind.
    pub fn clean_up(&self, _turn: &Turn) -> io::Result<()> {
        let nfs = self.nfs();
        // Finds the disk by the image it comes from: by its number it could be another one after a restart. The guard of
        // that opening may be at it too. Nothing here may look at `nfs` itself before it is unmounted: with nobody to
        // answer, that waits in the kernel.
        mount_guard::remove_left_over(text(&self.image())?)?;
        retry(|| match MountTable::read()?.source_at(&nfs) {
            Some(_) => run(UMOUNT, &["-f", text(&nfs)?]).map(drop),
            None => Ok(()),
        })?;
        if let Some(folder) = self.folder()? {
            retry(|| force_unmount(&folder))?;
        }
        if let Some(socket) = self.note(SOCKET)? {
            remove_if_there(&socket)?;
            if let Some(parent) = socket.parent()
                && parent.exists()
            {
                fs::remove_dir(parent)?;
            }
        }
        retry(|| self.remove())
    }
}

/// Takes the volume of a disk away from `folder`, if there is one.
pub fn force_unmount(folder: &Path) -> io::Result<()> {
    match MountTable::read()?.source_at(folder) {
        Some(source) if source.starts_with("/dev/disk") => {
            run(UMOUNT, &["-f", text(folder)?]).map(drop)
        }
        _ => Ok(()),
    }
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}
