//! `on` and `off` on macOS: the unlocked vault is served as one raw image file to the built-in NFS client over a
//! private Unix socket, and `hdiutil` attaches that file, so macOS mounts the exFAT inside.

mod disk_fs;

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{Config, MountOption};

use crate::disk_file::DiskFile;
use crate::mount_listing::{disk_at, server_socket_at};
use crate::vault;
use disk_fs::{DiskFs, IMAGE_NAME, Requests, UnlockedDisk};

const HDIUTIL: &str = "/usr/bin/hdiutil";
const DISKUTIL: &str = "/usr/sbin/diskutil";
const MOUNT: &str = "/sbin/mount";
const UMOUNT: &str = "/sbin/umount";
/// How long `off` retries an unmount and then waits for the server to end.
const END_TIMEOUT: Duration = Duration::from_secs(20);
const END_STEP: Duration = Duration::from_millis(50);

const WORK_FOLDER_PREFIX: &str = "shared-vault-";
/// File in the work folder with the server's socket on the first line and the folder the vault is open at on the
/// second, for `off`. `hdiutil info` would tell too, but it can wait for minutes on a server that is gone.
const NOTE: &str = "open-vault";

/// The server's own folder, closed to other accounts; the NFS mount is in it. Removed on drop.
struct WorkFolder(PathBuf);

impl WorkFolder {
    fn create() -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().canonicalize()?.join(format!(
            "{WORK_FOLDER_PREFIX}{}-{nanos}",
            std::process::id()
        ));
        // Fails if the folder exists, so nobody else can have made it.
        DirBuilder::new().mode(0o700).create(&path)?;
        let work = Self(path);
        fs::create_dir(work.nfs())?;
        Ok(work)
    }

    fn nfs(&self) -> PathBuf {
        self.0.join("nfs")
    }

    fn note(&self, folder: &Path) -> io::Result<()> {
        let socket = server_socket_at(&run(MOUNT, &[])?, &self.nfs())
            .ok_or_else(|| io::Error::other("the NFS mount is not in the mount table"))?;
        fs::write(
            self.0.join(NOTE),
            format!("{}\n{}", text(&socket)?, text(folder)?),
        )
    }
}

impl Drop for WorkFolder {
    fn drop(&mut self) {
        if let Err(e) = remove_work_folder(&self.0) {
            eprintln!("could not remove {}: {e}", self.0.display());
        }
    }
}

/// `remove_dir`, never recursive: a mount that is still there must not be emptied.
fn remove_work_folder(work: &Path) -> io::Result<()> {
    fs::remove_dir(work.join("nfs"))?;
    match fs::remove_file(work.join(NOTE)) {
        // The mount failed before there was something to note.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        removed => removed?,
    }
    fs::remove_dir(work)
}

fn run(program: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {} ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn text(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))
}

/// The absolute path of a mount folder, without asking the filesystem mounted there, which may be dead.
fn absolute(folder: &Path) -> io::Result<PathBuf> {
    let folder = std::path::absolute(folder)?;
    match (folder.parent(), folder.file_name()) {
        (Some(parent), Some(name)) => Ok(parent.canonicalize()?.join(name)),
        _ => Ok(folder),
    }
}

#[derive(Clone, Copy, Default)]
pub struct Options {
    /// A second process unmounts the NFS mount if this one dies.
    pub watcher: bool,
    /// Attach with `diskutil image attach`, which macOS 27 asks for in place of `hdiutil attach`.
    pub diskutil: bool,
}

/// Opens `vault` at the existing empty `folder` and serves it until `off`.
pub fn on(
    vault: &Path,
    folder: &Path,
    options: Options,
    password: impl FnOnce() -> io::Result<zeroize::Zeroizing<String>>,
) -> Result<(), Box<dyn Error>> {
    let folder = absolute(folder)?;
    let file = OpenOptions::new().read(true).write(true).open(vault)?;
    let size = vault::usable_bytes(file.metadata()?.len()).ok_or("not a vault: too short")?;
    let work = WorkFolder::create()?;
    let owner = fs::metadata(&work.0)?;

    let started = Instant::now();
    let disk = UnlockedDisk::default();
    let requests = Arc::new(Mutex::new(Requests::default()));
    let filesystem = DiskFs {
        disk: Arc::clone(&disk),
        requests: Arc::clone(&requests),
        size,
        uid: owner.uid(),
        gid: owner.gid(),
        modified: SystemTime::now(),
    };
    let mut config = Config::default();
    config
        .mount_options
        .push(MountOption::FSName("shared-vault".into()));
    if options.watcher {
        config.mount_options.push(MountOption::AutoUnmount);
    }
    let session = fuser::spawn_mount(filesystem, work.nfs(), &config)?;
    work.note(&folder)?;
    let served = Instant::now();

    // Only now: the watcher is a fork that keeps a copy of this process's memory, which must not hold keys.
    unlock_into(&disk, file, password()?.as_bytes())?;
    let unlocked = Instant::now();

    let image = work.nfs().join(IMAGE_NAME);
    let (folder, image) = (text(&folder)?, text(&image)?);
    let attached = if options.diskutil {
        let how = ["--mountOptions", "nobrowse", "--mountPoint", folder, image];
        run(DISKUTIL, &[&["image", "attach"], &how[..]].concat())?
    } else {
        let raw = ["-imagekey", "diskimage-class=CRawDiskImage"];
        let how = ["-nobrowse", "-mountpoint", folder, image];
        run(HDIUTIL, &[&["attach"], &raw[..], &how[..]].concat())?
    };
    eprint!("{attached}");
    println!(
        "on: serve {} ms, unlock {} ms, attach {} ms",
        (served - started).as_millis(),
        (unlocked - served).as_millis(),
        unlocked.elapsed().as_millis()
    );

    // Ends when `off` unmounts the NFS mount.
    session.join()?;
    if let Some(disk) = disk.get() {
        disk.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush()?;
    }
    // Drops the keys before `off` sees the work folder disappear and returns.
    drop(disk);
    println!(
        "off: {:?}",
        requests.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

fn unlock_into(
    disk: &OnceLock<Mutex<DiskFile<vault::EncryptedDevice>>>,
    file: fs::File,
    password: &[u8],
) -> Result<(), Box<dyn Error>> {
    let unlocked = vault::unlock(file, password)?;
    disk.set(Mutex::new(DiskFile::new(unlocked)))
        .map_err(|_| "the vault is already unlocked".into())
}

/// Repeats `attempt` until it works or `END_TIMEOUT` has passed.
fn retry(attempt: impl Fn() -> io::Result<()>) -> io::Result<()> {
    let deadline = Instant::now() + END_TIMEOUT;
    loop {
        match attempt() {
            Err(_) if Instant::now() < deadline => thread::sleep(END_STEP),
            done => return done,
        }
    }
}

/// The work folder and server socket of the vault open at `folder`.
fn find_open(folder: &Path) -> io::Result<Option<(PathBuf, PathBuf)>> {
    for entry in fs::read_dir(std::env::temp_dir().canonicalize()?)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(WORK_FOLDER_PREFIX) {
            continue;
        }
        let note = match fs::read_to_string(entry.path().join(NOTE)) {
            Ok(note) => note,
            // A vault that is just being opened or closed.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if let Some((socket, open_at)) = note.split_once('\n')
            && Path::new(open_at) == folder
        {
            return Ok(Some((entry.path(), PathBuf::from(socket))));
        }
    }
    Ok(None)
}

/// Closes the vault open at `folder`. If its server is gone, cleans up after it: writes that had not reached the
/// vault file are lost.
pub fn off(folder: &Path) -> Result<(), Box<dyn Error>> {
    let folder = absolute(folder)?;
    let (work, socket) = find_open(&folder)?.ok_or("no vault is open there")?;
    let nfs = work.join("nfs");
    let mounts = run(MOUNT, &[])?;
    let disk = disk_at(&mounts, &folder);

    if UnixStream::connect(&socket).is_err() {
        eprintln!("the server is gone, cleaning up");
        // The NFS mount first: with nobody to answer it, a detach would wait for it. A watcher may have been here.
        if server_socket_at(&mounts, &nfs).is_some() {
            run(UMOUNT, &["-f", text(&nfs)?])?;
        }
        if let Some(disk) = disk {
            run(HDIUTIL, &["detach", "-force", disk])?;
        }
        fs::remove_file(&socket)?;
        fs::remove_dir(socket.parent().ok_or("the socket has no folder")?)?;
        remove_work_folder(&work)?;
        return Ok(());
    }

    let started = Instant::now();
    if let Some(disk) = disk {
        run(HDIUTIL, &["detach", disk])?;
    }
    let detached = Instant::now();
    // The image may stay open for a moment after the disk is gone.
    retry(|| run(UMOUNT, &[text(&nfs)?]).map(drop))?;
    let unmounted = Instant::now();
    // The server removes its folder last.
    retry(|| match work.try_exists()? {
        true => Err(io::Error::other("the server did not end")),
        false => Ok(()),
    })?;
    println!(
        "detach {} ms, unmount {} ms, server end {} ms",
        (detached - started).as_millis(),
        (unmounted - detached).as_millis(),
        unmounted.elapsed().as_millis()
    );
    Ok(())
}
