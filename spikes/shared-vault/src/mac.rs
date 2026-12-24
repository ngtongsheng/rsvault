//! `on` and `off` on macOS: the unlocked vault is served as one raw image file to the built-in NFS client over a
//! private Unix socket, and `hdiutil` attaches that file, so macOS mounts the exFAT inside.

mod disk_fs;

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{Config, MountOption};

use crate::disk_file::DiskFile;
use crate::mount_listing::{AttachedImage, image_mounted_at, server_socket};
use crate::vault;
use disk_fs::{DiskFs, IMAGE_NAME, Requests, UnlockedDisk};

const HDIUTIL: &str = "/usr/bin/hdiutil";
const MOUNT: &str = "/sbin/mount";
const UMOUNT: &str = "/sbin/umount";
/// How long `off` retries an unmount and then waits for the server to end.
const END_TIMEOUT: Duration = Duration::from_secs(20);
const END_STEP: Duration = Duration::from_millis(50);

/// The server's own folder, closed to other accounts; the NFS mount is in it. Removed on drop.
struct WorkFolder(PathBuf);

impl WorkFolder {
    fn create() -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("shared-vault-{}-{nanos}", std::process::id()));
        // Fails if the folder exists, so nobody else can have made it.
        DirBuilder::new().mode(0o700).create(&path)?;
        let work = Self(path);
        fs::create_dir(work.nfs())?;
        Ok(work)
    }

    fn nfs(&self) -> PathBuf {
        self.0.join("nfs")
    }
}

impl Drop for WorkFolder {
    fn drop(&mut self) {
        // `remove_dir`, never recursive: a mount that is still there must not be emptied.
        for path in [self.nfs(), self.0.clone()] {
            if let Err(e) = fs::remove_dir(&path) {
                eprintln!("could not remove {}: {e}", path.display());
            }
        }
    }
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

/// Opens `vault` at the existing empty `folder` and serves it until `off`. With `watcher`, a second process
/// unmounts the NFS mount if this one dies.
pub fn on(
    vault: &Path,
    folder: &Path,
    watcher: bool,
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
    if watcher {
        config.mount_options.push(MountOption::AutoUnmount);
    }
    let session = fuser::spawn_mount(filesystem, work.nfs(), &config)?;
    let served = Instant::now();

    // Only now: the watcher is a fork that keeps a copy of this process's memory, which must not hold keys.
    unlock_into(&disk, file, password()?.as_bytes())?;
    let unlocked = Instant::now();

    let image = work.nfs().join(IMAGE_NAME);
    let attached = run(
        HDIUTIL,
        &[
            "attach",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-nobrowse",
            "-mountpoint",
            text(&folder)?,
            text(&image)?,
        ],
    )?;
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

/// Closes the vault mounted at `folder`. With `force`, cleans up after a server that is gone: writes that had
/// not reached the vault file are lost.
pub fn off(folder: &Path, force: bool) -> Result<(), Box<dyn Error>> {
    let folder = absolute(folder)?;
    let AttachedImage { image, disk } =
        image_mounted_at(&run(HDIUTIL, &["info"])?, &folder).ok_or("no vault is on there")?;
    let nfs = image.parent().ok_or("the image has no folder")?;
    let work = nfs.parent().ok_or("the image has no work folder")?;

    if !force {
        run(HDIUTIL, &["detach", &disk])?;
        // The image may stay open for a moment after the disk is gone.
        retry(|| run(UMOUNT, &[text(nfs)?]).map(drop))?;
        // The server removes its folder last.
        return Ok(retry(|| match work.try_exists()? {
            true => Err(io::Error::other("the server did not end")),
            false => Ok(()),
        })?);
    }

    // The NFS mount first: with nobody to answer it, a detach would wait for it.
    let socket = server_socket(&run(MOUNT, &[])?, nfs);
    if socket.is_some() {
        run(UMOUNT, &["-f", text(nfs)?])?;
    }
    run(HDIUTIL, &["detach", "-force", &disk])?;
    if let Some(socket) = &socket {
        fs::remove_file(socket)?;
        fs::remove_dir(socket.parent().ok_or("the socket has no folder")?)?;
    }
    fs::remove_dir(nfs)?;
    fs::remove_dir(work)?;
    Ok(())
}
