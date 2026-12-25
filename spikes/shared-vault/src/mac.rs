//! `on` and `off` on macOS: the unlocked vault is served as one raw image file to the built-in NFS client over a
//! private Unix socket, and `hdiutil` attaches that file, so macOS mounts the exFAT inside.

mod disk_fs;

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{Config, MountOption, SessionACL, SessionUnmounter};

use crate::disk_file::DiskFile;
use crate::guarded_disk::GuardedDisk;
use crate::mount_listing::{attached_disk, disk_at, disk_of_image, server_socket_at};
use crate::vault;
use disk_fs::{DiskFs, IMAGE_NAME, Requests, UnlockedDisk, VaultDisk};

const HDIUTIL: &str = "/usr/bin/hdiutil";
const DISKUTIL: &str = "/usr/sbin/diskutil";
const MOUNT: &str = "/sbin/mount";
const MOUNT_EXFAT: &str = "/sbin/mount_exfat";
const UMOUNT: &str = "/sbin/umount";
/// Built from `mac/mount-guard.c`.
const MOUNT_GUARD: &str = env!("MOUNT_GUARD");
/// How long `off` retries an unmount and then waits for the server to end.
const END_TIMEOUT: Duration = Duration::from_secs(20);
const END_STEP: Duration = Duration::from_millis(50);
const MOUNT_ANSWER: Duration = Duration::from_millis(500);

const WORK_FOLDER_PREFIX: &str = "shared-vault-";
/// File in the work folder with the server's socket on the first line and the folder the vault is open at on the
/// second, for `off`. `hdiutil info` would tell too, but it can wait for minutes on a server that is gone.
const NOTE: &str = "open-vault";
/// File that `off` makes in the work folder to have the server unmount itself. An `umount` from outside is not enough:
/// macOS stops listing the mount before it is done with the server, which ends as soon as it is not listed, and the
/// `umount` then waits for minutes.
const CLOSE_REQUEST: &str = "close";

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
        // After an unmount from outside the folder can be busy for a moment.
        if let Err(e) = retry(|| remove_work_folder(&self.0)) {
            eprintln!("could not remove {}: {e}", self.0.display());
        }
    }
}

/// `remove_dir`, never recursive: a mount that is still there must not be emptied.
fn remove_work_folder(work: &Path) -> io::Result<()> {
    fs::remove_dir(work.join("nfs"))?;
    for name in [NOTE, CLOSE_REQUEST] {
        match fs::remove_file(work.join(name)) {
            // The mount failed before there was something to note, or nobody asked to close.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            removed => removed?,
        }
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

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Attach {
    /// Keeps other accounts out; see `open_protected`.
    #[default]
    Protected,
    /// Attached and mounted in one step by `hdiutil attach`, with nothing closed on purpose.
    PlainHdiutil,
    /// The same with `diskutil image attach`, which macOS 27 asks for in place of `hdiutil attach`.
    PlainDiskutil,
}

#[derive(Clone, Copy, Default)]
pub struct Options {
    /// A second process unmounts the NFS mount if this one dies.
    pub watcher: bool,
    pub attach: Attach,
}

/// Opens `vault` at the existing empty `folder` and serves it until `off`.
pub fn on(
    vault: &Path,
    folder: &Path,
    options: Options,
    password: impl FnOnce() -> io::Result<zeroize::Zeroizing<String>>,
) -> Result<(), Box<dyn Error>> {
    let folder = absolute(folder)?;
    let protected = options.attach == Attach::Protected;
    let file = OpenOptions::new().read(true).write(true).open(vault)?;
    let size = vault::usable_bytes(file.metadata()?.len()).ok_or("not a vault: too short")?;
    let work = WorkFolder::create()?;
    let owner = fs::metadata(&work.0)?;
    if protected {
        // Every account counts as the owner of an exFAT volume, so only the way to it can be closed.
        only_ours(
            folder.parent().ok_or("the folder has no parent")?,
            owner.uid(),
        )?;
        // It stays so. When the volume is taken away, by another account or a watcher, a program that goes on writing
        // must fail and not leave files on the Mac's own disk.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500))?;
    }

    let started = Instant::now();
    let disk = UnlockedDisk::default();
    let requests = Arc::new(Mutex::new(Requests::default()));
    let closed = Arc::new(AtomicBool::new(false));
    let filesystem = DiskFs {
        disk: Arc::clone(&disk),
        requests: Arc::clone(&requests),
        size,
        uid: owner.uid(),
        gid: owner.gid(),
        modified: SystemTime::now(),
        closed: Arc::clone(&closed),
        open_to_all: !protected,
    };
    let mut config = Config::default();
    config
        .mount_options
        .push(MountOption::FSName("shared-vault".into()));
    // `DiskFs` decides: it lets in the services of macOS that attach the image, which fuser would not.
    config.acl = SessionACL::All;
    if options.attach != Attach::PlainHdiutil {
        // `diskutil image attach` leaves writes in the cache of the NFS client. They would be lost if this process died.
        config.mount_options.push(MountOption::Sync);
    }
    if options.watcher {
        config.mount_options.push(MountOption::AutoUnmount);
    }
    let mut session = fuser::Session::new(filesystem, work.nfs(), &config)?;
    let unmounter = session.unmount_callable();
    let session = session.spawn()?;
    work.note(&folder)?;
    let served = Instant::now();

    // Only now: the watcher is a fork that keeps a copy of this process's memory, which must not hold keys.
    let is_mounted = {
        let folder = folder.clone();
        Box::new(move || {
            let folder = folder.clone();
            let (answer, answered) = mpsc::channel();
            thread::spawn(move || {
                let mounts = run(MOUNT, &[]);
                answer.send(mounts.is_ok_and(|mounts| disk_at(&mounts, &folder).is_some()))
            });
            // This is asked in the middle of a write, and `mount` can wait for the volume that waits for this write.
            // Then the volume is mounted.
            answered.recv_timeout(MOUNT_ANSWER).unwrap_or(true)
        })
    };
    let encrypted = vault::unlock(file, password()?.as_bytes())?;
    let unlocked = GuardedDisk::new(encrypted, is_mounted)?;
    let vault_disk = disk.get_or_init(|| Mutex::new(DiskFile::new(unlocked)));
    let unlocked = Instant::now();

    let image = work.nfs().join(IMAGE_NAME);
    let (folder, image) = (text(&folder)?, text(&image)?);
    let mut guard = None;
    let attached = match options.attach {
        Attach::Protected => {
            let close = || {
                lock(vault_disk).device().close();
                closed.store(true, Ordering::SeqCst);
            };
            let (attached, started) =
                open_protected(folder, image, owner.uid(), owner.gid(), close)?;
            guard = Some(started);
            attached
        }
        Attach::PlainDiskutil => {
            let how = ["--mountOptions", "nobrowse", "--mountPoint", folder, image];
            run(DISKUTIL, &[&["image", "attach"], &how[..]].concat())?
        }
        Attach::PlainHdiutil => {
            let raw = ["-imagekey", "diskimage-class=CRawDiskImage"];
            let how = ["-nobrowse", "-mountpoint", folder, image];
            run(HDIUTIL, &[&["attach"], &raw[..], &how[..]].concat())?
        }
    };
    eprint!("{attached}");
    println!(
        "on: serve {} ms, unlock {} ms, attach {} ms",
        (served - started).as_millis(),
        (unlocked - served).as_millis(),
        unlocked.elapsed().as_millis()
    );

    let (request, nfs) = (work.0.join(CLOSE_REQUEST), work.nfs());
    thread::spawn(move || unmount_on_request(&request, &nfs, unmounter));
    session.join()?;
    drop(guard);
    if let Some(disk) = disk.get() {
        lock(disk).flush()?;
    }
    // Drops the keys before `off` sees the work folder disappear and returns.
    drop(disk);
    println!(
        "off: {:?}",
        requests.lock().unwrap_or_else(PoisonError::into_inner)
    );
    Ok(())
}

/// Waits for `off`, then unmounts while the session still answers.
fn unmount_on_request(request: &Path, nfs: &Path, unmounter: SessionUnmounter) {
    while !request.exists() {
        thread::sleep(END_STEP);
    }
    let unmounter = Mutex::new(unmounter);
    // The image may stay open for a moment after the disk is gone.
    let unmounted = retry(|| {
        let mut unmounter = unmounter.lock().unwrap_or_else(PoisonError::into_inner);
        unmounter.unmount()
    });
    // Every write was flushed to the server, so force loses nothing.
    if let Err(e) = unmounted {
        eprintln!("unmounting by force: {e}");
        if let Err(e) = text(nfs).and_then(|nfs| run(UMOUNT, &["-f", nfs])) {
            eprintln!("could not unmount: {e}");
        }
    }
}

fn lock(disk: &Mutex<VaultDisk>) -> MutexGuard<'_, VaultDisk> {
    disk.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fails unless `path` belongs to `uid` and gives no rights to anybody else.
fn only_ours(path: &Path, uid: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is open to other accounts", path.display()),
        ));
    }
    Ok(())
}

/// The process that refuses what others ask of Disk Arbitration for the disk of one image. Ends on drop, or with this process.
struct MountGuard(Child);

impl MountGuard {
    /// Returns once it is asked before every mount.
    fn start(image: &str) -> io::Result<Self> {
        let mut guard = Self(
            Command::new(MOUNT_GUARD)
                .arg(image)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut line = String::new();
        if let Some(output) = &mut guard.0.stdout {
            BufReader::new(output).read_line(&mut line)?;
        }
        if line != "ready\n" {
            return Err(io::Error::other("the mount guard did not start"));
        }
        Ok(guard)
    }

    fn check(&mut self) -> io::Result<()> {
        match self.0.try_wait()? {
            None => Ok(()),
            Some(status) => Err(io::Error::other(format!("the mount guard ended: {status}"))),
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Err(e) = self.0.kill().and_then(|()| self.0.wait()) {
            eprintln!("could not end the mount guard: {e}");
        }
    }
}

/// Attaches `image` and mounts its partition at `folder` so that no other account gets at the files.
///
/// 1. Have Disk Arbitration refuse to mount or unmount the disk that will appear. It would do so for whoever is at the
///    console.
/// 2. Attach without mounting. The device nodes get the mode of the image, so only we can open them. Check that.
/// 3. Mount it ourselves, without Disk Arbitration.
/// 4. Hide the boot region: should the volume be unmounted by force and the guard be gone, it cannot be mounted again.
fn open_protected(
    folder: &str,
    image: &str,
    uid: u32,
    gid: u32,
    close: impl Fn(),
) -> Result<(String, MountGuard), Box<dyn Error>> {
    let mut guard = MountGuard::start(image)?;
    let attached = run(DISKUTIL, &["image", "attach", "--noMount", image])?;
    let (disk, partition) = attached_disk(&attached)
        .ok_or_else(|| format!("not a disk with one partition: {attached}"))?;
    let mut mount = || -> Result<(), Box<dyn Error>> {
        let name = |device: &str| device.trim_start_matches("/dev/").to_owned();
        for node in [name(disk), name(partition)] {
            for node in [format!("/dev/{node}"), format!("/dev/r{node}")] {
                only_ours(Path::new(&node), uid)?;
            }
        }
        let started = Instant::now();
        let (uid, gid) = (uid.to_string(), gid.to_string());
        // Without `sync` a file's directory entry comes later than a full fsync of the file.
        let options = "nobrowse,nodev,nosuid,sync";
        let how = ["-o", options, "-u", &uid, "-g", &gid];
        run(
            MOUNT_EXFAT,
            &[&how[..], &["-m", "700", partition, folder]].concat(),
        )?;
        let mounted = Instant::now();
        close();
        wait_until_hidden(
            &PathBuf::from(format!("/dev/r{}", name(partition))),
            Path::new(image),
            Path::new(folder),
        )?;
        guard.check()?;
        if disk_at(&run(MOUNT, &[])?, Path::new(folder)) != Some(disk) {
            return Err("the volume is not at its folder".into());
        }
        eprintln!(
            "protected: mounted after {} ms, hidden after {} ms",
            (mounted - started).as_millis(),
            mounted.elapsed().as_millis()
        );
        Ok(())
    };
    if let Err(e) = mount() {
        if disk_at(&run(MOUNT, &[])?, Path::new(folder)).is_some() {
            run(UMOUNT, &["-f", folder])?;
        }
        run(HDIUTIL, &["detach", "-force", disk])?;
        return Err(e);
    }
    Ok((attached, guard))
}

/// Waits until the first sector of the partition `raw` reads as zeros. The layers between the device and the server may
/// answer from a cache.
///
/// `diskutil image attach` keeps what it read until that is written. The mount writes the boot sector to mark the volume
/// as in use, but not after a crash, when it still is so marked. A change of a file does it then.
fn wait_until_hidden(raw: &Path, image: &Path, folder: &Path) -> io::Result<()> {
    let started = Instant::now();
    retry(|| {
        if started.elapsed() > Duration::from_millis(100) {
            let stir = folder.join(".shared-vault-opening");
            fs::File::create(&stir)?.sync_all()?;
            fs::remove_file(&stir)?;
        }
        // An open has the NFS client ask whether the image changed, and drop what it cached.
        fs::File::open(image)?;
        let mut sector = [0; 512];
        fs::File::open(raw)?.read_exact(&mut sector)?;
        match sector == [0; 512] {
            true => Ok(()),
            false => Err(io::Error::other("the boot sector can still be read")),
        }
    })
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

    if UnixStream::connect(&socket).is_err() {
        eprintln!("the server is gone, cleaning up");
        // The NFS mount first: with nobody to answer it, a detach would wait for it. A watcher may have been here.
        if server_socket_at(&mounts, &nfs).is_some() {
            run(UMOUNT, &["-f", text(&nfs)?])?;
        }
        if let Some(disk) = disk_at(&mounts, &folder)
            && let Err(e) = run(HDIUTIL, &["detach", "-force", disk])
            // macOS detaches the disk itself once the image is gone, and may have been faster.
            && Path::new(disk).exists()
        {
            return Err(e.into());
        }
        fs::remove_file(&socket)?;
        fs::remove_dir(socket.parent().ok_or("the socket has no folder")?)?;
        remove_work_folder(&work)?;
        return Ok(());
    }

    let started = Instant::now();
    // Without Disk Arbitration, which a protected vault has refusing.
    // Another account may unmount it at the same time, so look again before each attempt.
    retry(|| match disk_at(&run(MOUNT, &[])?, &folder) {
        Some(_) => run(UMOUNT, &[text(&folder)?]).map(drop),
        None => Ok(()),
    })?;
    let closed = Instant::now();
    // Not found by the folder: another account may have unmounted the volume.
    if let Some(disk) = disk_of_image(&run(HDIUTIL, &["info"])?, &nfs.join(IMAGE_NAME)) {
        // Another account may keep it busy, but with nothing mounted there is nothing to lose.
        retry(|| run(HDIUTIL, &["detach", disk]).map(drop))
            .or_else(|_| run(HDIUTIL, &["detach", "-force", disk]).map(drop))?;
    }
    let detached = Instant::now();
    fs::write(work.join(CLOSE_REQUEST), "")?;
    // The server removes its folder last. It may need `END_TIMEOUT` before it unmounts by force.
    let ended = || match work.try_exists()? {
        true => Err(io::Error::other("the server did not end")),
        false => Ok(()),
    };
    retry(ended).or_else(|_| retry(ended))?;
    println!(
        "close {} ms, detach {} ms, unmount {} ms",
        (closed - started).as_millis(),
        (detached - closed).as_millis(),
        detached.elapsed().as_millis()
    );
    Ok(())
}
