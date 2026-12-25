//! A filesystem with one file, `disk.img`: the unlocked vault as a raw disk.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyWrite, Request, SetAttr, WriteFlags,
};

use crate::disk_file::DiskFile;
use crate::guarded_disk::GuardedDisk;
use crate::vault::EncryptedDevice;

pub const IMAGE_NAME: &str = "disk.img";
const IMAGE: INodeNo = INodeNo(2);
/// Accounts of people start here; below are root and the services of macOS.
const FIRST_ACCOUNT: u32 = 500;
/// For a write that comes before the volume is known to be the owner's.
const LONGEST_WAIT: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(1);

pub type VaultDisk = DiskFile<GuardedDisk<EncryptedDevice>>;
/// Empty until the vault is unlocked, which happens after the filesystem is mounted.
pub type UnlockedDisk = Arc<OnceLock<Mutex<VaultDisk>>>;

/// Requests that reached the vault, printed as evidence.
#[derive(Default, Debug)]
pub struct Requests {
    reads: u64,
    writes: u64,
    flushes: u64,
    /// Users the requests came from.
    uids: Vec<Option<u32>>,
}

pub struct DiskFs {
    pub disk: UnlockedDisk,
    pub requests: Arc<Mutex<Requests>>,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    /// Always the same, so that the client keeps its cache, unless `always_changed`.
    pub modified: SystemTime,
    /// What the image shows changes without a write, so the client must not answer from its cache. Once is not enough. The
    /// client takes a change that comes with the reply to a write for its own, and each write of the volume's flags puts
    /// the real boot sector in the cache again.
    pub always_changed: bool,
    /// Lets every account in, to show what the protection is for.
    pub open_to_all: bool,
}

impl DiskFs {
    fn attr(&self, ino: INodeNo) -> Option<FileAttr> {
        let (kind, mut perm, size) = match ino {
            INodeNo::ROOT => (FileType::Directory, 0o700, 0),
            IMAGE => (FileType::RegularFile, 0o600, self.size),
            _ => return None,
        };
        if self.open_to_all {
            perm |= (perm >> 3) | (perm >> 6);
        }
        let modified = match self.always_changed {
            true => SystemTime::now(),
            false => self.modified,
        };
        Some(FileAttr {
            ino,
            size,
            blocks: size / 512,
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: self.modified,
            kind,
            perm,
            nlink: 1,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn count(&self, add: impl FnOnce(&mut Requests)) {
        add(&mut self.requests.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Whether the request comes from the account of somebody else.
    fn refuses(&self, req: &Request, what: &str) -> bool {
        let uid = req.uid();
        let refused =
            !self.open_to_all && uid.is_some_and(|uid| uid != self.uid && uid >= FIRST_ACCOUNT);
        self.count(|requests| {
            if !requests.uids.contains(&uid) {
                eprintln!("first request from user {uid:?}: {what}, refused: {refused}");
                requests.uids.push(uid);
            }
        });
        refused
    }

    fn with_disk<T>(
        &self,
        ino: INodeNo,
        work: impl FnOnce(&mut VaultDisk) -> std::io::Result<T>,
    ) -> Result<T, Errno> {
        if ino != IMAGE {
            return Err(Errno::EISDIR);
        }
        let disk = self.disk.get().ok_or(Errno::EIO)?;
        let mut disk = disk.lock().unwrap_or_else(PoisonError::into_inner);
        work(&mut disk).map_err(|e| {
            eprintln!("disk request failed: {e}");
            Errno::EIO
        })
    }
}

/// Writes once the volume is known to be the owner's, without holding up the requests that this depends on.
fn write_later(disk: UnlockedDisk, offset: u64, data: Vec<u8>, reply: ReplyWrite) {
    std::thread::spawn(move || {
        let deadline = Instant::now() + LONGEST_WAIT;
        loop {
            let written = match disk.get() {
                Some(disk) => disk
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .write(offset, &data),
                None => Err(ErrorKind::NotConnected.into()),
            };
            match written {
                Ok(()) => return reply.written(data.len() as u32),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    eprintln!("a write that had to wait failed: {e}");
                    return reply.error(Errno::EIO);
                }
            }
        }
    });
}

impl Filesystem for DiskFs {
    fn access(&self, req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        match self.refuses(req, "access") {
            true => reply.error(Errno::EACCES),
            false => reply.ok(),
        }
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if self.refuses(req, "lookup") {
            return reply.error(Errno::EACCES);
        }
        match self.attr(IMAGE) {
            Some(attr) if parent == INodeNo::ROOT && name == IMAGE_NAME => {
                reply.entry(&TTL, &attr, Generation(0));
            }
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.attr(ino) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(Errno::ENOENT),
        }
    }

    /// Times and modes are accepted and ignored; the disk cannot change its size.
    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        match self.attr(ino) {
            Some(attr) if changes.size.is_none_or(|size| size == attr.size) => {
                reply.attr(&TTL, &attr);
            }
            Some(_) => reply.error(Errno::EPERM),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn open(
        &self,
        req: &Request,
        _ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if self.refuses(req, "open") {
            return reply.error(Errno::EACCES);
        }
        reply.opened(FileHandle(0), FopenFlags::FOPEN_KEEP_CACHE);
    }

    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        if self.refuses(req, "read") {
            return reply.error(Errno::EACCES);
        }
        self.count(|requests| requests.reads += 1);
        match self.with_disk(ino, |disk| disk.read(offset, size as usize)) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if self.refuses(req, "write") {
            return reply.error(Errno::EACCES);
        }
        self.count(|requests| requests.writes += 1);
        let written = self.with_disk(ino, |disk| match disk.write(offset, data) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            written => written.map(|()| true),
        });
        match written {
            Ok(true) => reply.written(data.len() as u32),
            Ok(false) => write_later(Arc::clone(&self.disk), offset, data.to_vec(), reply),
            Err(e) => reply.error(e),
        }
    }

    /// Every write already went to the vault file, so a close has nothing left to do.
    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let flushed = self.with_disk(ino, DiskFile::flush);
        self.count(|requests| {
            requests.flushes += 1;
            eprintln!(
                "flush {} after {} writes",
                requests.flushes, requests.writes
            );
        });
        match flushed {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if self.refuses(req, "readdir") {
            return reply.error(Errno::EACCES);
        }
        if ino != INodeNo::ROOT {
            reply.error(Errno::ENOTDIR);
            return;
        }
        let entries = [
            (INodeNo::ROOT, FileType::Directory, "."),
            (INodeNo::ROOT, FileType::Directory, ".."),
            (IMAGE, FileType::RegularFile, IMAGE_NAME),
        ];
        for (next, (ino, kind, name)) in (1u64..).zip(entries).skip(offset as usize) {
            if reply.add(ino, next, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}
