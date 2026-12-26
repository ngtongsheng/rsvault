//! A filesystem with one file, `disk.img`: the unlocked vault as a raw disk.

use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyWrite, Request, SetAttr, WriteFlags,
};

use super::disk_file::DiskFile;
use super::guarded_disk::GuardedDisk;
use super::log::Log;
use super::run_folder::IMAGE_NAME;
use crate::vault::EncryptedDevice;

const IMAGE: INodeNo = INodeNo(2);
/// Accounts of people start here; below are root and the services of macOS.
const FIRST_ACCOUNT: u32 = 500;
/// For a write while the guard has to say where the volume is. A busy Mac can keep it from running for a moment.
const LONGEST_WAIT: Duration = Duration::from_secs(30);
const TTL: Duration = Duration::from_secs(1);

pub type VaultDisk = DiskFile<GuardedDisk<EncryptedDevice>>;
/// Empty until the vault is unlocked, which happens after the filesystem is mounted.
pub type UnlockedDisk = Arc<OnceLock<Mutex<VaultDisk>>>;

pub fn lock(disk: &Mutex<VaultDisk>) -> MutexGuard<'_, VaultDisk> {
    disk.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct DiskFs {
    pub disk: UnlockedDisk,
    pub log: Log,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
}

impl DiskFs {
    fn attr(&self, ino: INodeNo) -> Option<FileAttr> {
        let (kind, perm, size) = match ino {
            INodeNo::ROOT => (FileType::Directory, 0o700, 0),
            IMAGE => (FileType::RegularFile, 0o600, self.size),
            _ => return None,
        };
        // What the image shows changes without a write, so the client must not answer from its cache. Once is not enough:
        // it takes a change that comes with the reply to a write for its own, and each write of the volume's flags puts the
        // real boot sector in the cache again.
        let now = SystemTime::now();
        Some(FileAttr {
            ino,
            size,
            blocks: size / 512,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: SystemTime::UNIX_EPOCH,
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

    /// Whether the request comes from the account of somebody else.
    fn refuses(&self, req: &Request) -> bool {
        req.uid()
            .is_some_and(|uid| uid != self.uid && uid >= FIRST_ACCOUNT)
    }

    fn with_disk<T>(
        &self,
        ino: INodeNo,
        work: impl FnOnce(&mut VaultDisk) -> io::Result<T>,
    ) -> Result<T, Errno> {
        if ino != IMAGE {
            return Err(Errno::EISDIR);
        }
        let disk = self.disk.get().ok_or(Errno::EIO)?;
        work(&mut lock(disk)).map_err(|e| {
            self.log.line(format_args!("request failed: {e}"));
            Errno::EIO
        })
    }
}

/// Writes once the guard has said again that the volume is its owner's, without holding up other requests.
fn write_later(disk: UnlockedDisk, log: Log, offset: u64, data: Vec<u8>, reply: ReplyWrite) {
    thread::spawn(move || {
        let deadline = Instant::now() + LONGEST_WAIT;
        loop {
            let written = match disk.get() {
                Some(disk) => lock(disk).write(offset, &data),
                None => Err(ErrorKind::NotConnected.into()),
            };
            match written {
                Ok(()) => return reply.written(data.len() as u32),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    log.line(format_args!(
                        "a write of {} bytes at {offset} that had to wait failed: {e}",
                        data.len()
                    ));
                    return reply.error(Errno::EIO);
                }
            }
        }
    });
}

impl Filesystem for DiskFs {
    fn access(&self, req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        match self.refuses(req) {
            true => reply.error(Errno::EACCES),
            false => reply.ok(),
        }
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if self.refuses(req) {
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
        if self.refuses(req) {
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
        if self.refuses(req) {
            return reply.error(Errno::EACCES);
        }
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
        if self.refuses(req) {
            return reply.error(Errno::EACCES);
        }
        let written = self.with_disk(ino, |disk| match disk.write(offset, data) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("refused to write {} bytes at {offset}: {e}", data.len()),
            )),
            Ok(()) => {
                if disk.device().is_left() {
                    let bytes = data.len();
                    self.log
                        .line(format_args!("late write of {bytes} bytes at {offset}"));
                }
                Ok(true)
            }
        });
        match written {
            Ok(true) => reply.written(data.len() as u32),
            Ok(false) => write_later(
                Arc::clone(&self.disk),
                self.log.clone(),
                offset,
                data.to_vec(),
                reply,
            ),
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
        match self.with_disk(ino, DiskFile::flush) {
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
        if self.refuses(req) {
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
