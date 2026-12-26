//! Attaches the served image and mounts its partition so that no other account gets at the files.
//!
//! 1. Have Disk Arbitration refuse to mount or unmount the disk that will appear. It would do so for whoever is at the
//!    console.
//! 2. Attach without mounting. The device nodes get the mode of the image, so only we can open them. Check that. The disk
//!    shows what a mount needs and zeros in place of the files. A new volume is formatted first, and one that was not
//!    closed is repaired.
//! 3. Have the guard mount it, and see that it is at the folder and nowhere else.
//! 4. Hide the boot regions: should the volume be unmounted by force and the guard be gone, it cannot be mounted again.
//! 5. Only now show the files. Each time wait until nothing older comes from a cache.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::commands::{
    DISKUTIL, FSCK_EXFAT, HDIUTIL, NEWFS_EXFAT, RETRY_FOR, retry, retry_for, run, run_within,
};
use super::disk_fs::{VaultDisk, lock};
use super::guarded_disk::{CACHE_UNIT, Work};
use super::log::Log;
use super::mount_guard::MountGuard;
use super::mount_listing::attached_disk;
use super::private_folder::only_ours;
use super::run_folder::force_unmount;
use crate::block::BLOCK_SIZE;

/// macOS keeps about the last 16 units that it read of an attached image. Reading this many others makes it forget them.
const UNITS_TO_FORGET: u64 = 32;
const UNIT_BYTES: u64 = CACHE_UNIT * BLOCK_SIZE as u64;
/// Checking a large volume with many files takes long.
const CHECK_LIMIT: Duration = Duration::from_secs(1800);
/// macOS looks at a new disk too and keeps it busy for a moment.
const BUSY_FOR: Duration = Duration::from_secs(5);

/// The disk that was attached from the image, such as `/dev/disk4`.
pub struct AttachedDisk(String);

pub struct Opening<'a> {
    pub image: &'a str,
    pub folder: &'a str,
    pub label: &'a str,
    pub uid: u32,
    pub served: &'a Mutex<VaultDisk>,
    pub log: &'a Log,
}

impl AttachedDisk {
    /// Another account may keep it busy, but with nothing mounted there is nothing to lose.
    pub fn detach(&self) -> io::Result<()> {
        let detach = |args: &[&str]| match run(HDIUTIL, args) {
            // macOS may detach it by itself, and be faster.
            Err(e) if Path::new(&self.0).exists() => Err(e),
            _ => Ok(()),
        };
        retry_for(BUSY_FOR, || detach(&["detach", &self.0]))
            .or_else(|_| retry(|| detach(&["detach", "-force", &self.0])))
    }
}

impl Opening<'_> {
    /// Leaves nothing attached when it fails. `guard` was started before.
    pub fn run(&self, mut guard: MountGuard) -> io::Result<(AttachedDisk, MountGuard)> {
        let attached = match run(DISKUTIL, &["image", "attach", "--noMount", self.image]) {
            Ok(attached) => attached,
            Err(e) => {
                // It may be attached all the same. The guard finds it by the image.
                guard.leave();
                return Err(e);
            }
        };
        let Some((disk, partition)) = attached_disk(&attached) else {
            guard.leave();
            return Err(io::Error::other(format!(
                "macOS did not attach a disk with one partition: {}",
                attached.trim()
            )));
        };
        let attached = AttachedDisk(disk.to_owned());
        match self.mount(&mut guard, disk, partition) {
            Ok(()) => Ok((attached, guard)),
            Err(e) => {
                self.log.line(format_args!("opening failed: {e}"));
                let undone = retry(|| force_unmount(Path::new(self.folder)))
                    .and_then(|()| attached.detach());
                if let Err(undo) = undone {
                    guard.leave();
                    return Err(io::Error::other(format!("{e}; cleaning up failed: {undo}")));
                }
                Err(e)
            }
        }
    }

    fn mount(&self, guard: &mut MountGuard, disk: &str, partition: &str) -> io::Result<()> {
        let raw = |device: &str| device.replacen("/dev/", "/dev/r", 1);
        for node in [disk, partition] {
            only_ours(Path::new(node), self.uid)?;
            only_ours(Path::new(&raw(node)), self.uid)?;
        }
        let raw_disk = PathBuf::from(raw(disk));
        let started = Instant::now();
        let work = lock(self.served).device().work();
        if let Some(work) = work {
            self.prepare(work, &raw(partition))?;
            let boot = lock(self.served).device().boot_units();
            self.wait_until_current(&raw_disk, &boot)?;
        }
        let prepared = Instant::now();
        guard.mount(partition.trim_start_matches("/dev/"), self.folder)?;
        let mounted = Instant::now();
        let boot = {
            let mut served = lock(self.served);
            served.device().owned(guard.asker())?;
            served.device().boot_units()
        };
        self.wait_until_current(&raw_disk, &boot)?;
        let hidden = Instant::now();
        let withheld = lock(self.served).device().show_files()?;
        self.wait_until_current(&raw_disk, &withheld)?;
        guard.check()?;
        if lock(self.served).device().is_left() {
            return Err(io::Error::other("the volume was taken away"));
        }
        self.log.line(format_args!(
            "open: prepared after {} ms, mounted after {} ms, hidden after {} ms, files after {} ms",
            (prepared - started).as_millis(),
            (mounted - prepared).as_millis(),
            (hidden - mounted).as_millis(),
            hidden.elapsed().as_millis()
        ));
        Ok(())
    }

    /// Formats or repairs the volume in memory, checks the result while nothing can change it, and then saves it.
    fn prepare(&self, work: Work, raw_partition: &str) -> io::Result<()> {
        self.log.line(format_args!("{work:?} first"));
        match work {
            Work::Format => retry_for(BUSY_FOR, || {
                // `-R`: takes nothing over from what may look like an older volume.
                run(NEWFS_EXFAT, &["-R", "-v", self.label, raw_partition])
            }),
            Work::Repair => retry_for(BUSY_FOR, || {
                run_within(CHECK_LIMIT, FSCK_EXFAT, &["-y", raw_partition])
            }),
        }?;
        lock(self.served).device().freeze();
        retry_for(BUSY_FOR, || {
            run_within(CHECK_LIMIT, FSCK_EXFAT, &["-n", raw_partition])
        })
        .map_err(|e| {
            io::Error::other(format!(
                "the volume in the vault is not in order, and nothing was changed: {e}"
            ))
        })?;
        lock(self.served).device().prepared(self.label)
    }

    /// Waits until the disk gives in `units` what the server gives now, and not what macOS cached before.
    fn wait_until_current(&self, raw_disk: &Path, units: &BTreeSet<u64>) -> io::Result<()> {
        let mut raw = File::open(raw_disk)?;
        let mut to_read = units.clone();
        to_read.extend(0..UNITS_TO_FORGET);
        let deadline = Instant::now() + RETRY_FOR;
        // The volume may be written between the two reads, so a difference only means to look again.
        loop {
            let mut current = true;
            for &unit in &to_read {
                let offset = unit * UNIT_BYTES;
                let now = || lock(self.served).read(offset, UNIT_BYTES as usize);
                let mut seen = vec![0; now()?.len()];
                raw.seek(SeekFrom::Start(offset))?;
                raw.read_exact(&mut seen)?;
                current &= !units.contains(&unit) || seen == now()?;
            }
            if current {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(io::Error::other("macOS keeps an old state of the disk"));
            }
        }
    }
}
