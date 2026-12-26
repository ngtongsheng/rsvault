//! Windows side of on/off: the built-in iSCSI initiator and the access path (folder or drive letter), and all of `on` for
//! an NTFS vault. A shared vault is mounted by shared_mount.rs and never formatted or closed here.
//! Driven through the storage WMI classes in storage.rs.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};
use std::thread;
use std::time::Duration;

use crate::mount_folder::{ensure_empty, folder_error};
use crate::registry::VaultEntry;
use crate::vault::VaultKind;
use crate::windows::fresh_volume;
use crate::windows::new_volume_list::NewVolumeList;
use crate::windows::saved_settings::Registry;
use crate::windows::server::{IQN_PREFIX, VaultServer};
use crate::windows::shared_mount;
use crate::windows::storage::{Disk, PARTITION_STYLE_RAW, Partition, Storage};
use crate::windows::volume_acl;
use crate::{Error, ErrorKind};

/// Where the vault's volume appears.
pub enum AccessPath<'a> {
    Folder(&'a Path),
    Drive(char),
}

impl AccessPath<'_> {
    /// The form `MSFT_Partition` lists in `AccessPaths`: always ends in a backslash.
    pub fn display(&self) -> String {
        match self {
            Self::Folder(folder) => {
                let folder = folder.display().to_string();
                if folder.ends_with('\\') {
                    folder
                } else {
                    format!("{folder}\\")
                }
            }
            Self::Drive(letter) => format!("{letter}:\\"),
        }
    }
}

impl<'a> AccessPath<'a> {
    pub fn of(entry: &'a VaultEntry) -> Self {
        match entry.drive {
            Some(letter) => Self::Drive(letter),
            None => Self::Folder(&entry.mount),
        }
    }
}

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Opens a directory handle.
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// The CLI, as the user: creates `folder` if missing, then requires it to be empty.
pub fn ensure_empty_folder(folder: &Path) -> Result<(), Error> {
    fs::create_dir_all(folder).map_err(|e| folder_error(folder, &e, e.kind()))?;
    ensure_empty(folder)
}

/// A checked mount folder. It and every folder above it are held open without `FILE_SHARE_DELETE`, so while this
/// lives none of them can be renamed, removed or swapped for a junction.
#[derive(Debug)]
pub struct HeldFolder {
    path: PathBuf,
    _handles: Vec<File>,
}

/// Where `on` mounts the volume, with the folder held from the client's check until attach returns.
pub enum MountPoint {
    Folder(HeldFolder),
    Drive(char),
}

impl MountPoint {
    /// The service, while impersonating the client: a folder access path is checked and held.
    pub fn as_client(entry: &VaultEntry) -> Result<Self, Error> {
        match entry.drive {
            Some(letter) => Ok(Self::Drive(letter)),
            None => check_mount_folder(&entry.mount).map(Self::Folder),
        }
    }

    pub fn access_path(&self) -> AccessPath<'_> {
        match self {
            Self::Folder(held) => AccessPath::Folder(&held.path),
            Self::Drive(letter) => AccessPath::Drive(*letter),
        }
    }
}

const FILE_TRAVERSE: u32 = 0x0000_0020;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;

/// The drive letter and the folder names of a plain local path (`C:\a\b`), lower-cased for comparison. `None` for
/// a relative, UNC or device path, or one with `..`.
fn local_parts(path: &Path) -> Option<(u8, Vec<String>)> {
    let mut components = path.components();
    let Component::Prefix(prefix) = components.next()? else {
        return None;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return None;
    };
    if components.next()? != Component::RootDir {
        return None;
    }
    let names = components
        .map(|component| match component {
            Component::Normal(name) => Some(name.to_str()?.to_lowercase()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    Some((letter.to_ascii_lowercase(), names))
}

/// Opens one folder of the mount path so that it cannot be renamed or removed while the handle lives.
fn hold_folder(folder: &Path, access: &mut OpenOptions) -> Result<File, Error> {
    // Opening the reparse point rather than its target means a link is seen as a link, not followed.
    let opened = access
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(folder)
        .map_err(|e| folder_error(folder, &e, e.kind()))?;
    let meta = opened.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(folder_error(
            folder,
            &"is a junction or symbolic link",
            io::ErrorKind::InvalidInput,
        )
        .into());
    }
    if !meta.is_dir() {
        let error = folder_error(folder, &"is not a folder", io::ErrorKind::InvalidInput);
        return Err(Error::new(ErrorKind::Conflict, error.to_string()));
    }
    Ok(opened)
}

/// The service, run while impersonating the client: `folder` must be an existing empty directory the client
/// can write, with no junction or symlink anywhere in its path, so SYSTEM never mounts where the client could
/// not. Never creates anything on the client's say-so.
pub fn check_mount_folder(folder: &Path) -> Result<HeldFolder, Error> {
    let parts = local_parts(folder).ok_or_else(|| {
        folder_error(
            folder,
            &"is not a full path on a local drive",
            io::ErrorKind::InvalidInput,
        )
    })?;
    // From the drive root down, so each folder is already pinned when the next one is opened through it.
    let mut ancestors: Vec<&Path> = folder.ancestors().skip(1).collect();
    ancestors.reverse();
    let mut handles = Vec::with_capacity(ancestors.len() + 1);
    for ancestor in ancestors {
        // Traverse is the least access that Windows applies the sharing mode to; a client may pass through
        // folders it cannot list.
        handles.push(hold_folder(
            ancestor,
            OpenOptions::new().access_mode(FILE_TRAVERSE),
        )?);
    }
    // Write access checks the folder's ACL against the client.
    handles.push(hold_folder(folder, OpenOptions::new().write(true))?);
    // The client's logon session can map a drive letter of its own (`subst`), which only holds while
    // impersonating: SYSTEM would later resolve the same path on the real drive.
    let real = fs::canonicalize(folder).map_err(|e| folder_error(folder, &e, e.kind()))?;
    if local_parts(&real).as_ref() != Some(&parts) {
        return Err(folder_error(
            folder,
            &format!("is really {}; use that path", real.display()),
            io::ErrorKind::InvalidInput,
        )
        .into());
    }
    ensure_empty(folder)?;
    Ok(HeldFolder {
        path: folder.to_owned(),
        _handles: handles,
    })
}

/// The disk appears a moment after the session connects: up to 10 s.
const DISK_WAIT_TRIES: u32 = 40;
const DISK_WAIT_STEP: Duration = Duration::from_millis(250);

fn is_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..] == b":\\"
}

/// Drive letters Windows automounted on the partition, other than `want`.
pub fn stray_drive_letters<'a>(paths: &'a [String], want: &str) -> Vec<&'a str> {
    paths
        .iter()
        .map(String::as_str)
        .filter(|path| is_drive_root(path) && !path.eq_ignore_ascii_case(want))
        .collect()
}

fn is_volume_guid_path(path: &str) -> bool {
    path.starts_with(r"\\?\Volume")
}

/// Every access path but the volume GUID path, which Windows keeps for itself.
fn removable_paths(paths: &[String]) -> Vec<&str> {
    paths
        .iter()
        .map(String::as_str)
        .filter(|path| !is_volume_guid_path(path))
        .collect()
}

/// `\\?\Volume{...}\`: only SYSTEM's code chose it, unlike a folder access path under a user's control.
fn volume_guid_path(paths: &[String]) -> Option<&str> {
    paths
        .iter()
        .map(String::as_str)
        .find(|path| is_volume_guid_path(path))
}

pub fn refuse_drive_in_use(letter: char) -> io::Result<()> {
    let root = format!("{letter}:\\");
    if Path::new(&root).exists() {
        return Err(io::Error::other(format!("drive {root} is already in use")));
    }
    Ok(())
}

pub fn wait_for_disk(storage: &Storage, iqn: &str) -> io::Result<Disk> {
    for _ in 0..DISK_WAIT_TRIES {
        if let Some(session) = storage.session(iqn)?
            && let Some(disk) = storage.disk_of(&session)?
        {
            return Ok(disk);
        }
        thread::sleep(DISK_WAIT_STEP);
    }
    Err(io::Error::other(format!("no disk appeared for {iqn}")))
}

pub fn ifs_partition(storage: &Storage, disk: &Disk) -> io::Result<Partition> {
    storage.ifs_partition(disk)?.ok_or_else(|| {
        io::Error::other(format!(
            "disk {} has no NTFS or exFAT partition",
            disk.number
        ))
    })
}

/// The volume GUID path of the disk's partition, which appears a moment after the disk.
pub fn volume_of_disk(storage: &Storage, disk: &Disk) -> io::Result<PathBuf> {
    for _ in 0..DISK_WAIT_TRIES {
        if let Some(partition) = storage.ifs_partition(disk)?
            && let Some(volume) = volume_guid_path(partition.access_paths())
        {
            return Ok(volume.into());
        }
        thread::sleep(DISK_WAIT_STEP);
    }
    Err(io::Error::other(format!(
        "disk {}: no volume appeared",
        disk.number
    )))
}

/// The NTFS path leaves an exFAT volume open to every account, and would format a new one as NTFS.
fn refuse_shared(server: &VaultServer) -> io::Result<()> {
    match server.kind() {
        VaultKind::Ntfs => Ok(()),
        VaultKind::Shared => Err(io::Error::other("not an NTFS vault")),
    }
}

/// MBR and one NTFS partition labelled `label` over the whole disk.
fn format_disk(storage: &Storage, disk: &Disk, label: &str) -> io::Result<()> {
    storage.initialize_mbr(disk)?;
    storage.create_full_partition(disk)?;
    let partition = ifs_partition(storage, disk)?;
    let volume = storage.volume_of(&partition)?.ok_or_else(|| {
        io::Error::other(format!("disk {}: new partition has no volume", disk.number))
    })?;
    storage.format_ntfs(&volume, label)
}

/// Connects the initiator to `server` and returns the disk, online and writable.
pub fn connect_disk(storage: &Storage, server: &VaultServer) -> io::Result<Disk> {
    let (iqn, port) = (server.iqn(), server.port());
    // Each vault on has its own portal port; only this vault's portal is touched.
    match storage.portal(port)? {
        Some(portal) => storage.refresh_portal(&portal, port)?,
        None => storage.add_portal(port)?,
    }
    if storage.session(iqn)?.is_none() {
        storage.connect_target(iqn, port, server.chap())?;
    }
    let disk = wait_for_disk(storage, iqn)?;
    if disk.is_offline {
        storage.online(&disk)?;
    }
    if disk.is_read_only {
        storage.make_writable(&disk)?;
    }
    Ok(disk)
}

/// The disk's NTFS partition and its volume GUID path, with the volume root closed to all but `owner` (a validated
/// SID), SYSTEM and Administrators.
fn closed_volume(
    storage: &Storage,
    disk: &Disk,
    want: &str,
    owner: &str,
) -> io::Result<(Partition, PathBuf)> {
    let partition = ifs_partition(storage, disk)?;
    let paths = partition.access_paths();
    // Windows may automount a drive letter; keep only the access path that was asked for.
    for stray in stray_drive_letters(paths, want) {
        storage.remove_access_path(&partition, stray)?;
    }
    let volume = volume_guid_path(paths).map(PathBuf::from).ok_or_else(|| {
        io::Error::other(format!(
            "disk {}: the partition has no volume path",
            disk.number
        ))
    })?;
    volume_acl::restrict(&volume, owner)?;
    Ok((partition, volume))
}

/// Whether the disk has to be formatted: Windows finds no partition table, and the vault was never turned on. A used vault
/// without one is damaged, and formatting it would take the names and places of its files.
fn needs_format(is_new: bool, partition_style: u16) -> io::Result<bool> {
    match (partition_style == PARTITION_STYLE_RAW, is_new) {
        (true, false) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows finds no partition table on the disk in this vault, which was used before; it was not formatted",
        )),
        (raw, _) => Ok(raw),
    }
}

/// Formats a new vault's disk and returns it reconnected, with nothing on it that another account left there.
///
/// Until `closed_volume` every local account can open the new volume by its GUID path, and a handle opened then keeps
/// its rights. Reconnecting takes the disk away and every such handle with it; what was planted is removed after that.
/// The partition table reaches the vault file last, so a vault that did not get this far is formatted again.
fn format_new_vault(
    storage: &Storage,
    server: &VaultServer,
    disk: &Disk,
    label: &str,
    want: &str,
    owner: &str,
) -> io::Result<Disk> {
    refuse_shared(server)?;
    server.hold_sector_0()?;
    format_disk(storage, disk, label)?;
    closed_volume(storage, disk, want, owner)?;
    detach(server.iqn(), Some(server.port()))?;
    let disk = connect_disk(storage, server)?;
    if disk.partition_style == PARTITION_STYLE_RAW {
        return Err(io::Error::other(format!(
            "disk {}: the new volume is gone after reconnecting",
            disk.number
        )));
    }
    let (_, volume) = closed_volume(storage, &disk, want, owner)?;
    fresh_volume::empty(&volume, owner)?;
    server.commit_sector_0()?;
    Ok(disk)
}

/// Turns on the vault that `server` serves, by its kind. Returns the volume GUID path.
pub fn attach(
    server: &VaultServer,
    label: &str,
    mount_point: &MountPoint,
    owner: &str,
    new_volumes: &NewVolumeList<Registry>,
) -> io::Result<PathBuf> {
    match server.kind() {
        VaultKind::Ntfs => attach_ntfs(server, label, mount_point, owner),
        VaultKind::Shared => shared_mount::attach(server, label, mount_point, owner, new_volumes),
    }
}

/// Connects the initiator to `server`, formats the disk NTFS on first use, restricts the volume root to `owner` (a
/// validated SID), SYSTEM and Administrators, and mounts it at `mount_point`. Returns the volume GUID path. The
/// initiator service must be running.
fn attach_ntfs(
    server: &VaultServer,
    label: &str,
    mount_point: &MountPoint,
    owner: &str,
) -> io::Result<PathBuf> {
    refuse_shared(server)?;
    let access = mount_point.access_path();
    let want = access.display();
    let storage = Storage::connect()?;
    let mut disk = connect_disk(&storage, server)?;
    if needs_format(server.is_new(), disk.partition_style)? {
        disk = format_new_vault(&storage, server, &disk, label, &want, owner)?;
    }
    // Before the folder or drive path exists.
    let (partition, volume) = closed_volume(&storage, &disk, &want, owner)?;
    let mounted = partition
        .access_paths()
        .iter()
        .any(|path| path.eq_ignore_ascii_case(&want));
    if !mounted {
        if let AccessPath::Drive(letter) = access {
            refuse_drive_in_use(letter)?;
        }
        storage.add_access_path(&partition, &want)?;
    }
    Ok(volume)
}

/// Removes every access path, takes the disk offline and disconnects, then removes the portal on `port`.
/// Skips what is not there. `None` leaves every portal alone.
pub fn detach(iqn: &str, port: Option<u16>) -> io::Result<()> {
    let storage = Storage::connect()?;
    if let Some(session) = storage.session(iqn)? {
        if let Some(disk) = storage.disk_of(&session)? {
            if let Some(partition) = storage.ifs_partition(&disk)? {
                for path in removable_paths(partition.access_paths()) {
                    storage.remove_access_path(&partition, path)?;
                }
            }
            // Offline flushes and dismounts the volume before the target goes away.
            if !disk.is_offline {
                storage.offline(&disk)?;
            }
        }
        storage.disconnect(iqn, &session)?;
    }
    // Only once this vault's session is gone, and only its own port: other vaults keep their portals.
    match port {
        Some(port) => remove_portal(port),
        None => Ok(()),
    }
}

/// Removes the initiator's 127.0.0.1 portal on `port`, if it has one.
pub fn remove_portal(port: u16) -> io::Result<()> {
    let storage = Storage::connect()?;
    match storage.portal(port)? {
        Some(portal) => storage.remove_portal(&portal, port),
        None => Ok(()),
    }
}

/// The targets among `connected` that are ours but not in `known`: left by a crash, by a detach that failed, or by a
/// version that named targets after vaults.
fn stale_targets(connected: Vec<String>, known: &[String]) -> Vec<String> {
    let mut stale: Vec<String> = connected
        .into_iter()
        .filter(|iqn| iqn.starts_with(IQN_PREFIX) && !known.contains(iqn))
        .collect();
    stale.sort();
    stale.dedup();
    stale
}

/// Detaches every session of ours whose target is not in `known`. Tries them all and returns the first error.
pub fn detach_stale(known: &[String]) -> io::Result<()> {
    let connected = Storage::connect()?
        .sessions()?
        .iter()
        .filter_map(|session| session.target().map(str::to_owned))
        .collect();
    let mut result = Ok(());
    for iqn in stale_targets(connected, known) {
        result = result.and(detach(&iqn, None));
    }
    result
}

/// Free bytes on the vault's volume, or `None` if it is not connected.
pub fn free_bytes(iqn: &str) -> io::Result<Option<u64>> {
    let storage = Storage::connect()?;
    let Some(session) = storage.session(iqn)? else {
        return Ok(None);
    };
    let Some(disk) = storage.disk_of(&session)? else {
        return Ok(None);
    };
    let Some(partition) = storage.ifs_partition(&disk)? else {
        return Ok(None);
    };
    Ok(storage
        .volume_of(&partition)?
        .map(|volume| volume.size_remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    /// A fresh folder under the temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("vvault-test-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            // The temp dir may be given by a short (8.3) name, which the check refuses.
            let real = fs::canonicalize(&path).unwrap();
            Self(real.to_str().unwrap().trim_start_matches(r"\\?\").into())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn refusal(folder: &Path) -> String {
        check_mount_folder(folder).unwrap_err().to_string()
    }

    /// `parent\held` under a fresh temp dir, checked and held.
    fn held_folder(name: &str) -> (TempDir, PathBuf, HeldFolder) {
        let dir = TempDir::new(name);
        let parent = dir.0.join("parent");
        let folder = parent.join("held");
        fs::create_dir_all(&folder).unwrap();
        let held = check_mount_folder(&folder).unwrap();
        (dir, folder, held)
    }

    #[test]
    fn held_folder_cannot_be_renamed_until_dropped() {
        let (_dir, folder, held) = held_folder("hold-rename");
        let moved = folder.with_file_name("moved");
        fs::rename(&folder, &moved).unwrap_err();
        drop(held);
        fs::rename(&folder, &moved).unwrap();
    }

    #[test]
    fn held_folder_parent_cannot_be_renamed_until_dropped() {
        let (dir, folder, held) = held_folder("hold-parent");
        let parent = folder.parent().unwrap().to_owned();
        let moved = dir.0.join("moved");
        fs::rename(&parent, &moved).unwrap_err();
        drop(held);
        fs::rename(&parent, &moved).unwrap();
    }

    #[test]
    fn held_folder_cannot_be_removed_until_dropped() {
        let (_dir, folder, held) = held_folder("hold-remove");
        fs::remove_dir(&folder).unwrap_err();
        assert!(folder.is_dir());
        drop(held);
        fs::remove_dir(&folder).unwrap();
    }

    #[test]
    fn accepts_an_empty_folder() {
        let dir = TempDir::new("mount-empty");
        check_mount_folder(&dir.0).unwrap();
    }

    #[test]
    fn rejects_a_folder_that_is_not_empty() {
        let dir = TempDir::new("mount-full");
        fs::write(dir.0.join("x"), b"x").unwrap();
        assert!(refusal(&dir.0).contains("is not empty"));
    }

    #[test]
    fn rejects_a_missing_folder_without_creating_it() {
        let dir = TempDir::new("mount-missing");
        let missing = dir.0.join("missing");
        check_mount_folder(&missing).unwrap_err();
        assert!(!missing.exists());
    }

    #[test]
    fn rejects_a_file() {
        let dir = TempDir::new("mount-file");
        let file = dir.0.join("file");
        fs::write(&file, b"").unwrap();
        assert!(refusal(&file).contains("is not a folder"));
    }

    /// Each path refuses the other kind before it asks Windows for anything, and only the NTFS path formats NTFS.
    #[test]
    fn a_vault_never_takes_the_path_of_the_other_kind() {
        use crate::windows::saved_settings::SavedSettings;
        use crate::windows::server::tests::{new_vault_of, unlock};
        let new_volumes = || {
            NewVolumeList::new(SavedSettings::new(
                Registry,
                std::env::temp_dir().join(format!("vvault-test-{}-kinds", std::process::id())),
            ))
        };
        let drive = MountPoint::Drive('Q');
        let owner = "S-1-5-21-1-2-3-1001";

        let shared = new_vault_of("kind-shared", VaultKind::Shared, 4096);
        let server = VaultServer::start(unlock(&shared)).unwrap();
        let error = attach_ntfs(&server, "a", &drive, owner).unwrap_err();
        assert_eq!(error.to_string(), "not an NTFS vault");
        server.hold_sector_0().unwrap_err();
        refuse_shared(&server).unwrap_err();
        server.stop().unwrap();
        fs::remove_file(shared).unwrap();

        let ntfs = new_vault_of("kind-ntfs", VaultKind::Ntfs, 4096);
        let server = VaultServer::start(unlock(&ntfs)).unwrap();
        let error = shared_mount::attach(&server, "a", &drive, owner, &new_volumes()).unwrap_err();
        assert_eq!(error.to_string(), "not a shared vault");
        refuse_shared(&server).unwrap();
        server.stop().unwrap();
        fs::remove_file(ntfs).unwrap();
    }

    #[test]
    fn rm_04_only_a_new_vault_is_formatted() {
        const MBR: u16 = 1;
        assert!(needs_format(true, PARTITION_STYLE_RAW).unwrap());
        assert!(!needs_format(false, MBR).unwrap());
        needs_format(false, PARTITION_STYLE_RAW).unwrap_err();
    }

    /// Refused by the server, so Windows never sees the disk.
    #[test]
    fn rm_04_a_damaged_used_vault_is_not_served() {
        use crate::block::{BLOCK_SIZE, BlockDevice};
        use crate::windows::server::tests::{new_vault_of, unlock};
        for kind in [VaultKind::Ntfs, VaultKind::Shared] {
            let path = new_vault_of("damaged", kind, 4096);
            let mut device = unlock(&path);
            device.write_blocks(0, &[0x41; BLOCK_SIZE]).unwrap();
            drop(device);
            let before = fs::read(&path).unwrap();
            let error = VaultServer::start(unlock(&path)).err().unwrap();
            assert!(error.to_string().contains("nothing was changed"), "{error}");
            assert!(fs::read(&path).unwrap() == before);
            fs::remove_file(path).unwrap();
        }
    }

    fn junction(link: &Path, target: &Path) {
        // mklink /J needs no privilege, unlike a directory symlink; both are reparse points.
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J failed: {made:?}");
    }

    #[test]
    fn rejects_a_junction_to_an_empty_folder() {
        let dir = TempDir::new("mount-junction");
        let target = dir.0.join("target");
        let link = dir.0.join("link");
        fs::create_dir(&target).unwrap();
        junction(&link, &target);
        assert!(refusal(&link).contains("junction or symbolic link"));
    }

    /// RT-11: the junction could be pointed elsewhere between the check and the mount.
    #[test]
    fn rejects_an_empty_folder_below_a_junction() {
        let dir = TempDir::new("mount-ancestor-junction");
        let target = dir.0.join("target");
        let link = dir.0.join("link");
        fs::create_dir_all(target.join("sub").join("leaf")).unwrap();
        junction(&link, &target);
        for leaf in [link.join("sub"), link.join("sub").join("leaf")] {
            assert!(refusal(&leaf).contains("junction or symbolic link"));
        }
    }

    #[test]
    fn every_folder_above_a_held_folder_stays_put_until_dropped() {
        let dir = TempDir::new("hold-ancestors");
        let top = dir.0.join("top");
        let leaf = top.join("middle").join("leaf");
        fs::create_dir_all(&leaf).unwrap();
        let held = check_mount_folder(&leaf).unwrap();
        // The check's own handles, not just the open leaf: each folder refuses a delete-access open.
        const DELETE: u32 = 0x0001_0000;
        let open_for_delete = |folder: &Path| {
            OpenOptions::new()
                .access_mode(DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(folder)
        };
        const ERROR_SHARING_VIOLATION: i32 = 32;
        for folder in [&leaf, leaf.parent().unwrap(), &top] {
            let error = open_for_delete(folder).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        }
        drop(held);
        for folder in [&leaf, leaf.parent().unwrap(), &top] {
            open_for_delete(folder).unwrap();
        }
    }

    /// RT-13: a drive letter mapped in the client's session means nothing, or something else, to SYSTEM.
    #[test]
    fn rejects_a_folder_on_a_mapped_drive_letter() {
        struct Mapped(String);
        impl Drop for Mapped {
            fn drop(&mut self) {
                let _ = Command::new("subst").args([&self.0, "/D"]).output();
            }
        }
        let dir = TempDir::new("mount-subst");
        fs::create_dir(dir.0.join("leaf")).unwrap();
        let letter = (b'G'..=b'Z')
            .rev()
            .map(|letter| format!("{}:", char::from(letter)))
            .find(|drive| !Path::new(&format!("{drive}\\")).exists())
            .unwrap();
        let made = Command::new("subst")
            .arg(&letter)
            .arg(&dir.0)
            .output()
            .unwrap();
        assert!(made.status.success(), "subst failed: {made:?}");
        let mapped = Mapped(letter);
        let error = refusal(Path::new(&format!("{}\\leaf", mapped.0)));
        assert!(error.contains("is really"), "{error}");
    }

    /// A parent such as `C:\Windows\Temp` lets ordinary accounts pass through but not list it. Proves nothing for
    /// an account whose privileges bypass permissions, such as the one CI uses.
    #[test]
    fn accepts_a_folder_below_one_the_client_cannot_list() {
        let icacls = |folder: &Path, args: &[&str]| {
            let done = Command::new("icacls")
                .arg(folder)
                .args(args)
                .output()
                .unwrap();
            assert!(done.status.success(), "icacls failed: {done:?}");
        };
        let dir = TempDir::new("mount-unlisted");
        let parent = dir.0.join("parent");
        let leaf = parent.join("leaf");
        fs::create_dir_all(&leaf).unwrap();
        icacls(&leaf, &["/inheritance:r", "/grant:r", "*S-1-1-0:F"]);
        icacls(&parent, &["/inheritance:r", "/grant:r", "*S-1-1-0:(S,X)"]);
        let checked = check_mount_folder(&leaf).map(drop);
        icacls(&parent, &["/reset"]);
        checked.unwrap();
    }

    #[test]
    fn rejects_paths_that_are_not_plain_local_ones() {
        for path in [
            r"relative\folder",
            r"C:relative",
            r"\\localhost\share\folder",
            r"C:\Windows\..\Windows",
        ] {
            assert!(refusal(Path::new(path)).contains("not a full path on a local drive"));
        }
    }

    #[test]
    fn rt_14_only_unknown_sessions_of_ours_are_stale() {
        let connected = owned(&[
            "iqn.2026-12.local.vvault:photos",
            "iqn.2026-12.local.vvault:00112233445566aa",
            "iqn.2026-12.local.vvault:00112233445566bb",
            "iqn.2026-12.local.vvault:photos",
            "iqn.1991-05.com.microsoft:other",
        ]);
        let known = owned(&["iqn.2026-12.local.vvault:00112233445566aa"]);
        assert_eq!(
            stale_targets(connected, &known),
            [
                "iqn.2026-12.local.vvault:00112233445566bb",
                "iqn.2026-12.local.vvault:photos"
            ]
        );
    }

    fn owned(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn attach_drops_automounted_letters_but_keeps_the_one_asked_for() {
        let paths = owned(&[r"\\?\Volume{1}\", r"E:\", r"r:\", r"C:\vaults\a\"]);
        assert_eq!(stray_drive_letters(&paths, r"R:\"), [r"E:\"]);
        assert_eq!(
            stray_drive_letters(&paths, r"C:\vaults\a\"),
            [r"E:\", r"r:\"]
        );
    }

    #[test]
    fn detach_removes_everything_but_the_volume_guid_path() {
        let paths = owned(&[r"\\?\Volume{1}\", r"E:\", r"C:\vaults\a\"]);
        assert_eq!(removable_paths(&paths), [r"E:\", r"C:\vaults\a\"]);
        assert_eq!(volume_guid_path(&paths), Some(r"\\?\Volume{1}\"));
        assert_eq!(volume_guid_path(&paths[1..]), None);
    }

    #[test]
    fn refuses_a_drive_letter_in_use() {
        let e = refuse_drive_in_use('C').unwrap_err();
        assert_eq!(e.to_string(), r"drive C:\ is already in use");
    }
}
