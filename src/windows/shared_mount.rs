//! Turning on a shared vault: its exFAT volume is closed to other accounts first, then shown, then mounted.

use std::io;
use std::path::PathBuf;

use crate::shared_disk;
use crate::windows::automount::AutomountGuard;
use crate::windows::closed_volume::{self, HiddenDisk};
use crate::windows::mount::{
    AccessPath, MountPoint, connect_disk, ifs_partition, refuse_drive_in_use, stray_drive_letters,
    volume_of_disk, wait_for_disk,
};
use crate::windows::new_volume_list::{NewVolumeList, Registry};
use crate::windows::server::{SharedVolume, VaultServer};
use crate::windows::storage::{Disk, Storage};

/// Closes the hidden volume of `disk` to all but `owner` and has the target show it. Returns its volume GUID path.
fn close_and_show(
    storage: &Storage,
    served: &SharedVolume,
    disk: &Disk,
    owner: &str,
    new_volumes: &NewVolumeList<Registry>,
) -> io::Result<PathBuf> {
    let marker = served
        .marker()?
        .ok_or_else(|| io::Error::other("the volume shows before it is closed"))?;
    let volume = volume_of_disk(storage, disk)?;
    HiddenDisk {
        storage,
        disk,
        volume: &volume,
        new_volumes,
    }
    .close(&marker, owner)?;
    served.show(&marker)?;
    closed_volume::find_filesystem(&volume)?;
    Ok(volume)
}

/// Connects the initiator to `server`, closes the volume to all but `owner` (a validated SID), SYSTEM and Administrators,
/// formats it exFAT if the vault was never turned on, and mounts it at `mount_point`. Returns the volume GUID path. The
/// initiator service must be running.
pub fn attach(
    server: &VaultServer,
    label: &str,
    mount_point: &MountPoint,
    owner: &str,
    new_volumes: &NewVolumeList<Registry>,
) -> io::Result<PathBuf> {
    let served = server.shared_volume()?;
    let access = mount_point.access_path();
    let want = access.display();
    let storage = Storage::connect()?;
    let _automount = AutomountGuard::disable()?;
    let disk = connect_disk(&storage, server)?;
    let volume = close_and_show(&storage, &served, &disk, owner, new_volumes)?;
    if served.never_formatted()? {
        // Nobody else gets at the volume any more, so nothing can be planted while it is formatted.
        let partition = ifs_partition(&storage, &disk)?;
        let to_format = storage
            .volume_of(&partition)?
            .ok_or_else(|| io::Error::other("the new partition has no volume"))?;
        storage.format_exfat(&to_format, shared_disk::label(label))?;
        served.formatted()?;
    }
    closed_volume::check_filesystem(&volume)?;

    let partition = ifs_partition(&storage, &disk)?;
    let paths = partition.access_paths();
    for stray in stray_drive_letters(paths, &want) {
        storage.remove_access_path(&partition, stray)?;
    }
    if !paths.iter().any(|path| path.eq_ignore_ascii_case(&want)) {
        if let AccessPath::Drive(letter) = access {
            refuse_drive_in_use(letter)?;
        }
        storage.add_access_path(&partition, &want)?;
    }
    Ok(volume)
}

/// After the initiator logged in again, as it does when it lost the connection: closes the volume if it is a new one, and
/// shows it. The volume that was there all along is still closed, and programs go on using it.
pub fn close_again(
    served: &SharedVolume,
    owner: &str,
    new_volumes: &NewVolumeList<Registry>,
) -> io::Result<()> {
    let storage = Storage::connect()?;
    let _automount = AutomountGuard::disable()?;
    let disk = wait_for_disk(&storage, served.iqn())?;
    let marker = served
        .marker()?
        .ok_or_else(|| io::Error::other("the volume shows before it was checked"))?;
    let volume = volume_of_disk(&storage, &disk)?;
    if closed_volume::check(&volume, &marker, owner).is_ok() {
        return served.show(&marker);
    }
    let volume = close_and_show(&storage, served, &disk, owner, new_volumes)?;
    closed_volume::check_filesystem(&volume)
}
