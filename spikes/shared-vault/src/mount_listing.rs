//! Reads what `mount` prints. It asks nothing of the filesystems it lists, so it answers even when one of them is dead.

use std::path::{Path, PathBuf};

/// What is mounted at `folder`: a device or a server.
fn source_at<'a>(mount: &'a str, folder: &Path) -> Option<&'a str> {
    let mounted_here = format!(" on {} (", folder.display());
    let (source, _) = mount
        .lines()
        .find_map(|line| line.split_once(&mounted_here))?;
    Some(source)
}

/// The whole disk, such as `/dev/disk4`, whose partition is mounted at `folder`.
pub fn disk_at<'a>(mount: &'a str, folder: &Path) -> Option<&'a str> {
    let device = source_at(mount, folder).filter(|source| source.starts_with("/dev/disk"))?;
    match device.rsplit_once('s') {
        Some((disk, partition)) if partition.bytes().all(|byte| byte.is_ascii_digit()) => {
            Some(disk)
        }
        _ => Some(device),
    }
}

/// The whole disk that `hdiutil info` says was attached from `image`.
pub fn disk_of_image<'a>(info: &'a str, image: &Path) -> Option<&'a str> {
    info.split("\n====")
        .find(|attached| {
            attached.lines().any(|line| {
                line.strip_prefix("image-path")
                    .and_then(|rest| rest.trim_start().strip_prefix(": "))
                    .is_some_and(|path| Path::new(path) == image)
            })
        })?
        .lines()
        .find_map(|line| {
            line.split('\t')
                .next()
                .filter(|disk| disk.starts_with("/dev/disk"))
        })
}

/// The whole disk and its only partition, from what `diskutil image attach` prints.
pub fn attached_disk(output: &str) -> Option<(&str, &str)> {
    let mut devices = output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|device| device.starts_with("/dev/disk"));
    let (disk, partition) = (devices.next()?, devices.next()?);
    let only = devices.next().is_none() && partition.strip_prefix(disk)?.starts_with('s');
    only.then_some((disk, partition))
}

/// The socket of the NFS server mounted at `folder`.
pub fn server_socket_at(mount: &str, folder: &Path) -> Option<PathBuf> {
    let (socket, _export) = source_at(mount, folder)?
        .strip_prefix('<')?
        .split_once(">:")?;
    Some(PathBuf::from(socket))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNT: &str = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
</var/tmp/fuser-1/nfs>:/shared-vault on /private/tmp/work/nfs (nfs, nodev, nosuid, nobrowse)
/dev/disk12s1 on /private/tmp/my folder (exfat, local, nodev, nosuid, noowners, nobrowse)
/dev/disk13 on /private/tmp/whole (exfat, local)
";

    #[test]
    fn finds_the_whole_disk_of_a_folder() {
        let disk = |folder: &str| disk_at(MOUNT, Path::new(folder));
        assert_eq!(disk("/private/tmp/my folder"), Some("/dev/disk12"));
        assert_eq!(disk("/private/tmp/whole"), Some("/dev/disk13"));
        assert_eq!(disk("/private/tmp"), None);
        assert_eq!(disk("/private/tmp/work/nfs"), None);
    }

    #[test]
    fn finds_the_disk_of_an_image() {
        let info = "framework       : 683\ndriver          : 683
================================================
image-path      : /private/tmp/other.img
image-alias     : /private/tmp/other.img
/dev/disk4\tFDisk_partition_scheme\t
================================================
image-path      : /private/tmp/work/nfs/disk.img
process ID      : 7
/dev/disk5\tFDisk_partition_scheme\t
/dev/disk5s1\tWindows_NTFS\t/private/tmp/open
";
        let disk = |image: &str| disk_of_image(info, Path::new(image));
        assert_eq!(disk("/private/tmp/work/nfs/disk.img"), Some("/dev/disk5"));
        assert_eq!(disk("/private/tmp/other.img"), Some("/dev/disk4"));
        assert_eq!(disk("/private/tmp/disk.img"), None);
    }

    #[test]
    fn reads_what_an_attach_printed() {
        let one = "/dev/disk5  \tFDisk_partition_scheme\n/dev/disk5s1\tWindows_NTFS\n";
        assert_eq!(attached_disk(one), Some(("/dev/disk5", "/dev/disk5s1")));
        assert_eq!(attached_disk("/dev/disk5\n"), None);
        assert_eq!(attached_disk(&format!("{one}/dev/disk5s2\tLinux\n")), None);
    }

    #[test]
    fn finds_the_socket_of_an_nfs_mount() {
        let socket = |folder: &str| server_socket_at(MOUNT, Path::new(folder));
        assert_eq!(
            socket("/private/tmp/work/nfs"),
            Some("/var/tmp/fuser-1/nfs".into())
        );
        assert_eq!(socket("/private/tmp/my folder"), None);
    }
}
