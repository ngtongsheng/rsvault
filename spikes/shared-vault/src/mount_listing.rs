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
    fn finds_the_socket_of_an_nfs_mount() {
        let socket = |folder: &str| server_socket_at(MOUNT, Path::new(folder));
        assert_eq!(
            socket("/private/tmp/work/nfs"),
            Some("/var/tmp/fuser-1/nfs".into())
        );
        assert_eq!(socket("/private/tmp/my folder"), None);
    }
}
