//! Reads what `mount` prints. It asks nothing of the filesystems it lists, so it answers even when one of them is dead.

use std::path::{Path, PathBuf};

/// What is mounted at `folder`: a device or a server.
pub fn source_at<'a>(mount: &'a str, folder: &Path) -> Option<&'a str> {
    let mounted_here = format!(" on {} (", folder.display());
    let (source, _) = mount
        .lines()
        .find_map(|line| line.split_once(&mounted_here))?;
    Some(source)
}

/// The socket of the NFS server mounted at `folder`.
pub fn server_socket_at(mount: &str, folder: &Path) -> Option<PathBuf> {
    let (socket, _export) = source_at(mount, folder)?
        .strip_prefix('<')?
        .split_once(">:")?;
    Some(PathBuf::from(socket))
}

/// Whether the volume that holds `path` ignores owners, so that a folder's mode closes nothing. `None` when the listing
/// does not tell.
pub fn ignores_owners(mount: &str, path: &Path) -> Option<bool> {
    mount
        .lines()
        .filter_map(|line| {
            let (rest, options) = line.strip_suffix(')')?.rsplit_once(" (")?;
            let (_, at) = rest.split_once(" on ")?;
            // The volume with the user's files is listed there and seen at the root.
            let at = at.strip_prefix("/System/Volumes/Data").unwrap_or(at);
            let at = Path::new(if at.is_empty() { "/" } else { at });
            path.starts_with(at)
                .then(|| (at.components().count(), options))
        })
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, options)| options.split(", ").any(|option| option == "noowners"))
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

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNT: &str = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect, root data)
</var/tmp/fuser-1/nfs>:/vvault on /private/tmp/work/nfs (nfs, nodev, nosuid, nobrowse)
/dev/disk12s1 on /private/tmp/my folder (exfat, local, nodev, nosuid, noowners, nobrowse)
/dev/disk13s1 on /Volumes/Stick (1) (apfs, local, noowners)
";

    #[test]
    fn finds_what_is_mounted_at_a_folder() {
        let source = |folder: &str| source_at(MOUNT, Path::new(folder));
        assert_eq!(source("/private/tmp/my folder"), Some("/dev/disk12s1"));
        assert_eq!(source("/private/tmp"), None);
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

    #[test]
    fn knows_volumes_that_ignore_owners() {
        let ignores = |path: &str| ignores_owners(MOUNT, Path::new(path));
        assert_eq!(ignores("/Users/a/vvault"), Some(false));
        assert_eq!(ignores("/private/tmp/my folder/a"), Some(true));
        assert_eq!(ignores("/private/tmp/my"), Some(false));
        assert_eq!(ignores("/Volumes/Stick (1)/a"), Some(true));
        assert_eq!(ignores_owners("", Path::new("/a")), None);
    }

    #[test]
    fn reads_what_an_attach_printed() {
        let one = "/dev/disk5  \tFDisk_partition_scheme\n/dev/disk5s1\tWindows_NTFS\n";
        assert_eq!(attached_disk(one), Some(("/dev/disk5", "/dev/disk5s1")));
        assert_eq!(attached_disk("/dev/disk5\n"), None);
        assert_eq!(attached_disk(&format!("{one}/dev/disk5s2\tLinux\n")), None);
    }
}
