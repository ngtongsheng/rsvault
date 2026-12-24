//! Finds a mounted vault in what `hdiutil info` and `mount` print.

use std::path::{Path, PathBuf};

/// An attached disk image that is mounted at a known folder.
#[derive(Debug, PartialEq, Eq)]
pub struct AttachedImage {
    pub image: PathBuf,
    /// The whole disk, such as `/dev/disk4`.
    pub disk: String,
}

/// The image with a volume mounted at `folder`, from the output of `hdiutil info`.
pub fn image_mounted_at(hdiutil_info: &str, folder: &Path) -> Option<AttachedImage> {
    let mut image = None;
    let mut disk = None;
    for line in hdiutil_info.lines() {
        if line.starts_with("=====") {
            (image, disk) = (None, None);
        } else if let Some(path) = line.strip_prefix("image-path") {
            image = path.split_once(": ").map(|(_, path)| PathBuf::from(path));
        } else if line.starts_with("/dev/") {
            let mut columns = line.split('\t');
            let device = columns.next().unwrap_or_default().trim_end();
            // The first device of an image is the whole disk, its partitions follow.
            let disk = disk.get_or_insert_with(|| device.to_owned());
            if columns
                .next_back()
                .is_some_and(|at| Path::new(at) == folder)
            {
                return image.map(|image| AttachedImage {
                    image,
                    disk: disk.clone(),
                });
            }
        }
    }
    None
}

/// The socket of the NFS server mounted at `folder`, from the output of `mount`.
pub fn server_socket(mount: &str, folder: &Path) -> Option<PathBuf> {
    let mounted_here = format!(" on {} (", folder.display());
    let source = mount
        .lines()
        .find_map(|line| line.split_once(&mounted_here))?
        .0;
    let (socket, _export) = source.strip_prefix('<')?.split_once(">:")?;
    Some(PathBuf::from(socket))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = "framework       : 671.140.2
driver          : 26.0
================================================
image-path      : /private/tmp/other.img
/dev/disk4\tFDisk_partition_scheme\t
/dev/disk4s1\tWindows_NTFS\t/private/tmp/other
================================================
image-path      : /private/tmp/work/nfs/disk.img
image-type      : read/write
/dev/disk5\tFDisk_partition_scheme\t
/dev/disk5s1\tWindows_NTFS\t/private/tmp/my folder
";

    #[test]
    fn finds_the_image_and_whole_disk_of_a_folder() {
        assert_eq!(
            image_mounted_at(INFO, Path::new("/private/tmp/my folder")),
            Some(AttachedImage {
                image: "/private/tmp/work/nfs/disk.img".into(),
                disk: "/dev/disk5".into(),
            })
        );
        assert_eq!(image_mounted_at(INFO, Path::new("/private/tmp")), None);
    }

    #[test]
    fn finds_the_socket_of_an_nfs_mount() {
        let mount = "/dev/disk3s1 on / (apfs, local)
</private/tmp/fuser-1/nfs>:/shared-vault on /private/tmp/work/nfs (nfs, nodev, nosuid, nobrowse)
";
        assert_eq!(
            server_socket(mount, Path::new("/private/tmp/work/nfs")),
            Some("/private/tmp/fuser-1/nfs".into())
        );
        assert_eq!(server_socket(mount, Path::new("/")), None);
    }
}
