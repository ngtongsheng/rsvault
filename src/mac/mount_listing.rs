//! What is mounted where, from the mount table of macOS. The mount guard reads it, as that takes calls which this crate,
//! without `unsafe`, cannot make. The text that `mount` prints does not do: another account can mount a disk of its own at
//! a folder whose name forges a line of it. It asks nothing of the filesystems it lists, so it answers even when one of
//! them is dead.

use std::io;
use std::path::{Path, PathBuf};

use super::commands::run;
use super::mount_guard;

struct Mount {
    /// A device or a server.
    source: String,
    folder: PathBuf,
    ignores_owners: bool,
}

pub struct MountTable(Vec<Mount>);

impl MountTable {
    pub fn read() -> io::Result<Self> {
        Self::parse(&run(&mount_guard::program()?, &["mounts"])?)
            .ok_or_else(|| io::Error::other("the mount guard did not print the mount table"))
    }

    /// Three fields for each mount, each ended by a NUL, which no path can hold.
    fn parse(fields: &str) -> Option<Self> {
        let fields: Vec<&str> = fields.strip_suffix('\0')?.split('\0').collect();
        let (mounts, []) = fields.as_chunks::<3>() else {
            return None;
        };
        let mount = |[source, folder, owners]: &[&str; 3]| Mount {
            source: (*source).to_owned(),
            folder: folder.into(),
            ignores_owners: *owners == "noowners",
        };
        Some(Self(mounts.iter().map(mount).collect()))
    }

    /// What is mounted at `folder`.
    pub fn source_at(&self, folder: &Path) -> Option<&str> {
        let mount = self.0.iter().find(|mount| mount.folder == folder)?;
        Some(&mount.source)
    }

    /// The socket of the NFS server mounted at `folder`.
    pub fn server_socket_at(&self, folder: &Path) -> Option<PathBuf> {
        let (socket, _export) = self
            .source_at(folder)?
            .strip_prefix('<')?
            .split_once(">:")?;
        Some(PathBuf::from(socket))
    }

    /// Whether the volume that holds `path` ignores owners, so that a folder's mode closes nothing. `None` when the table
    /// does not tell.
    pub fn ignores_owners(&self, path: &Path) -> Option<bool> {
        self.0
            .iter()
            .filter_map(|mount| {
                // The volume with the user's files is listed there and seen at the root.
                let at = match mount.folder.strip_prefix("/System/Volumes/Data") {
                    Ok(below) => Path::new("/").join(below),
                    Err(_) => mount.folder.clone(),
                };
                path.starts_with(&at)
                    .then(|| (at.components().count(), mount.ignores_owners))
            })
            .max_by_key(|(depth, _)| *depth)
            .map(|(_, ignores_owners)| ignores_owners)
    }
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

    fn table(mounts: &[[&str; 3]]) -> MountTable {
        let fields: String = mounts
            .iter()
            .flatten()
            .map(|field| format!("{field}\0"))
            .collect();
        MountTable::parse(&fields).unwrap()
    }

    fn usual() -> MountTable {
        table(&[
            ["/dev/disk3s1s1", "/", "-"],
            ["/dev/disk3s5", "/System/Volumes/Data", "-"],
            [
                "</var/tmp/fuser-1/nfs>:/vvault",
                "/private/tmp/work/nfs",
                "-",
            ],
            ["/dev/disk12s1", "/private/tmp/my folder", "noowners"],
            ["/dev/disk13s1", "/Volumes/Stick (1)", "noowners"],
        ])
    }

    #[test]
    fn finds_what_is_mounted_at_a_folder() {
        let usual = usual();
        let source = |folder: &str| usual.source_at(Path::new(folder));
        assert_eq!(source("/private/tmp/my folder"), Some("/dev/disk12s1"));
        assert_eq!(source("/private/tmp"), None);
    }

    #[test]
    fn finds_the_socket_of_an_nfs_mount() {
        let socket = |folder: &str| usual().server_socket_at(Path::new(folder));
        assert_eq!(
            socket("/private/tmp/work/nfs"),
            Some("/var/tmp/fuser-1/nfs".into())
        );
        assert_eq!(socket("/private/tmp/my folder"), None);
    }

    #[test]
    fn knows_volumes_that_ignore_owners() {
        let ignores = |path: &str| usual().ignores_owners(Path::new(path));
        assert_eq!(ignores("/Users/a/vvault"), Some(false));
        assert_eq!(ignores("/private/tmp/my folder/a"), Some(true));
        assert_eq!(ignores("/private/tmp/my"), Some(false));
        assert_eq!(ignores("/Volumes/Stick (1)/a"), Some(true));
        assert_eq!(
            table(&[["a", "/b", "-"]]).ignores_owners(Path::new("/a")),
            None
        );
    }

    #[test]
    fn rm_07_the_name_of_a_folder_forges_no_mount() {
        let own = Path::new("/Volumes/Stick/closed");
        let table = table(&[
            ["/dev/disk3s1s1", "/", "-"],
            ["/dev/disk5s1", "/Volumes/Stick", "noowners"],
            ["/dev/disk6s1", "/tmp/a on /Volumes/Stick/closed (b", "-"],
            [
                "/dev/disk7s1",
                "/tmp/a\nx on /Volumes/Stick/closed (apfs, local)\nb",
                "-",
            ],
        ]);
        assert_eq!(table.source_at(own), None);
        assert_eq!(table.ignores_owners(own), Some(true));
    }

    #[test]
    fn a_table_that_is_cut_short_is_refused() {
        for cut in ["", "a\0/b\0", "a\0/b\0-"] {
            assert!(MountTable::parse(cut).is_none(), "{cut:?}");
        }
    }

    #[test]
    fn reads_the_table_of_this_mac() {
        let table = MountTable::read().unwrap();
        let root = table.source_at(Path::new("/")).unwrap();
        assert!(root.starts_with("/dev/disk"), "{root}");
        assert_eq!(table.ignores_owners(Path::new("/Users")), Some(false));
    }

    #[test]
    fn reads_what_an_attach_printed() {
        let one = "/dev/disk5  \tFDisk_partition_scheme\n/dev/disk5s1\tWindows_NTFS\n";
        assert_eq!(attached_disk(one), Some(("/dev/disk5", "/dev/disk5s1")));
        assert_eq!(attached_disk("/dev/disk5\n"), None);
        assert_eq!(attached_disk(&format!("{one}/dev/disk5s2\tLinux\n")), None);
    }
}
