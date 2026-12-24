//! The loopback ports of the initiator portals the service has added. Windows keeps a portal until it is removed, and
//! the ports change with every `on`, so the next run could not tell which ones a crash left behind.

use std::fs;
use std::io;
use std::path::PathBuf;

pub struct PortalList {
    path: PathBuf,
}

impl PortalList {
    /// `path` is one port per line, in a folder only SYSTEM and Administrators can write.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// A missing list is empty. A line that is not a port is skipped.
    pub fn ports(&self) -> io::Result<Vec<u16>> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(text.lines().filter_map(|line| line.parse().ok()).collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub fn add(&self, port: u16) -> io::Result<()> {
        let mut ports = self.ports()?;
        if !ports.contains(&port) {
            ports.push(port);
        }
        self.save(&ports)
    }

    pub fn remove(&self, port: u16) -> io::Result<()> {
        let mut ports = self.ports()?;
        ports.retain(|listed| *listed != port);
        self.save(&ports)
    }

    /// Through a second file, so a crash never leaves half a list.
    fn save(&self, ports: &[u16]) -> io::Result<()> {
        let text: String = ports.iter().map(|port| format!("{port}\n")).collect();
        let temp = self.path.with_extension("tmp");
        fs::write(&temp, text)?;
        fs::rename(&temp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_02_ports_survive_a_restart_until_removed() {
        let path =
            std::env::temp_dir().join(format!("rsvault-test-{}-portals", std::process::id()));
        let _ = fs::remove_file(&path);
        let list = PortalList::new(path.clone());
        assert!(list.ports().unwrap().is_empty());
        list.add(50001).unwrap();
        list.add(50002).unwrap();
        list.add(50001).unwrap();

        let after_restart = PortalList::new(path.clone());
        assert_eq!(after_restart.ports().unwrap(), [50001, 50002]);
        after_restart.remove(50001).unwrap();
        assert_eq!(after_restart.ports().unwrap(), [50002]);
        fs::remove_file(&path).unwrap();
    }
}
