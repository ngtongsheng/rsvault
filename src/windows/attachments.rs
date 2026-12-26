//! Attaches and detaches vault disks for the service, one at a time, and cleans up what an earlier run or a failed detach
//! left in Windows' initiator and settings.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use crate::windows::automount::without_automount;
use crate::windows::mount::{self, MountPoint};
use crate::windows::new_volume_list::NewVolumeList;
use crate::windows::portal_list::PortalList;
use crate::windows::saved_settings::{Registry, SavedSettings};
use crate::windows::server::{SharedVolume, VaultServer};
use crate::windows::service_log::ServiceLog;
use crate::windows::{shared_mount, storage};

/// What the vaults that are on use, so clean-up leaves it alone.
#[derive(Default)]
pub struct InUse {
    pub iqns: Vec<String>,
    pub ports: Vec<u16>,
}

pub struct Attachments {
    portals: PortalList,
    automount: SavedSettings<Registry>,
    new_volumes: NewVolumeList<Registry>,
    log: Arc<ServiceLog>,
}

impl Attachments {
    pub fn new(
        portals: PortalList,
        automount: SavedSettings<Registry>,
        new_volumes: NewVolumeList<Registry>,
        log: Arc<ServiceLog>,
    ) -> Self {
        Self {
            portals,
            automount,
            new_volumes,
            log,
        }
    }

    /// Puts back the settings of Windows that were changed when the service ended.
    pub fn put_back_settings(&self) -> io::Result<()> {
        let new_volumes = self.new_volumes.put_back();
        self.automount.put_back().and(new_volumes)
    }

    fn without_automount<T>(&self, attach: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let (done, back) = without_automount(&self.automount, attach);
        // The vault is on or not, whatever this says. The next one, or the next start, tries again.
        if let Err(e) = back {
            self.log
                .write(&format!("new disks get no drive letter yet: {e}"));
        }
        done
    }

    /// See [`shared_mount::close_again`].
    pub fn close_again(&self, served: &SharedVolume, owner: &str) -> io::Result<()> {
        self.without_automount(|| shared_mount::close_again(served, owner, &self.new_volumes))
    }

    /// Mounts `server`'s vault; see [`mount::attach`]. If that fails, nothing of it stays attached.
    pub fn attach(
        &self,
        server: &VaultServer,
        label: &str,
        mount_point: &MountPoint,
        owner: &str,
        in_use: &InUse,
    ) -> io::Result<PathBuf> {
        storage::start_iscsi_service()?;
        self.log.write(&format!("on {label}: cleaning up first"));
        // Leftovers do not stand in the way of this vault, so a failure here is only logged.
        if let Err(e) = self.clean_up(in_use) {
            self.log.write(&format!("clean-up before on {label}: {e}"));
        }
        if let Err(e) = self.portals.add(server.port()) {
            self.log
                .write(&format!("on {label}: portal not listed: {e}"));
        }
        self.new_volumes.put_back()?;
        self.log.write(&format!("on {label}: attaching"));
        self.without_automount(|| {
            mount::attach(server, label, mount_point, owner, &self.new_volumes)
        })
        .inspect_err(|_| {
            if let Err(e) = self.detach(server.iqn(), server.port()) {
                self.log
                    .write(&format!("on {label}: detach after failed mount: {e}"));
            }
        })
    }

    pub fn detach(&self, iqn: &str, port: u16) -> io::Result<()> {
        self.log.write(&format!("detaching port {port}"));
        mount::detach(iqn, Some(port))?;
        if let Err(e) = self.portals.remove(port) {
            self.log.write(&format!("portal {port} still listed: {e}"));
        }
        Ok(())
    }

    /// Detaches our sessions and removes our portals that no vault in `in_use` has.
    pub fn clean_up(&self, in_use: &InUse) -> io::Result<()> {
        // Sessions first: a portal goes only once nothing uses it.
        mount::detach_stale(&in_use.iqns)?;
        for port in self.portals.ports()? {
            if !in_use.ports.contains(&port) {
                mount::remove_portal(port)?;
                self.portals.remove(port)?;
            }
        }
        Ok(())
    }
}
