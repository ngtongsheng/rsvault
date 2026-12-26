//! Attaches and detaches vault disks for the service, one at a time, and cleans up what an earlier run or a failed detach
//! left in Windows' initiator.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use crate::windows::mount::{self, MountPoint};
use crate::windows::portal_list::PortalList;
use crate::windows::server::VaultServer;
use crate::windows::service_log::ServiceLog;
use crate::windows::storage;

/// What the vaults that are on use, so clean-up leaves it alone.
#[derive(Default)]
pub struct InUse {
    pub iqns: Vec<String>,
    pub ports: Vec<u16>,
}

pub struct Attachments {
    portals: PortalList,
    log: Arc<ServiceLog>,
}

impl Attachments {
    pub fn new(portals: PortalList, log: Arc<ServiceLog>) -> Self {
        Self { portals, log }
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
        // Leftovers do not stand in the way of this vault, so a failure here is only logged.
        if let Err(e) = self.clean_up(in_use) {
            self.log.write(&format!("clean-up before on {label}: {e}"));
        }
        if let Err(e) = self.portals.add(server.port()) {
            self.log
                .write(&format!("on {label}: portal not listed: {e}"));
        }
        mount::attach(server, label, mount_point, owner).inspect_err(|_| {
            if let Err(e) = self.detach(server.iqn(), server.port()) {
                self.log
                    .write(&format!("on {label}: detach after failed mount: {e}"));
            }
        })
    }

    pub fn detach(&self, iqn: &str, port: u16) -> io::Result<()> {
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
