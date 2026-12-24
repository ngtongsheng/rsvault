//! rsvault library. Vault format (`vault`), the block device it exposes (`block`), the loopback iSCSI target
//! (`iscsi`), the vault operations (`ops`) behind every front end, and the components (`ui`) the window is built from.

mod attachments;
mod automount;
pub mod block;
mod client_account;
mod error;
mod explorer;
mod fresh_volume;
mod held_sector;
mod hidden_process;
mod ipc;
pub mod iscsi;
mod mount;
mod mounted_vaults;
pub mod ops;
mod portal_list;
mod registry;
mod server;
mod service;
mod service_log;
mod storage;
pub mod ui;
pub mod vault;
mod volume_acl;

pub use error::{Error, ErrorKind};
pub use registry::VaultEntry;
/// The service process the SCM starts.
pub use service::run as run_service;
