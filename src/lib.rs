//! rsvault library. Vault format (`vault`), the block device it exposes (`block`), the loopback iSCSI target
//! (`iscsi`) and the vault operations (`ops`) behind every front end.

mod automount;
pub mod block;
mod error;
mod explorer;
mod hidden_process;
mod ipc;
pub mod iscsi;
mod mount;
pub mod ops;
mod registry;
mod server;
mod service;
mod storage;
pub mod vault;
mod volume_acl;

pub use error::{Error, ErrorKind};
pub use registry::VaultEntry;
/// The service process the SCM starts.
pub use service::run as run_service;
