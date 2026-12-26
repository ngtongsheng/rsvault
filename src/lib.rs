//! vvault library. Vault format (`vault`), the block device it exposes (`block`), the loopback iSCSI target
//! (`iscsi`), the vault operations (`ops`) behind every front end, and the components (`ui`) the window is built from.

pub mod block;
mod error;
pub mod iscsi;
pub mod ops;
mod registry;
pub mod ui;
pub mod vault;
mod windows;

pub use error::{Error, ErrorKind};
pub use registry::VaultEntry;
/// The service process the SCM starts.
pub use windows::service::run as run_service;
