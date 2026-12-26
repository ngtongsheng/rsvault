//! vvault library. Vault format (`vault`), the block device it exposes (`block`), the loopback iSCSI target
//! (`iscsi`), the vault operations (`ops`) behind every front end, and the components (`ui`) the window is built from.

pub mod block;
mod error;
pub mod iscsi;
#[cfg(target_os = "macos")]
mod mac;
mod mount_folder;
pub mod ops;
mod registry;
mod shared_disk;
pub mod ui;
pub mod vault;
#[cfg(windows)]
mod windows;

pub use error::{Error, ErrorKind};
/// The service process the SCM starts.
pub use platform::run_service;
/// The process that serves one vault on a Mac.
#[cfg(target_os = "macos")]
pub use platform::serve;
pub use registry::VaultEntry;

#[cfg(target_os = "macos")]
use mac::platform;
#[cfg(windows)]
use windows::platform;
