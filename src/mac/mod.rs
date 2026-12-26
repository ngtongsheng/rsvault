//! What Vault does on a Mac: one process per vault that is on serves the unlocked disk as one image file to the built-in
//! NFS client, attaches it, and has the volume mounted where only its owner gets to it.

mod closing_note;
mod commands;
mod disk_file;
mod disk_fs;
mod exfat_metadata;
mod guarded_disk;
mod helper;
mod log;
mod mount_guard;
mod mount_listing;
mod opening;
mod overlay;
pub mod platform;
mod private_folder;
mod run_folder;
mod served_file;
mod server;
mod server_client;
mod system;

use crate::shared_disk as new_disk;
