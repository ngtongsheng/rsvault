//! What Vault does on Windows: the service, its pipe, the iSCSI disk of each vault that is on, and Explorer.

mod attachments;
mod automount;
mod client_account;
mod closed_volume;
mod device_list;
mod explorer;
mod fresh_volume;
mod held_sector;
mod hidden_process;
mod hidden_volume;
mod ipc;
mod mount;
mod mounted_vaults;
mod new_volume_list;
pub mod platform;
mod portal_list;
mod saved_settings;
mod server;
mod service;
mod service_log;
mod shared_mount;
mod storage;
mod volume_acl;
