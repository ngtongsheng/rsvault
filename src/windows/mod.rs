//! What Vault does on Windows: the service, its pipe, the iSCSI disk of each vault that is on, and Explorer.

mod attachments;
mod automount;
mod client_account;
mod explorer;
mod fresh_volume;
mod held_sector;
mod hidden_process;
mod ipc;
mod mount;
mod mounted_vaults;
pub mod platform;
mod portal_list;
mod server;
mod service;
mod service_log;
mod storage;
mod volume_acl;
