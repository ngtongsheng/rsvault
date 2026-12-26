//! The `vvault` Windows service (LocalSystem). It owns the iSCSI target, the initiator connection and the
//! mount, and serves `on`/`off`/`status` over the named pipe for members of the local group `vvault Users`
//! and for the user who installed vvault, whose sign-in token does not show the new membership yet.
//!
//! Client check, on top of the pipe's DACL: the service impersonates the client and opens the install
//! folder's marker file, which only they may read. A vault that is on belongs to the account that turned it on, and
//! `off` and `status` check that the client can open the vault volume's root, whose DACL `on` limits to the owner,
//! SYSTEM and Administrators. Passwords are never logged.
//!
//! Locks: `attachments` is held while a disk is attached or detached, and the table in `mounted` only for a moment.
//! Whoever needs both takes `attachments` first. Nothing a client controls is opened under the table's lock.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use interprocess::os::windows::named_pipe::{PipeListener, PipeListenerOptions, pipe_mode};
use windows_services::{Command as ServiceCommand, Service};

use crate::ops::{OnVault, WARNING_MARK};
use crate::registry;
use crate::vault;
use crate::windows::attachments::{Attachments, InUse};
use crate::windows::client_account;
use crate::windows::ipc::{self, Client, Request, Response};
use crate::windows::mount::{self, MountPoint};
use crate::windows::mounted_vaults::{self, MountedVaults, VaultKey};
use crate::windows::new_volume_list::NewVolumeList;
use crate::windows::portal_list::PortalList;
use crate::windows::saved_settings::{Registry, SavedSettings};
use crate::windows::server::{SharedVolume, VaultServer};
use crate::windows::service_log::ServiceLog;
use crate::windows::storage;
use crate::{Error, ErrorKind};

type Listener = PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>;

pub const SERVICE: &str = "vvault";
/// Readable by the `vvault Users` group and the installing user; the service opens it while impersonating a pipe client.
pub const MARKER: &str = "allowed-user";
/// The installer's folder for the service's own files, which only SYSTEM and Administrators can open.
const PRIVATE_FOLDER: &str = "service";
const ACCEPT_RETRY: Duration = Duration::from_secs(1);
const FILE_SHARE_READ: u32 = 0x0000_0001;

/// The service's pid while it runs; `None` if it is not installed or not running.
pub fn service_pid() -> io::Result<Option<u32>> {
    storage::service_process_id(SERVICE)
}

/// A vault that is on.
struct Mounted {
    server: VaultServer,
    /// `\\?\Volume{...}\`, opened as the client to check ownership.
    volume: PathBuf,
}

struct Host {
    marker: PathBuf,
    log: Arc<ServiceLog>,
    mounted: MountedVaults<Mounted>,
    attachments: Mutex<Attachments>,
}

fn other(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}

/// Entry point the SCM starts: `vvault service --group-sid <sid> [--user-sid <sid>]`.
pub fn run(group_sid: &str, user_sid: Option<&str>) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| other("service exe has no folder"))?;
    let private = dir.join(PRIVATE_FOLDER);
    let log = Arc::new(ServiceLog::new(private.clone()));
    let host = Arc::new(Host {
        marker: dir.join(MARKER),
        log: Arc::clone(&log),
        mounted: MountedVaults::new(),
        attachments: Mutex::new(Attachments::new(
            PortalList::new(private.join("portals")),
            SavedSettings::new(Registry, private.join("automount")),
            NewVolumeList::new(SavedSettings::new(
                Registry,
                private.join("new-volume-list"),
            )),
            log,
        )),
    });
    // First instance only: if another process already owns the pipe name, fail instead of sharing it.
    let listener = PipeListenerOptions::new()
        .path(ipc::PIPE)
        .security_descriptor(Some(ipc::pipe_security(group_sid, user_sid)?))
        .output_buffer_size_hint(ipc::REPLY_BUFFER)
        .create_duplex::<pipe_mode::Bytes>()
        .inspect_err(|e| host.log(&format!("cannot create {}: {e}", ipc::PIPE)))?;
    let mut listener = Some(listener);
    Service::new()
        .can_stop()
        .run(move |_, command| match command {
            ServiceCommand::Start => {
                if let Some(listener) = listener.take() {
                    host.log("started");
                    if let Err(e) = host.attachments().put_back_settings() {
                        host.log(&format!("a setting of Windows is not back: {e}"));
                    }
                    let host = Arc::clone(&host);
                    thread::spawn(move || host.accept(&listener));
                }
            }
            ServiceCommand::Stop => {
                host.off_all();
                host.log("stopped");
            }
            _ => {}
        })
        .map_err(other)
}

impl Host {
    fn log(&self, line: &str) {
        self.log.write(line);
    }

    fn attachments(&self) -> MutexGuard<'_, Attachments> {
        self.attachments
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn in_use(&self) -> InUse {
        let (iqns, ports) = self
            .mounted
            .read(|_, on| (on.server.iqn().to_owned(), on.server.port()))
            .into_iter()
            .unzip();
        InUse { iqns, ports }
    }

    fn accept(self: Arc<Self>, listener: &Listener) {
        for client in listener.incoming() {
            match client {
                Ok(client) => {
                    let host = Arc::clone(&self);
                    thread::spawn(move || host.serve(&client));
                }
                Err(e) => {
                    self.log(&format!("accept failed: {e}"));
                    thread::sleep(ACCEPT_RETRY);
                }
            }
        }
    }

    fn serve(self: &Arc<Self>, client: &Client) {
        let pid = client
            .client_process_id()
            .map_or_else(|_| "?".to_owned(), |pid| pid.to_string());
        // The request is read first because a pipe server can impersonate its client only after reading from the pipe.
        let request = match ipc::read_request(client, ipc::REQUEST_TIME) {
            Ok(request) => request,
            Err(e) => return self.reply(client, &pid, &self.refusal(&pid, e.into())),
        };
        let response = self
            .checked_request(client, request)
            .unwrap_or_else(|e| self.refusal(&pid, e));
        self.reply(client, &pid, &response);
    }

    fn refusal(&self, pid: &str, e: Error) -> Response {
        self.log(&format!("client pid {pid}: refused: {e}"));
        Response::Failed {
            kind: e.kind,
            message: e.message,
        }
    }

    fn reply(&self, client: &Client, pid: &str, response: &Response) {
        if let Err(e) = ipc::write_reply(client, response) {
            self.log(&format!("client pid {pid}: reply failed: {e}"));
        }
    }

    /// Authenticates and validates one request, then runs it.
    fn checked_request(
        self: &Arc<Self>,
        client: &Client,
        request: Request,
    ) -> Result<Response, Error> {
        if !self.is_allowed_user(client)? {
            return Err(Error::new(
                ErrorKind::Other,
                "only members of vvault Users and the user who installed vvault may use it",
            ));
        }
        request.validate().map_err(Error::other)?;
        let account = client_account::confirmed_account(client)?;
        Ok(self.handle(client, &account, request))
    }

    fn is_allowed_user(&self, client: &Client) -> io::Result<bool> {
        can_open_as_client(client, &self.marker, OpenOptions::new().read(true))
    }

    /// The vaults the client may see and turn off: those whose volume root it can read, as their owner or as an
    /// administrator. One whose check fails is left out, unless it is the client's own.
    fn visible(
        &self,
        client: &Client,
        account: &str,
        candidates: Vec<(VaultKey, PathBuf)>,
    ) -> io::Result<Vec<VaultKey>> {
        let options = OpenOptions::new()
            .read(true)
            .custom_flags(mount::FILE_FLAG_BACKUP_SEMANTICS)
            .clone();
        let mut visible = Vec::new();
        for (key, volume) in candidates {
            match can_open_as_client(client, &volume, &options) {
                Ok(true) => visible.push(key),
                Ok(false) => {}
                Err(e) if key.account == account => return Err(e),
                Err(e) => self.log(&format!("ownership check of {} failed: {e}", key.name)),
            }
        }
        Ok(visible)
    }

    fn handle(self: &Arc<Self>, client: &Client, account: &str, request: Request) -> Response {
        // Both can wait for Windows for long, and then this line without its answer tells which.
        match &request {
            Request::On { name, .. } => self.log(&format!("on {name}: asked")),
            Request::Off { name } => self.log(&format!("off {name}: asked")),
            Request::Status => {}
        }
        let (what, outcome): (String, Result<Response, Error>) = match &request {
            Request::On {
                name,
                app_dir,
                password,
            } => (
                format!("on {name}"),
                self.on(client, account, name, app_dir, password.as_bytes())
                    .map(Response::Done),
            ),
            Request::Off { name } => (
                format!("off {name}"),
                self.off(client, account, name).map(Response::Done),
            ),
            Request::Status => (
                "status".to_owned(),
                self.status(client, account)
                    .map(Response::Status)
                    .map_err(Error::from),
            ),
        };
        match outcome {
            Ok(response) => {
                self.log(&format!("{what}: ok"));
                response
            }
            Err(e) => {
                self.log(&format!("{what}: {e}"));
                Response::Failed {
                    kind: e.kind,
                    message: e.message,
                }
            }
        }
    }

    /// Returns the message for the user, with a warning when only the backup header opened. Only the attach runs under
    /// a lock that other accounts' requests need.
    fn on(
        self: &Arc<Self>,
        client: &Client,
        account: &str,
        name: &str,
        app_dir: &Path,
        password: &[u8],
    ) -> Result<String, Error> {
        // First, so a vault that is on gets its own answer and not that its file is in use.
        let reservation = self.mounted.reserve(account, name)?;
        let (file, mount_point) = self.open_as_client(client, name, app_dir)?;
        let mut device = vault::unlock(file, password)?;
        // `VaultServer::start` asks too. The first answer can take long for a big vault that an older version made with
        // `--quick`, so not under the lock.
        device.is_new()?;
        let primary_header_damaged = device.primary_header_damaged();
        // Impersonation has ended: the iSCSI target and the mount need SYSTEM. The mount folder stays held
        // from the client's check until attach returns, so the path SYSTEM mounts on is the one checked.
        let attachments = self.attachments();
        self.mounted.check_not_stopping()?;
        let server = VaultServer::start(device)?;
        let attached = attachments.attach(&server, name, &mount_point, account, &self.in_use());
        let volume = match attached {
            Ok(volume) => volume,
            Err(e) => {
                // Nothing the user wrote is on the disk yet, so the server stops even if detach failed.
                if let Err(stop) = server.stop() {
                    self.log(&format!("on {name}: stop after failed mount: {stop}"));
                }
                return Err(e.into());
            }
        };
        // Fails for an NTFS vault, which protects its files itself.
        let shared = server.shared_volume().ok();
        reservation.fill(Mounted { server, volume });
        if let Some(shared) = shared {
            let (host, account, name) = (Arc::clone(self), account.to_owned(), name.to_owned());
            thread::spawn(move || host.keep_closed(&VaultKey { account, name }, &shared));
        }
        let mut message = format!("{name} is on at {}", mount_point.access_path().display());
        if primary_header_damaged {
            message.push_str(WARNING_MARK);
            message.push_str(
                "the primary vault header is damaged; opened with the backup header at the end of the \
                 file. Copy your files out and recreate the vault.",
            );
        }
        Ok(message)
    }

    /// Closes the volume of a shared vault again whenever the initiator logs in again, until the vault is off. If that
    /// fails, turns the vault off: its volume shows no files by then.
    fn keep_closed(&self, key: &VaultKey, shared: &SharedVolume) {
        let name = &key.name;
        while shared.wait_until_hidden() {
            let attachments = self.attachments();
            // Turned off while this waited for the lock.
            if shared.marker().is_err() {
                return;
            }
            let Err(e) = attachments.close_again(shared, &key.account) else {
                self.log(&format!("{name}: connected again and closed"));
                continue;
            };
            self.log(&format!(
                "{name}: connected again, not closed, so it goes off: {e}"
            ));
            if let Err(e) = attachments.detach(shared.iqn(), shared.port()) {
                self.log(&format!("off {name}: detach: {e}"));
            }
            if let Some(Mounted { server, .. }) = self.mounted.remove(key)
                && let Err(e) = server.stop()
            {
                self.log(&format!("off {name}: {e}"));
            }
        }
    }

    /// Reads the client's vault entry from its own app dir, opens its file and checks its mount folder
    /// under the client's token, so SYSTEM never uses a path the client could not open. The open file
    /// handle, not the path, is what gets served.
    fn open_as_client(
        &self,
        client: &Client,
        name: &str,
        app_dir: &Path,
    ) -> Result<(File, MountPoint), Error> {
        let _as_client = client.impersonate_client()?;
        let registry = registry::Registry::load_from(app_dir)?;
        let entry = registry.get(name)?.clone();
        let file = open_vault_file(&entry.file)
            .map_err(|e| Error::other(format!("vault file {}: {e}", entry.file.display())))?;
        Ok((file, MountPoint::as_client(&entry)?))
    }

    /// Another user's vault gets the reply for a vault that is not on and stays on. When there is nothing to turn off,
    /// this cleans up connections left by an earlier run.
    fn off(&self, client: &Client, account: &str, name: &str) -> Result<String, Error> {
        let attachments = self.attachments();
        let candidates = self
            .mounted
            .read(|key, on| (key.clone(), on.volume.clone()))
            .into_iter()
            .filter(|(key, _)| key.name == name)
            .collect();
        let visible = self.visible(client, account, candidates)?;
        let Some(key) = mounted_vaults::pick_to_turn_off(visible, account)? else {
            let cleaned = attachments.clean_up(&self.in_use());
            return finish_off(name, cleaned, None::<()>, |()| Ok(()));
        };
        let target = self
            .mounted
            .read(|other, on| {
                (*other == key).then(|| (on.server.iqn().to_owned(), on.server.port()))
            })
            .into_iter()
            .flatten()
            .next();
        // Unmount before stopping the server, so Windows does not lose a disk it still has mounted.
        let detached = match target {
            Some((iqn, port)) => attachments.detach(&iqn, port),
            None => Ok(()),
        };
        let on = self.mounted.remove(&key).map(|on| on.server);
        finish_off(name, detached, on, VaultServer::stop)
    }

    /// Only the caller's own vaults, and for an administrator the others' too. Holds no lock while it asks Windows.
    fn status(&self, client: &Client, account: &str) -> io::Result<Vec<OnVault>> {
        let on = self
            .mounted
            .read(|key, on| (key.clone(), on.volume.clone(), on.server.iqn().to_owned()));
        let mut visible = Vec::new();
        for (key, volume, iqn) in on {
            let own = self
                .visible(client, account, vec![(key, volume)])
                .unwrap_or_else(|e| {
                    self.log(&format!("status: ownership check failed: {e}"));
                    Vec::new()
                });
            visible.extend(own.into_iter().map(|key| (key, iqn.clone())));
        }
        Ok(mounted_vaults::one_per_name(visible, account)
            .into_iter()
            .map(|(key, iqn)| OnVault {
                name: key.name,
                free_bytes: mount::free_bytes(&iqn).ok().flatten(),
            })
            .collect())
    }

    /// Service stop or shutdown: the keys go even if unmounting fails, since the process is ending anyway.
    fn off_all(&self) {
        self.mounted.stop();
        let attachments = self.attachments();
        for key in self.mounted.read(|key, _| key.clone()) {
            let Some(Mounted { server, .. }) = self.mounted.remove(&key) else {
                continue;
            };
            let name = &key.name;
            if let Err(e) = attachments.detach(server.iqn(), server.port()) {
                self.log(&format!("off {name} at stop: detach: {e}"));
            }
            if let Err(e) = server.stop() {
                self.log(&format!("off {name} at stop: {e}"));
            }
            self.log(&format!("off {name}: ok (service stop)"));
        }
    }
}

/// Opens a vault file for as long as the vault is on. Others may read it, for a backup, but not write, rename or
/// delete it, so Windows refuses a second `on` of the same file, under whatever name or account.
fn open_vault_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// Opens `path` with `options` under the client's token. Access denied means no; other failures are errors.
fn can_open_as_client(client: &Client, path: &Path, options: &OpenOptions) -> io::Result<bool> {
    let _as_client = client.impersonate_client()?;
    match options.open(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(false),
        Err(e) => Err(e),
    }
}

fn not_on(name: &str) -> String {
    format!("{name} is not on")
}

/// Completes `off` once detach has been tried. `stop` drops the keys, so it runs even if detach failed; the
/// detach error is returned only afterwards.
fn finish_off<T>(
    name: &str,
    detached: io::Result<()>,
    on: Option<T>,
    stop: impl FnOnce(T) -> io::Result<()>,
) -> Result<String, Error> {
    let Some(on) = on else {
        return match detached {
            Ok(()) => Ok(not_on(name)),
            Err(e) => Err(Error::other(format!(
                "{name} is not on, but detach failed, so its folder may still be attached: {e}"
            ))),
        };
    };
    match (detached, stop(on)) {
        (Ok(()), Ok(())) => Ok(format!("{name} is off")),
        (Ok(()), Err(stop)) => Err(stop.into()),
        (Err(detach), Ok(())) => Err(Error::other(format!(
            "{name}: server stopped and keys dropped, but detach failed, so the folder may still be attached: {detach}"
        ))),
        (Err(detach), Err(stop)) => Err(Error::other(format!(
            "{name}: detach failed, so the folder may still be attached: {detach}; stopping the server also failed: {stop}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_07_one_file_is_opened_once() {
        let path =
            std::env::temp_dir().join(format!("vvault-test-{}-opened-once", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let first = open_vault_file(&path).unwrap();
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let second = open_vault_file(&path).unwrap_err();
        assert_eq!(second.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        drop(first);
        open_vault_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    fn detach_failure() -> io::Result<()> {
        Err(other("volume in use"))
    }

    #[test]
    fn detach_failure_still_stops_the_server() {
        let mut stopped = false;
        let error = finish_off("a", detach_failure(), Some(()), |()| {
            stopped = true;
            Ok(())
        })
        .unwrap_err();
        assert!(stopped);
        assert!(error.to_string().contains("may still be attached"));
        assert!(error.to_string().contains("volume in use"));
    }

    #[test]
    fn detach_and_stop_failures_are_both_reported() {
        let error = finish_off("a", detach_failure(), Some(()), |()| {
            Err(other("flush failed"))
        })
        .unwrap_err();
        assert!(error.to_string().contains("volume in use"));
        assert!(error.to_string().contains("flush failed"));
    }

    #[test]
    fn off_on_a_vault_that_is_on_says_off() {
        let reply = finish_off("a", Ok(()), Some(()), |()| Ok(())).unwrap();
        assert_eq!(reply, "a is off");
    }

    #[test]
    fn off_on_a_vault_that_is_not_on_says_so() {
        let reply = finish_off("a", Ok(()), None::<()>, |()| Ok(())).unwrap();
        assert_eq!(reply, "a is not on");
    }
}
