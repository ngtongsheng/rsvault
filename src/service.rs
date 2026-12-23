//! The `rsvault` Windows service (LocalSystem). It owns the iSCSI target, the initiator connection and the
//! mount, and serves `on`/`off`/`status` over the named pipe for members of the local group `rsvault Users`
//! and for the user who installed rsvault, whose sign-in token does not show the new membership yet.
//!
//! Client check, on top of the pipe's DACL: the service impersonates the client and opens the install
//! folder's marker file, which only they may read. Ownership of a vault that is on is the same kind of
//! check: the client must be able to open the vault volume's root, whose DACL `on` limits to the owner,
//! SYSTEM and Administrators. Passwords are never logged.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use interprocess::os::windows::named_pipe::{
    DuplexPipeStream, PipeListener, PipeListenerOptions, pipe_mode,
};
use windows_services::{Command as ServiceCommand, Service};

use crate::hidden_process;
use crate::ipc::{self, OnVault, Request, Response};
use crate::mount::{self, MountPoint};
use crate::registry::Registry;
use crate::server::{self, VaultServer};
use crate::storage;
use crate::{Error, ErrorKind};

type Listener = PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>;
type Client = DuplexPipeStream<pipe_mode::Bytes>;

pub const SERVICE: &str = "rsvault";
/// Readable by the `rsvault Users` group and the installing user; the service opens it while impersonating a pipe client.
pub const MARKER: &str = "allowed-user";
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

fn sc(args: &[&str]) -> io::Result<(i32, String)> {
    let out = hidden_process::command("sc.exe").args(args).output()?;
    let code = out.status.code().unwrap_or(-1);
    Ok((code, String::from_utf8_lossy(&out.stdout).into_owned()))
}

fn sc_failed(args: &[&str], code: i32, out: &str) -> io::Error {
    io::Error::other(format!(
        "sc.exe {} failed ({code}): {}",
        args.join(" "),
        out.trim()
    ))
}

/// The number after `key :` on the first such line, e.g. `STATE : 4 RUNNING` or `PID : 1234`.
fn sc_field(output: &str, key: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        let (label, value) = line.split_once(':')?;
        if label.trim() != key {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

/// The service's pid while it runs; `None` if it is not installed or not running.
pub fn service_pid() -> io::Result<Option<u32>> {
    let args = ["queryex", SERVICE];
    match sc(&args)? {
        (0, out) => Ok(sc_field(&out, "PID").filter(|&pid| pid != 0)),
        (ERROR_SERVICE_DOES_NOT_EXIST, _) => Ok(None),
        (code, out) => Err(sc_failed(&args, code, &out)),
    }
}

/// A vault that is on.
struct Mounted {
    server: VaultServer,
    /// `\\?\Volume{...}\`, opened as the client to check ownership.
    volume: PathBuf,
}

struct Host {
    marker: PathBuf,
    log: PathBuf,
    /// The vaults that are on, by name.
    mounted: Mutex<BTreeMap<String, Mounted>>,
}

fn other(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}

/// Entry point the SCM starts: `rsvault service --group-sid <sid> [--user-sid <sid>]`.
pub fn run(group_sid: &str, user_sid: Option<&str>) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| other("service exe has no folder"))?;
    let host = Arc::new(Host {
        marker: dir.join(MARKER),
        log: dir.join("service.log"),
        mounted: Mutex::new(BTreeMap::new()),
    });
    // First instance only: if another process already owns the pipe name, fail instead of sharing it.
    let listener = PipeListenerOptions::new()
        .path(ipc::PIPE)
        .security_descriptor(Some(ipc::pipe_security(group_sid, user_sid)?))
        .create_duplex::<pipe_mode::Bytes>()
        .inspect_err(|e| host.log(&format!("cannot create {}: {e}", ipc::PIPE)))?;
    let mut listener = Some(listener);
    Service::new()
        .can_stop()
        .run(move |_, command| match command {
            ServiceCommand::Start => {
                if let Some(listener) = listener.take() {
                    host.log("started");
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
    /// Appends one line to the service log. A failed log write has nowhere better to go, so it is dropped.
    fn log(&self, line: &str) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&self.log) {
            writeln!(file, "{secs} {line}").ok();
        }
    }

    fn mounted(&self) -> MutexGuard<'_, BTreeMap<String, Mounted>> {
        self.mounted.lock().unwrap_or_else(PoisonError::into_inner)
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

    fn serve(&self, client: &Client) {
        let pid = client
            .client_process_id()
            .map_or_else(|_| "?".to_owned(), |pid| pid.to_string());
        let response = self.checked_request(client).unwrap_or_else(|e| {
            self.log(&format!("client pid {pid}: refused: {e}"));
            Response::Failed {
                kind: e.kind,
                message: e.message,
            }
        });
        let sent = ipc::encode(&response).and_then(|line| {
            let mut writer = client;
            writer.write_all(&line)?;
            writer.flush()
        });
        if let Err(e) = sent {
            self.log(&format!("client pid {pid}: reply failed: {e}"));
        }
    }

    /// Reads, authenticates and validates one request, then runs it. The request is read first because a
    /// pipe server can impersonate its client only after reading from the pipe.
    fn checked_request(&self, client: &Client) -> Result<Response, Error> {
        let request: Request = ipc::decode(BufReader::new(client))?;
        if !self.is_allowed_user(client)? {
            return Err(Error::new(
                ErrorKind::Other,
                "only members of rsvault Users and the user who installed rsvault may use it",
            ));
        }
        request.validate().map_err(Error::other)?;
        Ok(self.handle(client, request))
    }

    fn is_allowed_user(&self, client: &Client) -> io::Result<bool> {
        can_open_as_client(client, &self.marker, OpenOptions::new().read(true))
    }

    /// The client can read the vault's volume root: its owner, or an administrator.
    fn owns(client: &Client, on: &Mounted) -> io::Result<bool> {
        let options = OpenOptions::new()
            .read(true)
            .custom_flags(mount::FILE_FLAG_BACKUP_SEMANTICS)
            .clone();
        can_open_as_client(client, &on.volume, &options)
    }

    fn handle(&self, client: &Client, request: Request) -> Response {
        let (what, outcome): (String, Result<Response, Error>) = match &request {
            Request::On {
                name,
                app_dir,
                password,
            } => (
                format!("on {name}"),
                self.on(client, name, app_dir, password.as_bytes())
                    .map(Response::Done),
            ),
            Request::Off { name } => (
                format!("off {name}"),
                self.off(client, name).map(Response::Done),
            ),
            Request::Status => (
                "status".to_owned(),
                Ok(Response::Status(self.status(client))),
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

    /// Returns the message for the user, with a warning when only the backup header opened. The lock is held
    /// through unlock and attach, so requests run one at a time.
    fn on(
        &self,
        client: &Client,
        name: &str,
        app_dir: &Path,
        password: &[u8],
    ) -> Result<String, Error> {
        let mut mounted = self.mounted();
        if mounted.contains_key(name) {
            return Err(Error::new(
                ErrorKind::Conflict,
                format!("{name} is already on"),
            ));
        }
        let (file, mount_point) = self.open_as_client(client, name, app_dir)?;
        let owner = client_sid(client)?;
        // Impersonation has ended: the iSCSI target and the mount need SYSTEM. The mount folder stays held
        // from the client's check until attach returns, so the path SYSTEM mounts on is the one checked.
        let access = mount_point.access_path().display();
        let server = VaultServer::start(name, file, password)?;
        let iqn = server::iqn(name);
        let attached = mount::attach(
            &iqn,
            server.port(),
            server.chap(),
            name,
            &mount_point,
            &owner,
        );
        drop(mount_point);
        let volume = match attached {
            Ok(volume) => volume,
            Err(e) => {
                // Nothing the user wrote is on the disk yet, so the server stops even if detach fails.
                if let Err(detach) = mount::detach(&iqn, Some(server.port())) {
                    self.log(&format!("on {name}: detach after failed mount: {detach}"));
                }
                if let Err(stop) = server.stop() {
                    self.log(&format!("on {name}: stop after failed mount: {stop}"));
                }
                return Err(e.into());
            }
        };
        let mut message = format!("{name} is on at {access}");
        if server.primary_header_damaged() {
            message.push_str(
                "\nwarning: the primary vault header is damaged; opened with the backup header at the end \
                 of the file. Copy your files out and recreate the vault.",
            );
        }
        mounted.insert(name.to_owned(), Mounted { server, volume });
        Ok(message)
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
        let registry = Registry::load_from(app_dir)?;
        let entry = registry.get(name)?.clone();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&entry.file)
            .map_err(|e| Error::other(format!("vault file {}: {e}", entry.file.display())))?;
        Ok((file, MountPoint::as_client(&entry)?))
    }

    /// Also cleans up a connection left by an earlier run when `name` is not the vault that is on. Another
    /// user's vault gets the reply for a vault that is not on and stays on.
    fn off(&self, client: &Client, name: &str) -> Result<String, Error> {
        let mut mounted = self.mounted();
        if !may_turn_off(mounted.get(name), |on| Self::owns(client, on))? {
            return Ok(not_on(name));
        }
        // Unmount before stopping the server, so Windows does not lose a disk it still has mounted.
        let port = mounted.get(name).map(|on| on.server.port());
        let detached = mount::detach(&server::iqn(name), port);
        let on = mounted.remove(name).map(|on| on.server);
        finish_off(name, detached, on, VaultServer::stop)
    }

    /// Only the caller's own vaults; one whose ownership cannot be checked is left out.
    fn status(&self, client: &Client) -> Vec<OnVault> {
        let mounted = self.mounted();
        owned_names(&mounted, |name, on| {
            Self::owns(client, on).unwrap_or_else(|e| {
                self.log(&format!("status: ownership check of {name} failed: {e}"));
                false
            })
        })
        .into_iter()
        .map(|name| OnVault {
            name: name.clone(),
            free_bytes: mount::free_bytes(&server::iqn(name)).ok().flatten(),
        })
        .collect()
    }

    /// Service stop or shutdown: the keys go even if unmounting fails, since the process is ending anyway.
    fn off_all(&self) {
        let mounted = std::mem::take(&mut *self.mounted());
        for (name, Mounted { server, .. }) in mounted {
            if let Err(e) = mount::detach(&server::iqn(&name), Some(server.port())) {
                self.log(&format!("off {name} at stop: detach: {e}"));
            }
            if let Err(e) = server.stop() {
                self.log(&format!("off {name} at stop: {e}"));
            }
            self.log(&format!("off {name}: ok (service stop)"));
        }
    }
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

/// The pipe client's user SID. Used only to set the DACL of the client's own vault volume, never to
/// authorize: a reused pid could at worst mis-set the caller's own vault.
fn client_sid(client: &Client) -> Result<String, Error> {
    let sid = storage::process_owner_sid(client.client_process_id()?)?;
    ipc::validate_sid(&sid).map_err(Error::other)?;
    Ok(sid)
}

/// `off` may detach a vault that is not on (stale cleanup) or one the caller owns.
fn may_turn_off<T>(on: Option<&T>, owns: impl FnOnce(&T) -> io::Result<bool>) -> io::Result<bool> {
    on.map_or(Ok(true), owns)
}

/// The names of the vaults the caller owns.
fn owned_names<T>(
    on: &BTreeMap<String, T>,
    mut owns: impl FnMut(&str, &T) -> bool,
) -> Vec<&String> {
    on.iter()
        .filter(|(name, vault)| owns(name, vault))
        .map(|(name, _)| name)
        .collect()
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

    const QUERYEX: &str = "
SERVICE_NAME: rsvault
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
        PID                : 7412
        FLAGS              :
";

    #[test]
    fn reads_sc_fields() {
        assert_eq!(sc_field(QUERYEX, "STATE"), Some(4));
        assert_eq!(sc_field(QUERYEX, "PID"), Some(7412));
        assert_eq!(sc_field(QUERYEX, "FLAGS"), None);
        assert_eq!(sc_field(QUERYEX, "SERVICE_NAME"), None);
        assert_eq!(sc_field("", "PID"), None);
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
    fn off_detaches_only_a_vault_the_caller_owns_or_one_that_is_not_on() {
        assert!(may_turn_off(Some(&"mine"), |_| Ok(true)).unwrap());
        assert!(!may_turn_off(Some(&"theirs"), |_| Ok(false)).unwrap());
        assert!(may_turn_off(None::<&()>, |_| unreachable!()).unwrap());
        may_turn_off(Some(&"gone"), |_| Err(other("volume gone"))).unwrap_err();
    }

    #[test]
    fn status_lists_only_owned_vaults() {
        let on: BTreeMap<String, bool> = [("a", true), ("b", false), ("c", true)]
            .map(|(name, mine)| (name.to_owned(), mine))
            .into();
        assert_eq!(owned_names(&on, |_, mine| *mine), ["a", "c"]);
    }

    #[test]
    fn off_on_a_vault_that_is_not_on_says_so() {
        let reply = finish_off("a", Ok(()), None::<()>, |()| Ok(())).unwrap();
        assert_eq!(reply, "a is not on");
    }
}
