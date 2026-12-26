//! CLI-to-service protocol over the named pipe `\\.\pipe\vvault`: one JSON line per request and per reply.
//!
//! The pipe's DACL admits only SYSTEM, the local group `vvault Users` and the user who installed vvault; the
//! service checks each client again (see `service.rs`), and the CLI checks that the pipe is served by the installed service before it
//! sends a password, so another user cannot squat the pipe name and collect passwords.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use interprocess::os::windows::named_pipe::{DuplexPipeStream, pipe_mode};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use widestring::U16CString;
use zeroize::Zeroizing;

use crate::registry;
use crate::windows::service;
use crate::{Error, ErrorKind};

pub const PIPE: &str = r"\\.\pipe\vvault";
/// A request is a name and a password; anything near this size is not ours.
const MAX_MESSAGE: usize = 64 << 10;
/// The pipe's outgoing buffer holds the largest reply, so writing one does not wait for the client.
pub const REPLY_BUFFER: u32 = MAX_MESSAGE as u32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_STEP: Duration = Duration::from_millis(20);
/// How long a client may take to send its request; a silent one holds a thread until then.
pub const REQUEST_TIME: Duration = Duration::from_secs(10);
const REQUEST_STEP: Duration = Duration::from_millis(5);

/// What a member may do with the pipe, in SDDL: generic read, `FILE_WRITE_DATA` and `FILE_WRITE_ATTRIBUTES`. Generic
/// write would include `FILE_CREATE_PIPE_INSTANCE`, with which a member could serve other members' clients.
pub const MEMBER_ACCESS: &str = "0x12018b";
/// The same rights as an access mask to open the pipe with: `GENERIC_READ`, `FILE_WRITE_DATA`,
/// `FILE_WRITE_ATTRIBUTES`.
const CLIENT_ACCESS: u32 = 0x8000_0000 | 0x0002 | 0x0100;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_PIPE_BUSY: i32 = 231;

/// Either end of the pipe.
pub type Client = DuplexPipeStream<pipe_mode::Bytes>;

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    On {
        name: String,
        /// The client's own `%APPDATA%\vvault`, read under the client's impersonation.
        app_dir: PathBuf,
        password: Zeroizing<String>,
    },
    Off {
        name: String,
    },
    Status,
}

/// Hand-written so a password never reaches a log line or an assert message.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::On {
                name,
                app_dir,
                password: _,
            } => write!(
                f,
                "On {{ name: {name:?}, app_dir: {app_dir:?}, password: <redacted> }}"
            ),
            Self::Off { name } => write!(f, "Off {{ name: {name:?} }}"),
            Self::Status => f.write_str("Status"),
        }
    }
}

impl Request {
    /// Checks what the service must not trust from a client: the name, the app dir's shape and the password.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::On {
                name,
                app_dir,
                password,
            } => {
                registry::validate_name(name).map_err(|e| e.to_string())?;
                if !app_dir.is_absolute() {
                    return Err(format!(
                        "app dir {} is not an absolute path",
                        app_dir.display()
                    ));
                }
                // No upper bound here: an older vault may have a long one, and `MAX_MESSAGE` already caps the request.
                if password.is_empty() {
                    return Err("password must not be empty".to_owned());
                }
                Ok(())
            }
            Self::Off { name } => registry::validate_name(name).map_err(|e| e.to_string()),
            Self::Status => Ok(()),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Response {
    Done(String),
    Failed {
        kind: ErrorKind,
        message: String,
    },
    /// The vaults that are on, each with the free bytes on its volume if known.
    Status(Vec<OnVault>),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnVault {
    pub name: String,
    pub free_bytes: Option<u64>,
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

/// One message as a JSON line. Written into a buffer that never reallocates, so no stray copy of a password
/// is left behind in freed memory.
pub fn encode<T: Serialize>(message: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_MESSAGE));
    serde_json::to_writer(&mut *line, message).map_err(io::Error::other)?;
    if line.len() >= MAX_MESSAGE {
        return Err(invalid("message too long"));
    }
    line.push(b'\n');
    Ok(line)
}

/// Reads one JSON line of at most `MAX_MESSAGE` bytes. Parse errors are reported without serde's detail,
/// which can quote the offending value.
pub fn decode<T: DeserializeOwned>(reader: impl BufRead) -> io::Result<T> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_MESSAGE + 1));
    reader
        .take(MAX_MESSAGE as u64 + 1)
        .read_until(b'\n', &mut line)?;
    if line.len() > MAX_MESSAGE {
        return Err(invalid("message too long"));
    }
    match line.pop() {
        Some(b'\n') => serde_json::from_slice(&line).map_err(|_| invalid("malformed message")),
        _ => Err(invalid("message ended early")),
    }
}

/// `S-1-` and 1 to 15 decimal sub-authorities: nothing that could break out of the SDDL string.
pub fn validate_sid(sid: &str) -> Result<(), String> {
    let parts = sid.strip_prefix("S-1-").map(|rest| rest.split('-'));
    let ok = parts.is_some_and(|parts| {
        let parts: Vec<&str> = parts.collect();
        (1..=16).contains(&parts.len())
            && parts
                .iter()
                .all(|p| (1..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    });
    if ok {
        Ok(())
    } else {
        Err(format!("{sid:?} is not a SID"))
    }
}

/// A SID of one local, domain or Entra ID account. Refuses well-known SIDs such as Everyone, which are valid
/// SIDs but would open the pipe to other users.
fn validate_user_sid(sid: &str) -> Result<(), String> {
    validate_sid(sid)?;
    if ["S-1-5-21-", "S-1-12-1-"]
        .iter()
        .any(|prefix| sid.starts_with(prefix))
    {
        Ok(())
    } else {
        Err(format!("{sid:?} is not a user account SID"))
    }
}

/// Protected DACL: SYSTEM full control, the `vvault Users` group [`MEMBER_ACCESS`], the installing user, if given, the
/// same as the group, nobody else.
pub fn pipe_sddl(group_sid: &str, user_sid: Option<&str>) -> Result<String, String> {
    validate_sid(group_sid)?;
    let mut sddl = format!("D:P(A;;GA;;;SY)(A;;{MEMBER_ACCESS};;;{group_sid})");
    if let Some(user_sid) = user_sid {
        validate_user_sid(user_sid)?;
        sddl.push_str(&format!("(A;;{MEMBER_ACCESS};;;{user_sid})"));
    }
    Ok(sddl)
}

pub fn pipe_security(group_sid: &str, user_sid: Option<&str>) -> io::Result<SecurityDescriptor> {
    security(&pipe_sddl(group_sid, user_sid).map_err(io::Error::other)?)
}

pub fn security(sddl: &str) -> io::Result<SecurityDescriptor> {
    SecurityDescriptor::deserialize(&U16CString::from_str(sddl).map_err(io::Error::other)?)
}

/// Opens the pipe with no more than the rights a member has. The crate's own client asks for generic write, which the
/// service refuses.
fn connect(path: &str) -> io::Result<Client> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        // The crate drives the handle with overlapped calls.
        let opened = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(path);
        match opened {
            Ok(pipe) => return Client::try_from(OwnedHandle::from(pipe)).map_err(io::Error::from),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                thread::sleep(CONNECT_STEP);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Reads a pipe in nonblocking mode, where 0 bytes means that nothing has arrived yet, until the deadline.
struct ReadBefore<'a> {
    client: &'a Client,
    deadline: Instant,
}

impl Read for ReadBefore<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut client = self.client;
        loop {
            match client.read(buf) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no complete request in time",
                ));
            }
            thread::sleep(REQUEST_STEP);
        }
    }
}

/// Service side: reads one request, giving up after `time`. The stream is back in blocking mode when this succeeds.
pub fn read_request(client: &Client, time: Duration) -> io::Result<Request> {
    client.set_nonblocking(true)?;
    let request = decode(BufReader::new(ReadBefore {
        client,
        deadline: Instant::now() + time,
    }));
    client.set_nonblocking(false)?;
    request
}

/// Service side: writes the one reply and does not wait for it to be read. A flush would hold the thread for as long
/// as the client likes; unflushed, the reply stays in the pipe's buffer and can still be read after this end closes.
pub fn write_reply(client: &Client, response: &Response) -> io::Result<()> {
    let line = encode(response)?;
    let mut writer = client;
    writer.write_all(&line)?;
    // Otherwise dropping the stream flushes it on a thread of the pipe crate, which waits just as long.
    client.assume_flushed();
    Ok(())
}

/// CLI side: sends one request to the installed service and returns its reply.
pub fn request(request: &Request) -> Result<Response, Error> {
    // Before connecting, so a request that is too long is not reported as an unreachable service.
    let line = encode(request)?;
    let not_running = "the vvault service is not running; install vvault with the MSI installer";
    let service_pid = service::service_pid()?
        .ok_or_else(|| Error::new(ErrorKind::ServiceUnavailable, not_running))?;
    let unreachable = |e: io::Error| {
        Error::new(
            ErrorKind::ServiceUnavailable,
            format!("cannot reach the vvault service: {e}"),
        )
    };
    let stream = connect(PIPE).map_err(unreachable)?;
    let server_pid = stream.server_process_id()?;
    if server_pid != service_pid {
        return Err(Error::new(
            ErrorKind::ServiceUnavailable,
            format!(
                "{PIPE} is served by pid {server_pid}, not the vvault service (pid {service_pid}); nothing sent"
            ),
        ));
    }
    let sent = (&stream).write_all(&line).and_then(|()| stream.flush());
    sent.map_err(unreachable)?;
    let reply = decode(BufReader::new(&stream)).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData {
            Error::from(e)
        } else {
            unreachable(e)
        }
    })?;
    Ok(reply)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use interprocess::os::windows::named_pipe::{PipeListener, PipeListenerOptions};

    const APP_DIR: &str = r"C:\Users\test\AppData\Roaming\vvault";
    const GROUP_SID: &str = "S-1-5-21-1-2-3-1001";
    const USER_SID: &str = "S-1-5-21-1-2-3-1002";

    /// The testing user's SID from `whoami /user /fo csv /nh`: `"host\user","S-1-5-21-..."`.
    pub fn current_user_sid() -> Result<String, String> {
        let out = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("whoami /user failed".to_owned());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let sid = text
            .trim()
            .rsplit(',')
            .next()
            .unwrap_or_default()
            .trim_matches('"');
        validate_sid(sid)?;
        Ok(sid.to_owned())
    }

    fn on(name: &str, password: &str) -> Request {
        on_at(name, PathBuf::from(APP_DIR), password)
    }

    fn on_at(name: &str, app_dir: PathBuf, password: &str) -> Request {
        Request::On {
            name: name.into(),
            app_dir,
            password: Zeroizing::new(password.into()),
        }
    }

    fn round_trip<T: Serialize + DeserializeOwned>(message: &T) -> T {
        decode(&encode(message).unwrap()[..]).unwrap()
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            on("spike04", "dummy \"quoted\" pässword"),
            Request::Off { name: "a".into() },
            Request::Status,
        ] {
            assert_eq!(round_trip(&request), request);
        }
    }

    #[test]
    fn responses_round_trip() {
        let status = Response::Status(vec![
            OnVault {
                name: "a".into(),
                free_bytes: Some(1 << 20),
            },
            OnVault {
                name: "b".into(),
                free_bytes: None,
            },
        ]);
        for response in [
            Response::Done("a is on".into()),
            Response::Failed {
                kind: ErrorKind::WrongPassword,
                message: "no".into(),
            },
            status,
        ] {
            assert_eq!(round_trip(&response), response);
        }
    }

    #[test]
    fn wire_format_is_one_tagged_json_line() {
        let line = encode(&Request::Off { name: "a".into() }).unwrap();
        assert_eq!(&line[..], b"{\"op\":\"off\",\"name\":\"a\"}\n");
        let line = encode(&on("a", "dummy")).unwrap();
        let line = std::str::from_utf8(&line).unwrap();
        assert!(
            line.starts_with("{\"op\":\"on\",\"name\":\"a\",\"app_dir\":"),
            "{line}"
        );
        assert!(line.ends_with(",\"password\":\"dummy\"}\n"), "{line}");
    }

    #[test]
    fn rejects_malformed_requests() {
        for line in [
            &b"{\"op\":\"format\",\"name\":\"a\"}\n"[..],
            b"{\"op\":\"off\",\"name\":\"a\",\"extra\":1}\n",
            b"{\"op\":\"on\",\"name\":\"a\"}\n",
            b"{\"op\":\"off\",\"name\":\"a\"}",
            b"",
            b"not json\n",
        ] {
            let err = decode::<Request>(line).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
        }
    }

    #[test]
    fn parse_errors_do_not_quote_the_input() {
        let err = decode::<Request>(
            &b"{\"op\":\"on\",\"name\":\"a\",\"password\":7,\"x\":\"secret\"}\n"[..],
        )
        .unwrap_err();
        assert!(
            !err.to_string().contains("secret") && !err.to_string().contains('7'),
            "{err}"
        );
    }

    #[test]
    fn rejects_oversized_messages() {
        let mut line = vec![b'x'; MAX_MESSAGE + 10];
        line.push(b'\n');
        assert!(
            decode::<Request>(&line[..])
                .unwrap_err()
                .to_string()
                .contains("too long")
        );
        let huge = on("a", &"p".repeat(MAX_MESSAGE));
        assert!(encode(&huge).is_err());
    }

    #[test]
    fn validates_names_and_passwords() {
        assert!(on("spike04", "dummy").validate().is_ok());
        assert!(Request::Status.validate().is_ok());
        assert!(on("Bad Name", "dummy").validate().is_err());
        assert!(on("../x", "dummy").validate().is_err());
        assert!(on("a", "").validate().is_err());
        assert!(
            Request::Off {
                name: String::new()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_long_password_is_valid_and_survives_the_wire() {
        let request = on("a", &"p".repeat(2000));
        assert!(request.validate().is_ok());
        assert_eq!(round_trip(&request), request);
    }

    /// JSON escapes a control character to six bytes, the most any byte of a password can take.
    #[test]
    fn the_longest_new_password_fits_a_message() {
        let app_dir = PathBuf::from(format!(r"C:\{}", "a".repeat(297)));
        let request = on_at("a", app_dir, &"\u{1}".repeat(8192));
        assert!(request.validate().is_ok());
        assert_eq!(round_trip(&request), request);
    }

    #[test]
    fn rejects_a_relative_app_dir() {
        for app_dir in [
            "",
            r"AppData\Roaming\vvault",
            r"\Users\test\AppData\Roaming\vvault",
            "appdata/vvault",
        ] {
            let request = on_at("a", PathBuf::from(app_dir), "dummy");
            let why = request.validate().unwrap_err();
            assert!(why.contains("absolute"), "{app_dir:?}: {why}");
        }
    }

    #[test]
    fn debug_redacts_the_password() {
        let shown = format!("{:?}", on("a", "hunter2"));
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("AppData"), "{shown}");
    }

    fn listen(
        case: &str,
        sddl: &str,
    ) -> (String, PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>) {
        let path = format!(r"\\.\pipe\vvault-test-{case}-{}", std::process::id());
        let listener = PipeListenerOptions::new()
            .path(path.as_str())
            .security_descriptor(Some(security(sddl).unwrap()))
            .output_buffer_size_hint(REPLY_BUFFER)
            .create_duplex::<pipe_mode::Bytes>()
            .unwrap();
        (path, listener)
    }

    /// The test user serves the pipe as well, and accepting creates the next instance, which a member may not.
    fn and_serve(sddl: &str) -> String {
        format!("{sddl}(A;;GA;;;{})", current_user_sid().unwrap())
    }

    /// The client's and the service's end of a pipe over which the client has sent `request`, already read.
    pub fn connected_client(case: &str, request: &Request) -> (Client, Client) {
        let (path, listener) = listen(case, &and_serve("D:P"));
        let accepting = thread::spawn(move || listener.accept().unwrap());
        let client_end = connect(&path).unwrap();
        (&client_end).write_all(&encode(request).unwrap()).unwrap();
        let server_end = accepting.join().unwrap();
        assert_eq!(read_request(&server_end, REQUEST_TIME).unwrap(), *request);
        (client_end, server_end)
    }

    /// Windows accepts the DACL and a client of the allowed group gets through it.
    #[test]
    fn pipe_with_the_group_dacl_carries_a_request() {
        let sid = current_user_sid().unwrap();
        carries_a_request("group", &pipe_sddl(&sid, None).unwrap());
    }

    /// The installing user gets through without being in the group.
    #[test]
    fn pipe_with_the_user_dacl_carries_a_request() {
        let sid = current_user_sid().unwrap();
        carries_a_request("user", &pipe_sddl(GROUP_SID, Some(&sid)).unwrap());
    }

    /// The test user is a plain member here: the first instance needs no right, every further one does.
    #[test]
    fn k_pipe_a_member_cannot_create_an_instance() {
        let sddl = pipe_sddl(&current_user_sid().unwrap(), None).unwrap();
        let (path, listener) = listen("instance", &sddl);
        let generic_write = Client::connect_by_path(path.as_str()).unwrap_err();
        assert_eq!(generic_write.kind(), io::ErrorKind::PermissionDenied);
        // The member's own client gets in; accepting it then has to create the next instance.
        let _client = connect(&path).unwrap();
        let second = listener.accept().unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn k_pipe_a_silent_client_is_dropped_at_the_deadline() {
        const TIME: Duration = Duration::from_millis(300);
        let (path, listener) = listen("silent", &and_serve("D:P"));
        let accepting = thread::spawn(move || listener.accept().unwrap());
        let client = connect(&path).unwrap();
        let server_end = accepting.join().unwrap();
        // Half a request does not extend the time either.
        (&client).write_all(b"{\"op\":").unwrap();
        let started = Instant::now();
        let error = read_request(&server_end, TIME).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= TIME && started.elapsed() < REQUEST_TIME);
    }

    /// The reply waits in the pipe for the client, so one that never reads holds no thread of the service.
    #[test]
    fn k_pipe_a_client_that_never_reads_does_not_hold_the_service() {
        // About the largest reply there is, so it has to fit the pipe's buffer.
        let reply = || Response::Done("a".repeat(MAX_MESSAGE - 64));
        let (client, server) = connected_client("unread", &Request::Status);
        let (done, sent) = std::sync::mpsc::channel();
        thread::spawn(move || {
            write_reply(&server, &reply()).unwrap();
            drop(server);
            done.send(()).unwrap();
        });
        // A reply that waits for the client never gets here, so the time only has to cover a busy machine.
        sent.recv_timeout(Duration::from_secs(30))
            .expect("the reply waited for the client to read it");
        assert_eq!(
            decode::<Response>(BufReader::new(&client)).unwrap(),
            reply()
        );
    }

    /// More than the pipe takes in one go: the client's write ends only as the service reads.
    #[test]
    fn pipe_carries_the_longest_new_password() {
        let (path, listener) = listen("long", &and_serve("D:P"));
        let server = thread::spawn(move || {
            let stream = listener.accept().unwrap();
            read_request(&stream, REQUEST_TIME).unwrap()
        });
        let client = connect(&path).unwrap();
        let request = on("a", &"\u{1}".repeat(8192));
        (&client).write_all(&encode(&request).unwrap()).unwrap();
        assert_eq!(server.join().unwrap(), request);
    }

    fn carries_a_request(case: &str, sddl: &str) {
        let (path, listener) = listen(case, &and_serve(sddl));
        let server = std::thread::spawn(move || {
            let stream = listener.accept().unwrap();
            let request = read_request(&stream, REQUEST_TIME).unwrap();
            (&stream)
                .write_all(&encode(&Response::Done(format!("{request:?}"))).unwrap())
                .unwrap();
            stream.flush().unwrap();
        });
        let client = connect(&path).unwrap();
        (&client)
            .write_all(&encode(&on("a", "dummy")).unwrap())
            .unwrap();
        client.flush().unwrap();
        let reply: Response = decode(BufReader::new(&client)).unwrap();
        server.join().unwrap();
        assert_eq!(
            reply,
            Response::Done(format!(
                "On {{ name: \"a\", app_dir: {:?}, password: <redacted> }}",
                PathBuf::from(APP_DIR)
            ))
        );
    }

    /// Windows parses the SDDL into a real descriptor; serializing its DACL back proves what Windows accepted.
    #[test]
    fn pipe_descriptor_round_trips_to_protected_system_and_group_only() {
        use interprocess::os::windows::security_descriptor::AsSecurityDescriptorExt;
        const DACL_SECURITY_INFORMATION: u32 = 0x4;
        let sddl = pipe_security(GROUP_SID, None)
            .unwrap()
            .serialize(DACL_SECURITY_INFORMATION, |s| s.to_string_lossy())
            .unwrap();
        assert_eq!(
            sddl,
            format!("D:P(A;;GA;;;SY)(A;;{MEMBER_ACCESS};;;{GROUP_SID})"),
            "unexpected canonical DACL: {sddl}"
        );
    }

    #[test]
    fn sddl_admits_only_system_and_the_group() {
        assert_eq!(
            pipe_sddl(GROUP_SID, None).unwrap(),
            format!("D:P(A;;GA;;;SY)(A;;0x12018b;;;{GROUP_SID})")
        );
        assert!(
            pipe_sddl("S-1-5-21)(A;;GA;;;WD", None)
                .unwrap_err()
                .contains("not a SID")
        );
    }

    #[test]
    fn sddl_gives_the_installing_user_the_rights_of_the_group() {
        assert_eq!(
            pipe_sddl(GROUP_SID, Some(USER_SID)).unwrap(),
            format!("D:P(A;;GA;;;SY)(A;;0x12018b;;;{GROUP_SID})(A;;0x12018b;;;{USER_SID})")
        );
        let entra = "S-1-12-1-1-2-3-4";
        assert!(
            pipe_sddl(GROUP_SID, Some(entra))
                .unwrap()
                .ends_with(&format!("(A;;0x12018b;;;{entra})"))
        );
    }

    /// Everyone, Authenticated Users, SYSTEM and BUILTIN\Users parse as SIDs but are not one user.
    #[test]
    fn sddl_rejects_a_user_sid_that_is_not_one_account() {
        for sid in [
            "",
            "S-1-5-21-1)(A;;GA;;;WD",
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-18",
            "S-1-5-32-545",
        ] {
            assert!(
                pipe_sddl(GROUP_SID, Some(sid)).is_err(),
                "{sid:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_sids_that_could_inject_sddl() {
        for sid in [
            "",
            "S-1-",
            "S-1-5-21)(A;;GA;;;WD",
            "S-1-5-x",
            "WD",
            "S-2-5-21",
            "S-1-5--1",
            &format!("S-1-{}", "1-".repeat(16) + "1"),
        ] {
            assert!(validate_sid(sid).is_err(), "{sid:?} should be rejected");
        }
        assert!(validate_sid("S-1-5-18").is_ok());
    }
}
