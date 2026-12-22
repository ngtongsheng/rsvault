//! Output contract for the CLI: error kinds and exit codes, JSON shapes, and human text.
//!
//! Success prints one JSON object on stdout or today's human text; errors print to stderr with the
//! exit code for their kind.

use std::fmt;
use std::io;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Other,
    Usage,
    NotFound,
    WrongPassword,
    ServiceUnavailable,
    Conflict,
    InputNeeded,
}

impl ErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::Usage => "usage",
            Self::NotFound => "not_found",
            Self::WrongPassword => "wrong_password",
            Self::ServiceUnavailable => "service_unavailable",
            Self::Conflict => "conflict",
            Self::InputNeeded => "input_needed",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Other => 1,
            Self::Usage => 2,
            Self::NotFound => 3,
            Self::WrongPassword => 4,
            Self::ServiceUnavailable => 5,
            Self::Conflict => 6,
            Self::InputNeeded => 7,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Other, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        let kind = match e.kind() {
            io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
            _ => ErrorKind::Other,
        };
        Self::new(kind, e.to_string())
    }
}

impl From<crate::registry::RegistryError> for Error {
    fn from(e: crate::registry::RegistryError) -> Self {
        let kind = match &e {
            crate::registry::RegistryError::NotFound(_) => ErrorKind::NotFound,
            crate::registry::RegistryError::Conflict(_) => ErrorKind::Conflict,
            _ => ErrorKind::Other,
        };
        Self::new(kind, e.to_string())
    }
}

impl From<rsvault::vault::VaultError> for Error {
    fn from(e: rsvault::vault::VaultError) -> Self {
        let kind = match &e {
            rsvault::vault::VaultError::WrongPasswordOrTampered => ErrorKind::WrongPassword,
            rsvault::vault::VaultError::Io(io_error)
                if io_error.kind() == io::ErrorKind::AlreadyExists =>
            {
                ErrorKind::Conflict
            }
            _ => ErrorKind::Other,
        };
        Self::new(kind, e.to_string())
    }
}

#[derive(Serialize)]
struct Success<'a, T: Serialize> {
    ok: bool,
    command: &'a str,
    #[serde(flatten)]
    fields: T,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    ok: bool,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

pub fn error_json(error: &Error) -> String {
    let envelope = ErrorEnvelope {
        ok: false,
        error: ErrorBody {
            code: error.kind.code(),
            message: &error.message,
        },
    };
    serde_json::to_string(&envelope).expect("serialising strings cannot fail")
}

#[derive(Serialize)]
pub struct CreateResult {
    pub name: String,
    pub file: String,
    pub mount: String,
    pub drive: Option<char>,
    pub size_bytes: u64,
}

#[derive(Serialize)]
pub struct OnResult {
    pub name: String,
    pub path: String,
    #[serde(skip)]
    pub message: String,
}

#[derive(Serialize)]
pub struct OffResult {
    pub name: String,
    #[serde(skip)]
    pub message: String,
}

#[derive(Serialize)]
pub struct DeleteResult {
    pub name: String,
    #[serde(skip)]
    pub off_message: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultState {
    On,
    Off,
    Unknown,
}

#[derive(Serialize)]
pub struct VaultSummary {
    pub name: String,
    pub state: VaultState,
    pub free_bytes: Option<u64>,
    pub file: String,
    pub file_missing: bool,
    pub mount: String,
}

#[derive(Serialize)]
pub struct StatusResult {
    pub vaults: Vec<VaultSummary>,
    #[serde(skip)]
    pub human: String,
}

pub enum Outcome {
    Create(CreateResult),
    On(OnResult),
    Off(OffResult),
    Delete(DeleteResult),
    Status(StatusResult),
}

impl Outcome {
    pub fn command(&self) -> &'static str {
        match self {
            Self::Create(_) => "create",
            Self::On(_) => "on",
            Self::Off(_) => "off",
            Self::Delete(_) => "delete",
            Self::Status(_) => "status",
        }
    }

    pub fn json(&self) -> String {
        match self {
            Self::Create(result) => success_json(self.command(), result),
            Self::On(result) => success_json(self.command(), result),
            Self::Off(result) => success_json(self.command(), result),
            Self::Delete(result) => success_json(self.command(), result),
            Self::Status(result) => success_json(self.command(), result),
        }
    }

    pub fn human(&self) -> String {
        match self {
            Self::Create(result) => format!(
                "created {}: {} ({} MiB), mount folder {}\n",
                result.name,
                result.file,
                result.size_bytes >> 20,
                result.mount
            ),
            Self::On(result) => format!("{}\n", result.message),
            Self::Off(result) => format!("{}\n", result.message),
            Self::Delete(result) => {
                let mut text = String::new();
                if let Some(message) = &result.off_message {
                    text.push_str(message);
                    text.push('\n');
                }
                text.push_str(&format!("deleted {}\n", result.name));
                text
            }
            Self::Status(result) => result.human.clone(),
        }
    }
}

fn success_json<T: Serialize>(command: &str, fields: &T) -> String {
    let envelope = Success {
        ok: true,
        command,
        fields,
    };
    serde_json::to_string(&envelope).expect("result serialisation cannot fail")
}

/// Prints one outcome as JSON or human text on stdout.
pub fn print(outcome: &Outcome, json: bool) -> Result<(), Error> {
    use std::io::Write;

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if json {
        writeln!(out, "{}", outcome.json())?;
    } else {
        write!(out, "{}", outcome.human())?;
    }
    Ok(())
}

/// Prints an error to stderr and returns its exit code.
pub fn report_error(error: &Error, json: bool) -> ExitCode {
    if json {
        eprintln!("{}", error_json(error));
    } else {
        eprintln!("error: {}", error.message);
    }
    ExitCode::from(error.kind.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_maps_to_its_code_and_exit_code() {
        let cases = [
            (ErrorKind::Other, "other", 1),
            (ErrorKind::Usage, "usage", 2),
            (ErrorKind::NotFound, "not_found", 3),
            (ErrorKind::WrongPassword, "wrong_password", 4),
            (ErrorKind::ServiceUnavailable, "service_unavailable", 5),
            (ErrorKind::Conflict, "conflict", 6),
            (ErrorKind::InputNeeded, "input_needed", 7),
        ];
        for (kind, code, exit) in cases {
            assert_eq!(kind.code(), code);
            assert_eq!(kind.exit_code(), exit);
            let error = Error::new(kind, "boom");
            let doc: serde_json::Value =
                serde_json::from_str(&error_json(&error)).expect("valid JSON");
            assert_eq!(
                doc,
                serde_json::json!({"ok": false, "error": {"code": code, "message": "boom"}})
            );
        }
    }

    #[test]
    fn empty_status_json_matches_the_contract() {
        let outcome = Outcome::Status(StatusResult {
            vaults: Vec::new(),
            human: String::new(),
        });
        assert_eq!(
            outcome.json(),
            r#"{"ok":true,"command":"status","vaults":[]}"#
        );
    }

    #[test]
    fn on_json_omits_the_human_message() {
        let outcome = Outcome::On(OnResult {
            name: "a".into(),
            path: r"C:\Temp\a\".into(),
            message: "a is on at C:\\Temp\\a\\".into(),
        });
        let doc: serde_json::Value = serde_json::from_str(&outcome.json()).expect("valid JSON");
        assert_eq!(
            doc,
            serde_json::json!({"ok": true, "command": "on", "name": "a", "path": r"C:\Temp\a\"})
        );
    }
}
