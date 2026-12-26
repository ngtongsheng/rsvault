//! Output contract for the CLI: JSON shapes and human text. Error kinds and exit codes are in the library.
//!
//! Success prints one JSON object on stdout or today's human text; errors print to stderr with the
//! exit code for their kind.

use std::io;
use std::process::ExitCode;

use serde::Serialize;
use vvault::Error;
use vvault::ops::{AddResult, CreateResult, DeleteResult, OffResult, OnResult};
use vvault::vault::VaultKind;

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
    pub kind: Option<VaultKind>,
}

#[derive(Serialize)]
pub struct StatusResult {
    pub vaults: Vec<VaultSummary>,
    #[serde(skip)]
    pub human: String,
}

pub enum Outcome {
    Create(CreateResult),
    Add(AddResult),
    On(OnResult),
    Off(OffResult),
    Delete(DeleteResult),
    Status(StatusResult),
}

impl Outcome {
    pub fn command(&self) -> &'static str {
        match self {
            Self::Create(_) => "create",
            Self::Add(_) => "add",
            Self::On(_) => "on",
            Self::Off(_) => "off",
            Self::Delete(_) => "delete",
            Self::Status(_) => "status",
        }
    }

    pub fn json(&self) -> String {
        match self {
            Self::Create(result) => success_json(self.command(), result),
            Self::Add(result) => success_json(self.command(), result),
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
            Self::Add(result) => format!(
                "added {}: {} ({} MiB), mount folder {}\n",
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
    use vvault::ErrorKind;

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
            warning: None,
        });
        let doc: serde_json::Value = serde_json::from_str(&outcome.json()).expect("valid JSON");
        assert_eq!(
            doc,
            serde_json::json!({"ok": true, "command": "on", "name": "a", "path": r"C:\Temp\a\"})
        );
    }
}
