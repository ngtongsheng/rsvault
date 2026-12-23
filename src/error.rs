//! Errors of the vault operations: a kind that front ends and the service protocol can act on, and a message.

use std::fmt;
use std::io;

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

impl From<crate::vault::VaultError> for Error {
    fn from(e: crate::vault::VaultError) -> Self {
        let kind = match &e {
            crate::vault::VaultError::WrongPasswordOrTampered => ErrorKind::WrongPassword,
            crate::vault::VaultError::Io(io_error)
                if io_error.kind() == io::ErrorKind::AlreadyExists =>
            {
                ErrorKind::Conflict
            }
            _ => ErrorKind::Other,
        };
        Self::new(kind, e.to_string())
    }
}
