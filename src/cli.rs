//! Command line: clap derive types and argument parsers.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vvault::ops::parse_size;

#[derive(Parser)]
#[command(
    name = "vvault",
    version,
    about = "Password-locked vault files for Windows and Mac",
    arg_required_else_help = true
)]
pub struct Cli {
    /// Machine-readable output: one JSON object on stdout, JSON errors on stderr; no prompts.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a vault file and register it. Non-interactive (--json or no TTY) needs <name>, --size and
    /// --password-stdin; the folder defaults to vvault in your home folder.
    Create {
        /// Vault name: a-z, 0-9 and inner '-'. Required without a TTY; prompts when omitted interactively.
        name: Option<String>,
        /// Usable size, e.g. 64M or 1G (binary units). Required without a TTY; interactive default 1G.
        #[arg(long, value_parser = parse_size)]
        size: Option<u64>,
        /// Vault file [default: <folder>\<name>.rsv, where <folder> is prompted interactively].
        #[arg(long)]
        path: Option<PathBuf>,
        /// Empty folder the vault appears in when on [default: <folder>\<name>].
        #[arg(long)]
        mount: Option<PathBuf>,
        /// Windows only: show the vault as this drive letter instead of the folder.
        #[arg(long, value_parser = parse_drive)]
        drive: Option<char>,
        /// Make a vault that opens on Windows and Mac, at least 32M. On a Mac every new vault does.
        #[arg(long)]
        shared: bool,
        /// Skip filling the vault with random-looking data: faster, but unused space shows as zeros.
        #[arg(long)]
        quick: bool,
        /// Read the password as one line from stdin; allowed on a TTY too, and skips the repeat prompt.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Add a vault file that is already there, such as one made on another computer, to the list. Asks no password.
    /// Non-interactive (--json or no TTY) needs <file>.
    Add {
        /// The vault file.
        file: Option<PathBuf>,
        /// Vault name [default: the file's name without .rsv].
        #[arg(long)]
        name: Option<String>,
    },
    /// Unlock a vault and show it in Explorer or Finder (on Windows this asks the vvault service; no UAC prompt).
    /// Non-interactive (--json or no TTY) needs <name> and --password-stdin and opens no window.
    On {
        /// Vault name; prompts with a numbered list when omitted interactively.
        name: Option<String>,
        /// Read the password as one line from stdin; allowed on a TTY too.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Unmount a vault and stop serving it; only the encrypted file stays. Non-interactive (--json or no
    /// TTY) needs <name>.
    Off {
        /// Vault name; prompts with a numbered list of on vaults when omitted interactively.
        name: Option<String>,
    },
    /// Verify a vault's password, turn it off if on, and delete its file, folder and registry entry.
    /// Non-interactive (--json or no TTY) needs <name>, --yes and --password-stdin.
    Delete {
        /// Vault name; prompts with a numbered list when omitted interactively.
        name: Option<String>,
        /// Confirm deletion without interactive input; required with --json or no TTY.
        #[arg(long)]
        yes: bool,
        /// Read the password as one line from stdin; allowed on a TTY too, required without one.
        #[arg(long)]
        password_stdin: bool,
    },
    /// List vaults in a table: name, state, free space, file and mount point.
    Status,
    /// Internal: the service process the SCM starts.
    #[command(hide = true)]
    Service {
        #[arg(long)]
        group_sid: String,
        /// The user who installed vvault, admitted besides the group.
        #[arg(long)]
        user_sid: Option<String>,
    },
    /// Internal: the process that serves one vault, started by `on`.
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    Serve,
}

pub fn parse_drive(text: &str) -> Result<char, String> {
    let letter = text.trim().trim_end_matches([':', '\\']);
    match letter.chars().collect::<Vec<_>>()[..] {
        [c] if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(format!("{text:?} is not a drive letter")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_drive_letters() {
        assert_eq!(parse_drive("r"), Ok('R'));
        assert_eq!(parse_drive("R:"), Ok('R'));
        assert_eq!(parse_drive("R:\\"), Ok('R'));
        assert!(parse_drive("RS").is_err());
        assert!(parse_drive("1").is_err());
    }
}
