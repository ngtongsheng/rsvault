//! Command line: clap derive types and argument parsers.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

const MIN_SIZE: u64 = 8 << 20;

#[derive(Parser)]
#[command(
    name = "rsvault",
    version,
    about = "Password-locked vault files for Windows",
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
    /// --password-stdin; the folder defaults to %USERPROFILE%\rsvault.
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
        /// Show the vault as this drive letter instead of the folder.
        #[arg(long, value_parser = parse_drive)]
        drive: Option<char>,
        /// Skip filling the vault with random-looking data: faster, but unused space shows as zeros.
        #[arg(long)]
        quick: bool,
        /// Read the password as one line from stdin; allowed on a TTY too, and skips the repeat prompt.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Unlock a vault and show it in Explorer (asks the rsvault service; no UAC prompt). Non-interactive
    /// (--json or no TTY) needs <name> and --password-stdin and does not open Explorer.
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
    /// Turn off a vault, verify its password, and delete its file, folder and registry entry.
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
        /// The user who installed rsvault, admitted besides the group.
        #[arg(long)]
        user_sid: Option<String>,
    },
}

/// Parses `64M`, `1G`, `512K` or plain bytes; the result is whole 512-byte sectors and at least 8 MiB.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let upper = text.trim().to_ascii_uppercase();
    let not_a_size = || format!("{text:?} is not a size like 64M or 1G");
    let (digits, shift) = match upper.char_indices().last() {
        Some((i, unit)) if unit.is_ascii_alphabetic() => {
            let shift = match unit {
                'K' => 10,
                'M' => 20,
                'G' => 30,
                'T' => 40,
                _ => return Err(not_a_size()),
            };
            (&upper[..i], shift)
        }
        _ => (upper.as_str(), 0),
    };
    let size = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1u64 << shift))
        .ok_or_else(not_a_size)?;
    if size < MIN_SIZE || size % 512 != 0 {
        return Err(format!(
            "size must be a multiple of 512 bytes and at least {} MiB",
            MIN_SIZE >> 20
        ));
    }
    Ok(size)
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
    fn parses_sizes() {
        assert_eq!(parse_size("64M"), Ok(64 << 20));
        assert_eq!(parse_size("1g"), Ok(1 << 30));
        assert_eq!(parse_size("8192K"), Ok(8 << 20));
        assert_eq!(parse_size("2T"), Ok(2 << 40));
        assert_eq!(parse_size("16777216"), Ok(16 << 20));
    }

    #[test]
    fn rejects_bad_sizes() {
        for text in ["", "M", "1.5G", "-1G", "4M", "8388609", "99999999999T"] {
            assert!(parse_size(text).is_err(), "{text:?} should be rejected");
        }
    }

    #[test]
    fn parses_drive_letters() {
        assert_eq!(parse_drive("r"), Ok('R'));
        assert_eq!(parse_drive("R:"), Ok('R'));
        assert_eq!(parse_drive("R:\\"), Ok('R'));
        assert!(parse_drive("RS").is_err());
        assert!(parse_drive("1").is_err());
    }
}
