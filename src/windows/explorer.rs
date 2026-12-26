//! Opens and best-effort closes Explorer windows for a vault mount path.

use std::io;
use std::path::Path;
use std::process::Command;

use crate::windows::hidden_process;

pub fn open(path: &Path) -> io::Result<()> {
    Command::new(hidden_process::system_program(hidden_process::EXPLORER)?)
        .arg(path)
        .spawn()
        .map(|_| ())
}

const CLOSE_SCRIPT: &str = r#"$p=[IO.Path]::GetFullPath($env:VVAULT_CLOSE_PATH).TrimEnd('\'); $sh=New-Object -ComObject Shell.Application; foreach($w in @($sh.Windows())){ try { $loc=$w.Document.Folder.Self.Path; if($loc -and ([IO.Path]::GetFullPath($loc).TrimEnd('\') -ieq $p)){ $w.Quit() } } catch {} }"#;

/// Asks Explorer's shell to close windows showing `path`. Failures are ignored: closing is a convenience.
pub fn close(path: &Path) {
    let Ok(mut powershell) = hidden_process::command(hidden_process::POWERSHELL) else {
        return;
    };
    let _ = powershell
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            CLOSE_SCRIPT,
        ])
        .env("VVAULT_CLOSE_PATH", path)
        .output();
}
