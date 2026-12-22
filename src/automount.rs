//! Temporarily disables Windows auto-mounting new volumes around iSCSI attach, so a raw vault disk never gets a
//! drive letter and the shell's "format the disk" prompt before rsvault formats it itself.

use std::io;
use std::os::windows::process::CommandExt;
use std::process::Command;

const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\mountmgr";
const VALUE: &str = "NoAutoMount";
const NO_WINDOW: u32 = 0x0800_0000;

pub struct AutomountGuard {
    previous: Option<u32>,
}

impl AutomountGuard {
    pub fn disable() -> io::Result<Self> {
        let previous = read_value()?;
        if previous != Some(1) {
            write_value(1)?;
        }
        Ok(Self { previous })
    }
}

impl Drop for AutomountGuard {
    fn drop(&mut self) {
        match self.previous {
            Some(value) => {
                let _ = write_value(value);
            }
            None => {
                let _ = reg(&["delete", KEY, "/v", VALUE, "/f"]);
            }
        }
    }
}

fn reg(args: &[&str]) -> io::Result<std::process::Output> {
    Command::new("reg.exe")
        .args(args)
        .creation_flags(NO_WINDOW)
        .output()
}

fn parse_value(text: &str) -> Option<u32> {
    for line in text.lines() {
        if line.contains(VALUE) {
            for token in line.split_whitespace() {
                if let Some(digits) = token
                    .strip_prefix("0x")
                    .or_else(|| token.strip_prefix("0X"))
                    && let Ok(value) = u32::from_str_radix(digits, 16)
                {
                    return Some(value);
                }
            }
        }
    }
    None
}

fn read_value() -> io::Result<Option<u32>> {
    let output = reg(&["query", KEY, "/v", VALUE])?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(parse_value(&String::from_utf8_lossy(&output.stdout)))
}

fn write_value(value: u32) -> io::Result<()> {
    let value = value.to_string();
    let output = reg(&[
        "add",
        KEY,
        "/v",
        VALUE,
        "/t",
        "REG_DWORD",
        "/d",
        &value,
        "/f",
    ])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "cannot set mountmgr {VALUE} to {value}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_value_from_reg_query_output() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\mountmgr\r\n    NoAutoMount    REG_DWORD    0x0\r\n";
        assert_eq!(parse_value(text), Some(0));
        assert_eq!(parse_value("NoAutoMount    REG_DWORD    0x1"), Some(1));
        assert_eq!(parse_value("other    REG_DWORD    0x1"), None);
    }
}
