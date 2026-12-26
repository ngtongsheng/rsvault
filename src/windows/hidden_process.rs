//! Windows' own helper programs: started by full path, so no folder a search would look in can supply another program,
//! and without a console window when the caller has none, such as `vvault-gui`.

use std::io;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const EXPLORER: &str = "explorer.exe";
pub const FSUTIL: &str = r"System32\fsutil.exe";
pub const ICACLS: &str = r"System32\icacls.exe";
pub const POWERSHELL: &str = r"System32\WindowsPowerShell\v1.0\powershell.exe";
pub const REG: &str = r"System32\reg.exe";

/// The full path of `program`, given relative to `%SystemRoot%`.
pub fn system_program(program: &str) -> io::Result<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot is not set"))?;
    Ok(PathBuf::from(root).join(program))
}

/// Runs `program`, given relative to `%SystemRoot%`, without a console window.
pub fn command(program: &str) -> io::Result<Command> {
    let mut command = Command::new(system_program(program)?);
    command.creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_05_helpers_are_absolute_paths_that_exist() {
        for program in [EXPLORER, FSUTIL, ICACLS, POWERSHELL, REG] {
            let path = system_program(program).unwrap();
            assert!(path.is_absolute(), "{}", path.display());
            assert!(path.is_file(), "{}", path.display());
            assert_eq!(command(program).unwrap().get_program(), path.as_os_str());
        }
    }
}
