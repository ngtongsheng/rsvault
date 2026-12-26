//! Which macOS vaults can be turned on with. The way in depends on how the system mounts disks, and was proven on one.

use super::commands::{SW_VERS, run};
use crate::Error;

const OLDEST: u32 = 27;

pub fn check() -> Result<(), Error> {
    let version = run(SW_VERS, &["-productVersion"])?;
    if is_supported(version.trim()) {
        return Ok(());
    }
    Err(Error::other(format!(
        "turning a vault on needs macOS {OLDEST} or later; this is macOS {}",
        version.trim()
    )))
}

fn is_supported(version: &str) -> bool {
    version
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .is_some_and(|major| major >= OLDEST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_older_or_cannot_be_read() {
        assert!(is_supported("27.0"));
        assert!(is_supported("28"));
        for version in ["26.9.1", "15.4", "", "x"] {
            assert!(!is_supported(version), "{version:?}");
        }
    }
}
