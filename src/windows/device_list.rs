//! The access list on the volume device of a shared vault. exFAT has none of its own, so this is what keeps other
//! accounts out, where Windows checks it for paths too (see `closed_volume`).

use std::io;
use std::path::Path;

use crate::windows::hidden_process;
use crate::windows::ipc::validate_sid;
use crate::windows::volume_acl::{ADMINISTRATORS, SYSTEM, parse_dacl, sid_of};

const FULL_ACCESS: u32 = 0x001f_01ff;
/// Read, write, execute and delete, but not change the list.
const MODIFY: u32 = 0x0013_01bf;
pub const DELETE: u32 = 0x0001_0000;
/// The list and nothing inherited, in the self-relative form.
const DESCRIPTOR_FLAGS: u16 = 0x9004;
const HEADER: usize = 20;

/// Who gets in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// SYSTEM, Administrators and the owner.
    Closed,
    /// The same, but SYSTEM and Administrators may not delete. So this service is refused if it asks for that, which shows
    /// whether Windows checks the list for paths. Without any access Windows could not take the disk offline again.
    NoDelete,
}

fn sid_bytes(sid: &str) -> io::Result<Vec<u8>> {
    let bad = || io::Error::other(format!("not an account: {sid}"));
    validate_sid(sid).map_err(io::Error::other)?;
    let mut parts = sid.strip_prefix("S-1-").ok_or_else(bad)?.split('-');
    let authority: u32 = parts
        .next()
        .and_then(|part| part.parse().ok())
        .ok_or_else(bad)?;
    let subs = parts
        .map(|part| part.parse::<u32>().map_err(|_| bad()))
        .collect::<io::Result<Vec<_>>>()?;
    let count = u8::try_from(subs.len()).map_err(|_| bad())?;
    let mut bytes = vec![1, count, 0, 0];
    bytes.extend(authority.to_be_bytes());
    bytes.extend(subs.iter().flat_map(|sub| sub.to_le_bytes()));
    Ok(bytes)
}

fn size(bytes: usize) -> io::Result<u16> {
    u16::try_from(bytes).map_err(io::Error::other)
}

/// The security descriptor for `owner` (a SID) as `reg.exe` takes binary data. Administrators own the device, as always.
pub fn descriptor(access: Access, owner: &str) -> io::Result<String> {
    let full = match access {
        Access::Closed => FULL_ACCESS,
        Access::NoDelete => FULL_ACCESS & !DELETE,
    };
    let entries = [(SYSTEM, full), (ADMINISTRATORS, full), (owner, MODIFY)];
    let mut list = Vec::new();
    for (sid, rights) in entries {
        let sid = sid_bytes(sid)?;
        list.extend([0, 0]);
        list.extend(size(8 + sid.len())?.to_le_bytes());
        list.extend(rights.to_le_bytes());
        list.extend(sid);
    }
    let (owner, group) = (sid_bytes(ADMINISTRATORS)?, sid_bytes(SYSTEM)?);
    let list_at = HEADER;
    let owner_at = list_at + 8 + list.len();
    let group_at = owner_at + owner.len();

    let mut bytes = vec![1, 0];
    bytes.extend(DESCRIPTOR_FLAGS.to_le_bytes());
    for at in [owner_at, group_at, 0, list_at] {
        bytes.extend(u32::from(size(at)?).to_le_bytes());
    }
    bytes.extend([2, 0]);
    bytes.extend(size(8 + list.len())?.to_le_bytes());
    bytes.extend(size(entries.len())?.to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(list);
    bytes.extend(owner);
    bytes.extend(group);
    Ok(bytes.iter().map(|byte| format!("{byte:02X}")).collect())
}

/// Whether `sddl` is exactly the list of [`Access::Closed`].
pub fn is_closed(sddl: &str, owner: &str) -> bool {
    let Some(("P", entries)) = parse_dacl(sddl) else {
        return false;
    };
    let wanted = [(SYSTEM, "FA"), (ADMINISTRATORS, "FA"), (owner, "0x1301bf")];
    sddl.starts_with("O:BAG:SYD:")
        && entries.len() == wanted.len()
        && entries.iter().zip(wanted).all(|(entry, (sid, rights))| {
            let fields: Vec<&str> = entry.split(';').collect();
            matches!(fields[..], ["A", "", has, "", "", who]
                if has == rights && sid_of(who, owner) == Some(sid))
        })
}

const READ_LIST: &str = r"
$ErrorActionPreference = 'Stop'
[IO.File]::GetAccessControl($env:VVAULT_DEVICE).Sddl
";

/// The list that Windows has on `device`, a volume path without a backslash at the end.
pub fn read(device: &Path) -> io::Result<String> {
    let out = hidden_process::command(hidden_process::POWERSHELL)?
        .args(["-NoProfile", "-NonInteractive", "-Command", READ_LIST])
        .env("VVAULT_DEVICE", device)
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(io::Error::other(format!(
            "cannot read who may open {}: {}",
            device.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const CLOSED: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)";

    /// Windows reads the bytes as the list that they are meant to be.
    #[test]
    fn windows_reads_the_descriptor_as_the_closed_list() {
        for (access, sddl) in [
            (Access::Closed, CLOSED),
            (
                Access::NoDelete,
                "O:BAG:SYD:P(A;;0x1e01ff;;;SY)(A;;0x1e01ff;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)",
            ),
        ] {
            let script = format!(
                "$b = [byte[]]('{}' -split '(..)' -ne '' | ForEach-Object {{ [Convert]::ToByte($_, 16) }}); \
                 (New-Object Security.AccessControl.RawSecurityDescriptor $b, 0).GetSddlForm('All')",
                descriptor(access, OWNER).unwrap()
            );
            let out =
                Command::new(hidden_process::system_program(hidden_process::POWERSHELL).unwrap())
                    .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                    .output()
                    .unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), sddl, "{out:?}");
        }
        descriptor(Access::Closed, "WD").unwrap_err();
    }

    #[test]
    fn only_the_exact_list_is_closed() {
        assert!(is_closed(CLOSED, OWNER));
        for open in [
            // What Windows puts on a volume by itself.
            "O:BAG:SYD:(A;;FX;;;WD)(A;;FX;;;RC)(A;;FA;;;SY)(A;;FA;;;BA)",
            "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            "O:BAG:SYD:P(A;;0x1e01ff;;;SY)(A;;0x1e01ff;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)",
            "O:BAG:SYD:P(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)",
            "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1002)",
            "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)",
            "O:BAG:SYD:P(A;OI;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)",
            "O:BAG:SYD:P(D;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)",
            "",
        ] {
            assert!(!is_closed(open, OWNER), "{open}");
        }
        assert!(!is_closed(&CLOSED.replace("O:BA", "O:WD"), OWNER));
        assert!(!is_closed(&CLOSED.replace("D:P", "D:"), OWNER));
        assert!(!is_closed(&format!("{CLOSED}(A;;FR;;;WD)"), OWNER));
    }

    /// The built-in Administrator reads back as an alias.
    #[test]
    fn the_builtin_administrator_can_be_the_owner() {
        let list = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;LA)";
        assert!(is_closed(list, "S-1-5-21-1-2-3-500"));
        assert!(!is_closed(list, OWNER));
    }
}
