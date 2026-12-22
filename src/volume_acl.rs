//! The vault volume's root DACL: SYSTEM, Administrators and the vault's owner, nothing else, inherited by
//! every file. A fresh NTFS format lets every local user read the root and everything under it, so the
//! service sets this, as SYSTEM through the volume GUID path, before the volume gets a path users can reach.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU32, Ordering};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// SDDL aliases for SIDs a volume root may hold.
const ALIASES: [(&str, &str); 12] = [
    ("SY", SYSTEM),
    ("BA", ADMINISTRATORS),
    ("AU", "S-1-5-11"),
    ("BU", "S-1-5-32-545"),
    ("CO", "S-1-3-0"),
    ("OW", "S-1-3-4"),
    ("WD", "S-1-1-0"),
    ("IU", "S-1-5-4"),
    ("AN", "S-1-5-7"),
    ("BG", "S-1-5-32-546"),
    ("PU", "S-1-5-32-547"),
    ("AC", "S-1-15-2-1"),
];

static SCRATCH: AtomicU32 = AtomicU32::new(0);

/// Gives `root` exactly the owner-only DACL, propagating to inherited ACEs of existing files, and checks the
/// result. Does nothing if the DACL is already right, so a full vault is not re-walked on every `on`.
/// `owner` must be a validated SID string.
pub fn restrict(root: &Path, owner: &str) -> io::Result<()> {
    let current = read_sddl(root)?;
    if is_owner_only(&current, owner) {
        return Ok(());
    }
    icacls(root, &restrict_args(owner, &foreign_sids(&current, owner)))?;
    let after = read_sddl(root)?;
    if is_owner_only(&after, owner) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{}: the root still grants others access after icacls: {after}",
            root.display()
        )))
    }
}

/// `/inheritance:r` drops inherited ACEs, `/grant:r` replaces the three grants, `/remove` drops every other
/// trustee's grant and deny ACEs.
fn restrict_args(owner: &str, foreign: &[String]) -> Vec<String> {
    let mut args = vec!["/inheritance:r".to_owned(), "/grant:r".to_owned()];
    args.extend([SYSTEM, ADMINISTRATORS, owner].map(|sid| format!("*{sid}:(OI)(CI)F")));
    if !foreign.is_empty() {
        args.push("/remove".to_owned());
        args.extend(foreign.iter().map(|sid| format!("*{sid}")));
    }
    args
}

fn icacls_exe() -> io::Result<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot is not set"))?;
    Ok(PathBuf::from(root).join(r"System32\icacls.exe"))
}

fn icacls(path: &Path, args: &[String]) -> io::Result<()> {
    let out = Command::new(icacls_exe()?).arg(path).args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "icacls {} {} failed ({:?}): {}",
            path.display(),
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim()
        )))
    }
}

/// The SDDL of `path`'s security descriptor, as `icacls /save` writes it. The scratch file lives next to the
/// executable, which for the service is the admin-only install folder.
fn read_sddl(path: &Path) -> io::Result<String> {
    let n = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let scratch =
        std::env::current_exe()?.with_file_name(format!("volume-acl-{}-{n}.tmp", process::id()));
    let saved = icacls(path, &["/save".to_owned(), scratch.display().to_string()])
        .and_then(|()| fs::read(&scratch));
    fs::remove_file(&scratch).ok();
    let units: Vec<u16> = saved?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
        .lines()
        .find(|line| line.starts_with("D:"))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other(format!("{}: icacls /save gave no DACL", path.display())))
}

/// The DACL flags and ACE strings of an SDDL string; `None` if there is no DACL or it does not parse.
fn parse_dacl(sddl: &str) -> Option<(&str, Vec<&str>)> {
    let dacl = sddl.split_once("D:")?.1.split("S:").next()?;
    let (flags, mut rest) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
    let mut aces = Vec::new();
    while !rest.is_empty() {
        let (ace, tail) = rest.strip_prefix('(')?.split_once(')')?;
        aces.push(ace);
        rest = tail;
    }
    Some((flags, aces))
}

/// The SID a trustee names. Windows prints the machine's built-in Administrator (RID 500) as the alias `LA`
/// instead of its SID, so `LA` is `owner` when the owner is that account, and unknown otherwise.
fn sid_of<'a>(trustee: &'a str, owner: &'a str) -> Option<&'a str> {
    if trustee.starts_with("S-1-") {
        return Some(trustee);
    }
    if trustee == "LA" {
        return is_builtin_administrator(owner).then_some(owner);
    }
    ALIASES
        .iter()
        .find(|(alias, _)| *alias == trustee)
        .map(|(_, sid)| *sid)
}

fn is_builtin_administrator(sid: &str) -> bool {
    sid.strip_prefix("S-1-5-21-")
        .and_then(|rest| rest.rsplit_once('-'))
        .is_some_and(|(_, rid)| rid == "500")
}

/// Protected, every ACE an allow ACE for SYSTEM, Administrators or `owner`, and each of the three holds a
/// full-control inheritable ACE. NTFS adds non-inherited and inherit-only generic ACEs for the same trustees
/// (`(A;;FA;;;SY)`, `(A;OICIIO;GA;;;BA)`), so flags and rights of the extra ACEs do not matter: they cannot
/// widen access past those three trustees. Any other trustee, a deny ACE or an object ACE fails the check.
fn is_owner_only(sddl: &str, owner: &str) -> bool {
    let Some((flags, aces)) = parse_dacl(sddl) else {
        return false;
    };
    let trusted = [SYSTEM, ADMINISTRATORS, owner];
    let mut full_control = [false; 3];
    for ace in aces {
        let fields: Vec<&str> = ace.split(';').collect();
        let [kind, ace_flags, rights, _, _, trustee] = fields[..] else {
            return false;
        };
        let Some(slot) =
            sid_of(trustee, owner).and_then(|sid| trusted.iter().position(|t| *t == sid))
        else {
            return false;
        };
        if kind != "A" {
            return false;
        }
        if ace_flags == "OICI" && rights == "FA" {
            full_control[slot] = true;
        }
    }
    flags.starts_with('P') && full_control.iter().all(|granted| *granted)
}

/// SIDs other than SYSTEM, Administrators and `owner` that an ACE names. An alias not in [`ALIASES`] is
/// left out, and the read-back check then fails closed.
fn foreign_sids(sddl: &str, owner: &str) -> Vec<String> {
    let Some((_, aces)) = parse_dacl(sddl) else {
        return Vec::new();
    };
    let keep = [SYSTEM, ADMINISTRATORS, owner];
    let sids: BTreeSet<&str> = aces
        .iter()
        .filter_map(|ace| sid_of(ace.rsplit(';').next()?, owner))
        .filter(|sid| !keep.contains(sid))
        .collect();
    sids.into_iter().map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    /// A freshly formatted NTFS root, as Windows sets it.
    const FORMAT_DEFAULT: &str = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;LC;;;BU)(A;CIIO;DC;;;BU)(A;OICI;0x1301bf;;;AU)S:P(ML;OINPIO;NW;;;HI)";

    fn owner_only(owner: &str) -> String {
        format!("D:PAI(A;OICI;FA;;;{owner})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
    }

    #[test]
    fn accepts_exactly_system_administrators_and_owner() {
        assert!(is_owner_only(&owner_only(OWNER), OWNER));
        assert!(is_owner_only(
            &format!("{}S:P(ML;OINPIO;NW;;;HI)", owner_only(OWNER)),
            OWNER
        ));
    }

    /// What NTFS and icacls produced on a real volume root after the grants: extra non-inherited and
    /// inherit-only generic ACEs for the same three trustees.
    #[test]
    fn accepts_the_dacl_ntfs_writes_for_the_three_trustees() {
        const REAL_OWNER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1008";
        let real = format!(
            "D:PAI(A;;FA;;;BA)(A;OICI;FA;;;{REAL_OWNER})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;SY)(A;OICIIO;GA;;;SY)"
        );
        assert!(is_owner_only(&real, REAL_OWNER));
        let as_read_back = "D:PAI(A;;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1008)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;SY)(A;OICIIO;GA;;;SY)";
        assert!(is_owner_only(as_read_back, REAL_OWNER));
        let owner_generic = format!(
            "{}(A;OICIIO;GA;;;{OWNER})(A;;FA;;;{OWNER})",
            owner_only(OWNER)
        );
        assert!(is_owner_only(&owner_generic, OWNER));
        let duplicate = format!("{}(A;OICI;FA;;;SY)", owner_only(OWNER));
        assert!(is_owner_only(&duplicate, OWNER));
    }

    #[test]
    fn refuses_extra_aces_for_any_other_trustee_or_kind() {
        for extra in [
            "(A;OICIIO;GA;;;WD)",
            "(A;;FA;;;AU)",
            "(A;OICIIO;GA;;;S-1-5-11)",
            "(A;;FA;;;S-1-5-32-545)",
            "(A;OICIIO;GA;;;CO)",
            "(A;OICI;FA;;;S-1-5-21-1-2-3-1002)",
            "(D;;FA;;;SY)",
            "(D;OICI;FA;;;WD)",
            "(OA;;CC;bf967aba-0de6-11d0-a285-00aa003049e2;;SY)",
            "(A;;FA;;;ZZ)",
        ] {
            let dacl = format!("{}{extra}", owner_only(OWNER));
            assert!(!is_owner_only(&dacl, OWNER), "{extra} was accepted");
        }
    }

    /// Windows reads the built-in Administrator (RID 500) back as the alias LA, not as its SID.
    #[test]
    fn reads_the_la_alias_as_the_owner_only_for_the_builtin_administrator() {
        const BUILTIN: &str = "S-1-5-21-1-2-3-500";
        let read_back = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)";
        assert!(is_owner_only(read_back, BUILTIN));
        assert!(foreign_sids(read_back, BUILTIN).is_empty());
        assert!(!is_owner_only(read_back, OWNER));
        assert!(!is_owner_only(read_back, "S-1-5-21-1-2-3-5000"));
        assert!(!is_owner_only(read_back, "S-1-5-32-500"));
        let extra_la = format!("{}(A;OICI;FA;;;LA)", owner_only(OWNER));
        assert!(!is_owner_only(&extra_la, OWNER));
    }

    #[test]
    fn refuses_a_trustee_without_its_full_control_grant() {
        let inherit_only = format!("D:PAI(A;OICIIO;GA;;;{OWNER})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
        assert!(!is_owner_only(&inherit_only, OWNER));
        let no_system = format!("D:PAI(A;OICI;FA;;;{OWNER})(A;OICI;FA;;;BA)");
        assert!(!is_owner_only(&no_system, OWNER));
    }

    #[test]
    fn refuses_the_real_dacl_when_it_is_not_protected() {
        let open = "D:AI(A;;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1008)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;SY)(A;OICIIO;GA;;;SY)";
        assert!(!is_owner_only(
            open,
            "S-1-5-21-1111111111-2222222222-3333333333-1008"
        ));
    }

    #[test]
    fn refuses_a_dacl_that_still_lets_others_in() {
        assert!(!is_owner_only(FORMAT_DEFAULT, OWNER));
        let with_users = format!("{}(A;OICI;0x1200a9;;;BU)", owner_only(OWNER));
        assert!(!is_owner_only(&with_users, OWNER));
        let with_authenticated = format!("{}(A;;LC;;;AU)", owner_only(OWNER));
        assert!(!is_owner_only(&with_authenticated, OWNER));
        let not_protected = owner_only(OWNER).replace("D:PAI", "D:AI");
        assert!(!is_owner_only(&not_protected, OWNER));
        assert!(!is_owner_only(&owner_only(OWNER), "S-1-5-21-1-2-3-1002"));
        assert!(!is_owner_only("D:P", OWNER));
        assert!(!is_owner_only("D:P(A;OICI;FA;;;SY", OWNER));
    }

    #[test]
    fn lists_every_other_trustee_for_removal() {
        assert_eq!(
            foreign_sids(FORMAT_DEFAULT, OWNER),
            ["S-1-3-0", "S-1-5-11", "S-1-5-32-545"]
        );
        let unknown = format!(
            "{}(A;;FA;;;S-1-5-21-9-9-9-9)(D;;FA;;;WD)(A;;FA;;;ZZ)",
            owner_only(OWNER)
        );
        assert_eq!(
            foreign_sids(&unknown, OWNER),
            ["S-1-1-0", "S-1-5-21-9-9-9-9"]
        );
    }

    #[test]
    fn icacls_arguments_grant_three_and_remove_the_rest() {
        let args = restrict_args(OWNER, &["S-1-5-11".to_owned(), "S-1-5-32-545".to_owned()]);
        assert_eq!(
            args,
            [
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-21-1-2-3-1001:(OI)(CI)F",
                "/remove",
                "*S-1-5-11",
                "*S-1-5-32-545",
            ]
        );
        assert!(!restrict_args(OWNER, &[]).contains(&"/remove".to_owned()));
    }

    /// On a temp folder the test user owns: the format defaults go, and an existing file's inherited ACEs follow.
    #[test]
    fn restricts_a_folder_and_its_existing_files() {
        let me = crate::storage::process_owner_sid(process::id()).unwrap();
        let root = std::env::temp_dir().join(format!("rsvault-test-{}-volume-acl", process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        let file = root.join("sub").join("f.txt");
        fs::write(&file, b"x").unwrap();
        let loosen: Vec<String> = [
            "/grant",
            "*S-1-5-32-545:(OI)(CI)RX",
            "*S-1-5-11:(OI)(CI)M",
            "*S-1-3-0:(OI)(CI)(IO)F",
        ]
        .map(str::to_owned)
        .into();
        icacls(&root, &loosen).unwrap();
        assert!(!is_owner_only(&read_sddl(&root).unwrap(), &me));

        restrict(&root, &me).unwrap();
        assert!(is_owner_only(&read_sddl(&root).unwrap(), &me));
        let inherited = read_sddl(&file).unwrap();
        let (_, aces) = parse_dacl(&inherited).unwrap();
        assert_eq!(aces.len(), 3, "{inherited}");
        assert!(foreign_sids(&inherited, &me).is_empty(), "{inherited}");
        restrict(&root, &me).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
