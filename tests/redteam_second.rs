//! Red-team proofs of concept of the second review, see "Second review (v0.3.0)" in docs/redteam.md. Each test asserts
//! the secure behaviour and failed while its finding was open. The ignored one is an accepted risk: how many logins get
//! through a flood depends on how busy the machine is. Run it on its own with
//! "cargo test --test redteam_second rt_12_a_stream -- --ignored".

use std::fs;
use std::io::{self, Read};
use std::net::TcpStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use vvault::block::BlockDevice;
use vvault::iscsi::chap::Chap;
use vvault::iscsi::pdu::{BHS_LEN, Pdu, opcode};
use vvault::iscsi::{bind_loopback, serve, text};
use vvault::vault::{self, Fill, KdfParams, VaultError, VaultKind};
use zeroize::Zeroizing;

/// A path under the temp dir, removed on drop.
struct TempPath(PathBuf);

impl TempPath {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vvault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        let _ = fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
        let _ = fs::remove_file(&self.0);
    }
}

/// These tests drive only the login phase, never real I/O.
struct NoDisk;

impl BlockDevice for NoDisk {
    fn block_count(&self) -> u64 {
        64
    }
    fn read_blocks(&mut self, _lba: u64, _buf: &mut [u8]) -> io::Result<()> {
        Ok(())
    }
    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether a new connection gets an answer to a discovery login, as the Microsoft initiator's would.
fn login_is_answered(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    // Shorter than the login deadline, which would free the held connections.
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut login = Pdu::new(opcode::LOGIN_REQUEST);
    login.set_immediate();
    login.bhs[1] = 0x80 | 0x03; // transit from the security stage to full feature phase
    login.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]);
    login.set_u32(16, 1);
    login.set_u32(24, 1);
    login.data = text::encode(&[
        ("InitiatorName".to_owned(), "iqn.test:client".to_owned()),
        ("SessionType".to_owned(), "Discovery".to_owned()),
        ("AuthMethod".to_owned(), "None".to_owned()),
    ]);
    if login.write_to(&mut stream).is_err() {
        return false;
    }
    let mut bhs = [0u8; BHS_LEN];
    stream.read_exact(&mut bhs).is_ok() && (bhs[0] & 0x3f) == opcode::LOGIN_RESPONSE
}

/// RT-12 residual: any local account can hold every connection of a target without sending a byte, and the service's
/// own initiator is then dropped. Secure behaviour: a new login is still answered.
#[test]
fn rt_12_silent_connections_do_not_lock_out_the_initiator() {
    const IQN: &str = "iqn.2026-12.local.vvault:held";
    /// The most connections v0.3.0 serves at once.
    const HELD: usize = 16;

    let listener = bind_loopback(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let chap = Chap {
        username: IQN.to_owned(),
        secret: Zeroizing::new("service-only-key".to_owned()),
    };
    thread::spawn(move || serve(listener, IQN, "held", NoDisk, chap));
    assert!(login_is_answered(port), "the target answers when idle");

    let _held: Vec<TcpStream> = (0..HELD)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    // The target accepts in its own thread.
    thread::sleep(Duration::from_millis(500));
    assert!(
        login_is_answered(port),
        "RT-12: {HELD} silent connections kept a new login out"
    );
}

/// RT-04: the Argon2 costs come from a header that is not authenticated yet, so whoever can write a vault file chooses
/// how much work an unlock does. Every release wrote 256 MiB, 3 passes and 4 lanes. Secure behaviour: a header that asks
/// for more is refused before Argon2 runs. The vault itself uses tiny costs, so the first two cases stay cheap.
#[test]
fn rt_04_unlock_refuses_costs_above_what_any_release_wrote() {
    const PASSWORD: &[u8] = b"dummy password";
    const T_COST_AT: usize = 17;
    const P_COST_AT: usize = 21;
    const M_COST_AT: usize = 13;
    const SECTORS: u64 = 64;
    const BACKUP_AT: usize = (1 << 20) + SECTORS as usize * 512;

    let path = TempPath::new("rt04.rsv");
    let kdf = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    vault::create(
        &path.0,
        PASSWORD,
        SECTORS,
        VaultKind::NATIVE,
        kdf,
        Fill::Sparse,
    )
    .unwrap();
    let intact = fs::read(&path.0).unwrap();

    for (field, at, cost) in [
        ("t_cost", T_COST_AT, 4u32),
        ("p_cost", P_COST_AT, 5),
        ("m_cost", M_COST_AT, 256 * 1024 + 1),
    ] {
        let mut crafted = intact.clone();
        for header in [0, BACKUP_AT] {
            crafted[header + at..header + at + 4].copy_from_slice(&cost.to_le_bytes());
        }
        fs::write(&path.0, &crafted).unwrap();
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path.0)
            .unwrap();
        let error = vault::unlock(file, PASSWORD).err().unwrap();
        assert!(
            matches!(error, VaultError::BadHeader(_)),
            "RT-04: Argon2 ran with {field} {cost} from an unauthenticated header: {error}"
        );
    }
}

/// RT-15: the winget manifests name one old release, and the script that fills them changes only the hash. Secure
/// behaviour: the filled manifests name the release whose SHA256SUMS was given, in all three files.
/// The script runs in Windows PowerShell.
#[cfg(windows)]
mod rt_15 {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn rt_15_winget_manifests_name_the_release_they_are_filled_from() {
        const VERSION: &str = "9.8.7";
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = TempPath::new("rt15");
        fs::create_dir_all(&dir.0).unwrap();
        let sums = dir.0.join("SHA256SUMS");
        let hash = "ab".repeat(32);
        fs::write(&sums, format!("{hash}  vvault-{VERSION}-x86_64.msi\n")).unwrap();
        let filled = dir.0.join("filled");

        let powershell = Path::new(&std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let out = Command::new(powershell)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(repo.join("scripts").join("winget-manifest.ps1"))
            .arg("-Sha256Sums")
            .arg(&sums)
            .arg("-OutDir")
            .arg(&filled)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "RT-15: the script cannot fill the manifests for {VERSION}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let mut manifests = 0;
        for entry in fs::read_dir(&filled).unwrap() {
            let text = fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(
                text.contains(&format!("PackageVersion: {VERSION}")),
                "RT-15: a filled manifest names another version:\n{text}"
            );
            if text.contains("InstallerUrl:") {
                assert!(text.contains(&format!("/v{VERSION}/vvault-{VERSION}-x86_64.msi")));
                assert!(text.contains(&hash.to_uppercase()));
            }
            manifests += 1;
        }
        assert_eq!(manifests, 3);
    }
}

/// Re-check of the RT-12 fix. A full list drops its oldest connection, so an account that keeps opening new ones pushes
/// out any login that takes longer than filling the list does. Secure behaviour: the service's own initiator still gets
/// in.
mod rt_12_flood {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use vvault::iscsi::chap;

    const IQN: &str = "iqn.2026-12.local.vvault:flooded";
    const KEY: &str = "service-only-key";
    const LOGINS: usize = 20;
    /// As many as the target keeps waiting.
    const KEPT_OPEN: usize = 256;

    fn start_target() -> u16 {
        let listener = bind_loopback(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let chap = Chap {
            username: IQN.to_owned(),
            secret: Zeroizing::new(KEY.to_owned()),
        };
        thread::spawn(move || serve(listener, IQN, "flooded", NoDisk, chap));
        port
    }

    /// One login request in the security stage; the reply's keys, or `None` if the target hung up or refused.
    fn step(stream: &mut TcpStream, transit: bool, keys: &[(&str, &str)]) -> Option<text::Pairs> {
        let mut login = Pdu::new(opcode::LOGIN_REQUEST);
        login.set_immediate();
        login.bhs[1] = if transit { 0x83 } else { 0 };
        login.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]);
        login.set_u32(16, 1);
        login.set_u32(24, 1);
        let keys: Vec<_> = keys
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        login.data = text::encode(&keys);
        login.write_to(stream).ok()?;
        let reply = Pdu::read_from(stream).ok()?;
        (reply.bhs[36] == 0).then(|| text::parse(&reply.data))
    }

    /// The service's own login: the right secret, in the three requests CHAP needs.
    fn chap_login(port: u16) -> Option<()> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
        step(
            &mut stream,
            false,
            &[
                ("InitiatorName", "iqn.test:client"),
                ("SessionType", "Normal"),
                ("TargetName", IQN),
                ("AuthMethod", "CHAP"),
            ],
        )?;
        let keys = step(&mut stream, false, &[("CHAP_A", "5")])?;
        let get = |name: &str| keys.iter().find(|(key, _)| key == name).map(|(_, v)| v);
        let id = get("CHAP_I")?.parse().ok()?;
        let challenge = chap::decode_hex(get("CHAP_C")?)?;
        let answer = chap::encode_hex(&chap::response(id, KEY.as_bytes(), &challenge));
        step(&mut stream, true, &[("CHAP_N", IQN), ("CHAP_R", &answer)])?;
        Some(())
    }

    fn logins_that_work(port: u16) -> usize {
        (0..LOGINS).filter_map(|_| chap_login(port)).count()
    }

    #[test]
    #[ignore = "RT-12 accepted, see docs/debt.md"]
    fn rt_12_a_stream_of_new_connections_does_not_push_out_a_login() {
        let port = start_target();
        assert_eq!(
            logins_that_work(port),
            LOGINS,
            "the target answers when idle"
        );

        let stop = Arc::new(AtomicBool::new(false));
        let attacker = thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                let mut open = VecDeque::new();
                let mut made = 0;
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                        open.push_back(stream);
                        made += 1;
                    }
                    if open.len() > KEPT_OPEN {
                        open.pop_front();
                    }
                }
                made
            }
        });
        thread::sleep(Duration::from_millis(200));
        let started = std::time::Instant::now();
        let worked = logins_that_work(port);
        let took = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let made = attacker.join().unwrap();
        assert_eq!(
            worked, LOGINS,
            "RT-12: {worked} of {LOGINS} logins with the right secret got through while one thread opened {made} \
             connections in {took:?}"
        );
    }
}
