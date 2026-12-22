//! Red-team proofs of concept. Each test asserts the SECURE behaviour; the matching finding in
//! docs/redteam.md quotes the decisive failure line. A finding accepted as debt keeps its test #[ignore]d, so plain
//! `cargo test` stays green; run those with `cargo test --test redteam -- --ignored`. A fixed finding's
//! test runs in plain `cargo test` as its regression test.

use std::io;
use std::net::TcpStream;
use std::thread;

use rsvault::block::{BLOCK_SIZE, BlockDevice};
use rsvault::iscsi::chap::Chap;
use rsvault::iscsi::pdu::{FLAG_FINAL, Pdu, opcode};
use rsvault::iscsi::{bind_loopback, serve, text};
use zeroize::Zeroizing;

/// A RAM-backed disk whose sector 0 holds a known marker.
struct MemDisk(Vec<u8>);

impl BlockDevice for MemDisk {
    fn block_count(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let at = lba as usize * BLOCK_SIZE;
        buf.copy_from_slice(&self.0[at..at + buf.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        let at = lba as usize * BLOCK_SIZE;
        self.0[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn pairs(keys: &[(&str, &str)]) -> text::Pairs {
    keys.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Reads Data-In PDUs until the status-carrying one (or the stream ends), returning the data bytes.
fn read_data_in(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    loop {
        let pdu = match Pdu::read_from(stream) {
            Ok(pdu) => pdu,
            Err(_) => return data,
        };
        if pdu.opcode() != opcode::DATA_IN {
            return data;
        }
        data.extend_from_slice(&pdu.data);
        if pdu.flags() & 0x01 != 0 {
            return data;
        }
    }
}

/// RT-01: the iSCSI data plane is on loopback with no authentication, so any local process can log in as an
/// arbitrary initiator and read the decrypted vault. Secure behaviour: such a login/read is refused.
#[test]
fn rt_01_iscsi_data_plane_requires_authentication() {
    const SECRET: &[u8] = b"RT01 vault plaintext, no password was supplied";
    const IQN: &str = "iqn.2026-12.local.rsvault:victim";

    let listener = bind_loopback(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut image = vec![0u8; 8 * BLOCK_SIZE];
    image[..SECRET.len()].copy_from_slice(SECRET);
    // The service's own initiator holds this credential; the attacker does not.
    let chap = Chap {
        username: IQN.to_owned(),
        secret: Zeroizing::new("service-only-key".to_owned()),
    };
    thread::spawn(move || serve(listener, IQN, "victim", MemDisk(image), chap));

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();

    // One login request transiting straight to full feature phase, as an arbitrary initiator with no secret.
    let mut login = Pdu::new(opcode::LOGIN_REQUEST);
    login.set_immediate();
    login.bhs[1] = 0x87; // T | CSG=1 | NSG=3
    login.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]); // ISID
    login.set_u32(16, 1);
    login.set_u32(24, 1);
    login.data = text::encode(&pairs(&[
        ("InitiatorName", "iqn.attacker:evil"),
        ("SessionType", "Normal"),
        ("TargetName", IQN),
    ]));
    login.write_to(&mut stream).unwrap();
    let response = Pdu::read_from(&mut stream).unwrap();
    let login_refused = response.bhs[36] != 0;

    // READ(10), LBA 0, one block.
    let mut command = Pdu::new(opcode::SCSI_COMMAND);
    command.bhs[1] = FLAG_FINAL | 0x40; // final | read
    command.set_u32(16, 2);
    command.set_u32(20, BLOCK_SIZE as u32);
    command.set_u32(24, 2);
    command.set_u32(28, 1);
    command.bhs[32] = 0x28; // READ(10) opcode
    command.bhs[40] = 1; // transfer length (1 block)
    command.write_to(&mut stream).unwrap();
    let data = read_data_in(&mut stream);

    let leaked = data.windows(SECRET.len()).any(|window| window == SECRET);
    assert!(
        login_refused || !leaked,
        "RT-01: an unauthenticated loopback initiator logged in and read vault plaintext"
    );
}

/// Re-check of RT-01: login sequences that try to reach a normal session around CHAP. Each must be
/// refused or never reach full feature phase, so no plaintext is read; the control proves the harness logs in.
mod rt_01_variants {
    use super::*;
    use rsvault::iscsi::chap;

    const SECRET: &[u8] = b"RT01 re-check plaintext";
    const IQN: &str = "iqn.2026-12.local.rsvault:recheck";
    const KEY: &str = "service-only-key";
    const SECURITY: u8 = 0;
    const OPERATIONAL: u8 = 1;
    const FULL_FEATURE: u8 = 3;
    const TRANSIT: u8 = 0x80;

    fn start_target() -> TcpStream {
        let listener = bind_loopback(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut image = vec![0u8; 8 * BLOCK_SIZE];
        image[..SECRET.len()].copy_from_slice(SECRET);
        let chap = Chap {
            username: IQN.to_owned(),
            secret: Zeroizing::new(KEY.to_owned()),
        };
        thread::spawn(move || serve(listener, IQN, "recheck", MemDisk(image), chap));
        TcpStream::connect(("127.0.0.1", port)).unwrap()
    }

    /// One login request from stage `current`, asking to go to `next` if given. Returns the status class and
    /// keys, or `None` if the target closed the connection.
    fn step(
        stream: &mut TcpStream,
        current: u8,
        next: Option<u8>,
        keys: &[(&str, &str)],
    ) -> Option<(u8, text::Pairs)> {
        let mut login = Pdu::new(opcode::LOGIN_REQUEST);
        login.set_immediate();
        login.bhs[1] = current << 2 | next.map_or(0, |next| TRANSIT | next);
        login.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]);
        login.set_u32(16, 1);
        login.set_u32(24, 1);
        login.data = text::encode(&pairs(keys));
        login.write_to(stream).ok()?;
        let response = Pdu::read_from(stream).ok()?;
        Some((response.bhs[36], text::parse(&response.data)))
    }

    fn reads_plaintext(stream: &mut TcpStream) -> bool {
        let mut command = Pdu::new(opcode::SCSI_COMMAND);
        command.bhs[1] = FLAG_FINAL | 0x40;
        command.set_u32(16, 2);
        command.set_u32(20, BLOCK_SIZE as u32);
        command.set_u32(24, 2);
        command.set_u32(28, 1);
        command.bhs[32] = 0x28;
        command.bhs[40] = 1;
        if command.write_to(stream).is_err() {
            return false;
        }
        let data = read_data_in(stream);
        data.windows(SECRET.len()).any(|window| window == SECRET)
    }

    fn normal(auth: &'static str) -> [(&'static str, &'static str); 4] {
        [
            ("InitiatorName", "iqn.attacker:evil"),
            ("SessionType", "Normal"),
            ("TargetName", IQN),
            ("AuthMethod", auth),
        ]
    }

    /// Security stage with CHAP chosen, then the challenge; returns (CHAP_I, CHAP_C).
    fn challenge(stream: &mut TcpStream) -> (u8, [u8; 16]) {
        let (status, _) = step(stream, SECURITY, None, &normal("CHAP")).unwrap();
        assert_eq!(status, 0);
        let (status, keys) = step(stream, SECURITY, None, &[("CHAP_A", "5")]).unwrap();
        assert_eq!(status, 0);
        let get = |key: &str| keys.iter().find(|(k, _)| k == key).unwrap().1.clone();
        (
            get("CHAP_I").parse().unwrap(),
            chap::decode_hex(&get("CHAP_C")).unwrap(),
        )
    }

    fn answer_with(stream: &mut TcpStream, secret: &[u8]) -> Option<(u8, text::Pairs)> {
        let (id, c) = challenge(stream);
        let r = chap::encode_hex(&chap::response(id, secret, &c));
        step(
            stream,
            SECURITY,
            Some(FULL_FEATURE),
            &[("CHAP_N", IQN), ("CHAP_R", &r)],
        )
    }

    fn refused(reply: Option<(u8, text::Pairs)>) -> bool {
        reply.is_none_or(|(status, _)| status != 0)
    }

    #[test]
    fn control_the_right_secret_reads() {
        let mut stream = start_target();
        assert!(!refused(answer_with(&mut stream, KEY.as_bytes())));
        assert!(reads_plaintext(&mut stream));
    }

    #[test]
    fn auth_method_none_from_the_security_stage_is_refused() {
        let mut stream = start_target();
        let reply = step(&mut stream, SECURITY, Some(FULL_FEATURE), &normal("None"));
        assert!(
            refused(reply),
            "RT-01: AuthMethod=None reached a normal session"
        );
        assert!(!reads_plaintext(&mut stream));
    }

    #[test]
    fn transit_without_a_chap_response_is_held() {
        let mut stream = start_target();
        let (status, _) = step(
            &mut stream,
            SECURITY,
            Some(FULL_FEATURE),
            &normal("CHAP,None"),
        )
        .unwrap();
        assert_eq!(status, 0);
        // The target held the transit, so this SCSI command arrives during login and must not be served.
        assert!(
            !reads_plaintext(&mut stream),
            "RT-01: a held transit still served SCSI"
        );
    }

    #[test]
    fn discovery_then_normal_is_refused() {
        let mut stream = start_target();
        let discovery = [
            ("InitiatorName", "iqn.attacker:evil"),
            ("SessionType", "Discovery"),
            ("AuthMethod", "None"),
        ];
        let (status, _) = step(&mut stream, SECURITY, Some(OPERATIONAL), &discovery).unwrap();
        assert_eq!(status, 0);
        let reply = step(
            &mut stream,
            OPERATIONAL,
            Some(FULL_FEATURE),
            &[("SessionType", "Normal"), ("TargetName", IQN)],
        );
        assert!(
            refused(reply),
            "RT-01: a discovery login became a normal session"
        );
        assert!(!reads_plaintext(&mut stream));
    }

    #[test]
    fn a_wrong_secret_is_refused() {
        let mut stream = start_target();
        assert!(refused(answer_with(&mut stream, b"guessed-key")));
        assert!(!reads_plaintext(&mut stream));
    }

    #[test]
    fn a_response_before_the_challenge_is_refused() {
        let mut stream = start_target();
        let (status, _) = step(&mut stream, SECURITY, None, &normal("CHAP")).unwrap();
        assert_eq!(status, 0);
        let early = chap::encode_hex(&[0; 16]);
        let reply = step(
            &mut stream,
            SECURITY,
            Some(FULL_FEATURE),
            &[("CHAP_N", IQN), ("CHAP_R", &early)],
        );
        assert!(refused(reply));
        assert!(!reads_plaintext(&mut stream));
    }

    #[test]
    fn chap_keys_outside_the_security_stage_are_refused() {
        let mut stream = start_target();
        let reply = step(
            &mut stream,
            OPERATIONAL,
            Some(FULL_FEATURE),
            &[
                ("InitiatorName", "iqn.attacker:evil"),
                ("SessionType", "Normal"),
                ("TargetName", IQN),
                ("AuthMethod", "CHAP"),
                ("CHAP_A", "5"),
            ],
        );
        assert!(refused(reply));
        assert!(!reads_plaintext(&mut stream));
    }
}

/// RT-12: a 48-byte login header from anyone on this machine made the target set aside the 16 MiB it declared and
/// wait for it. Secure behaviour: the connection ends at the header.
#[test]
fn rt_12_oversized_login_is_refused_at_the_header() {
    use std::io::{Read, Write};
    use std::time::Duration;

    const IQN: &str = "iqn.2026-12.local.rsvault:oversized";
    let listener = bind_loopback(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let chap = Chap {
        username: IQN.to_owned(),
        secret: Zeroizing::new("service-only-key".to_owned()),
    };
    let disk = MemDisk(vec![0; 8 * BLOCK_SIZE]);
    thread::spawn(move || serve(listener, IQN, "oversized", disk, chap));

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    // Shorter than the login deadline, which would also end the connection.
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut header = Pdu::new(opcode::LOGIN_REQUEST).bhs;
    header[5..8].copy_from_slice(&[0xff; 3]);
    stream.write_all(&header).unwrap();
    let ended = match stream.read(&mut [0; 1]) {
        Ok(n) => n == 0,
        Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
    };
    assert!(
        ended,
        "RT-12: the target is waiting for 16 MiB of login data"
    );
}

/// RT-09: `volume_acl::restrict` (src/volume_acl.rs) runs icacls on the volume root only, after the format has
/// left the root open to `Authenticated Users` (modify). A folder a local user plants in that window with its
/// own protected DACL keeps it: propagation skips protected children, and the read-back checks only the root.
/// This replays restrict's icacls arguments on a temp folder. Secure behaviour: nothing below the root grants
/// anyone but SYSTEM, Administrators and the owner.
#[test]
#[ignore = "RT-09 accepted, see docs/debt.md"]
fn rt_09_restrict_leaves_no_foreign_grant_below_the_root() {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn icacls(path: &Path, args: &[&str]) -> String {
        let exe = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\icacls.exe");
        let out = Command::new(exe).arg(path).args(args).output().unwrap();
        assert!(out.status.success(), "icacls {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn dacl(path: &Path, scratch: &Path) -> String {
        icacls(path, &["/save", scratch.to_str().unwrap()]);
        let bytes = fs::read(scratch).unwrap();
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    }

    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let me = String::from_utf8_lossy(&whoami.stdout)
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned();
    assert!(me.starts_with("S-1-5-"), "{me}");

    let base = std::env::temp_dir().join(format!("rsvault-rt09-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("volume");
    let planted = root.join("planted");
    fs::create_dir_all(&planted).unwrap();
    let scratch = base.join("acl.txt");

    // The fresh-format window: the root grants Authenticated Users modify, so another user creates a folder
    // and gives it a protected DACL of their own (Everyone stands in for that user).
    icacls(
        &root,
        &["/grant", "*S-1-5-11:(OI)(CI)M", "*S-1-5-32-545:(OI)(CI)RX"],
    );
    icacls(
        &planted,
        &["/inheritance:r", "/grant:r", "*S-1-1-0:(OI)(CI)F"],
    );

    // restrict_args(owner, foreign) for the format defaults.
    let grants = [
        "*S-1-5-18:(OI)(CI)F".to_owned(),
        "*S-1-5-32-544:(OI)(CI)F".to_owned(),
        format!("*{me}:(OI)(CI)F"),
    ];
    let mut args = vec!["/inheritance:r", "/grant:r"];
    args.extend(grants.iter().map(String::as_str));
    args.extend(["/remove", "*S-1-5-11", "*S-1-5-32-545", "*S-1-3-0"]);
    icacls(&root, &args);

    let after = dacl(&planted, &scratch);
    let _ = fs::remove_dir_all(&base);
    assert!(
        !after.contains(";;;WD)"),
        "RT-09: a folder planted before restrict still grants Everyone after it: {after}"
    );
}

/// RT-03: the data area is AES-256-XTS with no per-sector integrity, so a ciphertext byte flip is read back
/// as (different) data with no error. Secure behaviour: a tampered sector is detected (error) rather than
/// returned silently.
#[test]
#[ignore = "RT-03 accepted, see docs/debt.md"]
fn rt_03_data_area_detects_tampering() {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};

    use rsvault::vault::{self, Fill, KdfParams};

    const PASSWORD: &[u8] = b"dummy password";
    const KDF: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    const DATA_OFFSET: u64 = 1 << 20;

    let path = std::env::temp_dir().join(format!("rsvault-rt03-{}.rsv", std::process::id()));
    let _ = fs::remove_file(&path);
    vault::create(&path, PASSWORD, 64, KDF, Fill::Sparse).unwrap();

    let plaintext = [0x5au8; BLOCK_SIZE];
    {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut device = vault::unlock(file, PASSWORD).unwrap();
        device.write_blocks(0, &plaintext).unwrap();
        device.flush().unwrap();
    }

    // Attacker with write access flips one ciphertext byte in the data area (no password needed).
    {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.seek(SeekFrom::Start(DATA_OFFSET)).unwrap();
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0xff;
        file.seek(SeekFrom::Start(DATA_OFFSET)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut device = vault::unlock(file, PASSWORD).unwrap();
    let mut buffer = [0u8; BLOCK_SIZE];
    let read = device.read_blocks(0, &mut buffer);
    let _ = fs::remove_file(&path);

    assert!(
        read.is_err() || buffer == plaintext,
        "RT-03: a flipped ciphertext byte in the data area was read back without detection (XTS has no integrity)"
    );
}
