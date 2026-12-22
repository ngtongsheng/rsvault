//! Drives the target over a real loopback socket the way an initiator would.

use std::io;
use std::net::TcpStream;
use std::thread;

use rsvault::block::{BLOCK_SIZE, BlockDevice};
use rsvault::iscsi::chap::{self, Chap};
use rsvault::iscsi::pdu::{FLAG_FINAL, Pdu, opcode};
use rsvault::iscsi::{bind_loopback, serve, text};
use zeroize::Zeroizing;

const IQN: &str = "iqn.2026-12.local.rsvault:test";
const SECRET: &str = "loopback-secret1";
/// Status-Class 2, Status-Detail 1: authentication failure.
const AUTHENTICATION_FAILED: (u8, u8) = (0x02, 0x01);
const DISK_BLOCKS: u64 = 64;

struct MemoryDisk(Vec<u8>);

impl BlockDevice for MemoryDisk {
    fn block_count(&self) -> u64 {
        DISK_BLOCKS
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

fn start_target() -> u16 {
    let listener = bind_loopback(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let disk = MemoryDisk(vec![0; DISK_BLOCKS as usize * BLOCK_SIZE]);
    let chap = Chap {
        username: IQN.to_owned(),
        secret: Zeroizing::new(SECRET.to_owned()),
    };
    thread::spawn(move || serve(listener, IQN, "test", disk, chap));
    port
}

fn status(response: &Pdu) -> (u8, u8) {
    (response.bhs[36], response.bhs[37])
}

struct Initiator {
    stream: TcpStream,
    cmd_sn: u32,
    next_itt: u32,
}

impl Initiator {
    fn connect(port: u16) -> Self {
        Self {
            stream: TcpStream::connect(("127.0.0.1", port)).unwrap(),
            cmd_sn: 1,
            next_itt: 1,
        }
    }

    fn send(&mut self, pdu: &Pdu) {
        pdu.write_to(&mut self.stream).unwrap();
    }

    fn receive(&mut self) -> Pdu {
        Pdu::read_from(&mut self.stream).unwrap()
    }

    fn itt(&mut self) -> u32 {
        self.next_itt += 1;
        self.next_itt
    }

    /// Sends one login request and returns the response with its parsed keys.
    fn login(&mut self, csg: u8, nsg: u8, keys: &[(&str, &str)]) -> (Pdu, text::Pairs) {
        let mut request = Pdu::new(opcode::LOGIN_REQUEST);
        request.set_immediate();
        request.bhs[1] = 0x80 | csg << 2 | nsg;
        request.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]);
        let itt = self.itt();
        request.set_u32(16, itt);
        request.set_u32(24, self.cmd_sn);
        request.data = text::encode(&pairs(keys));
        self.send(&request);
        let response = self.receive();
        assert_eq!(response.opcode(), opcode::LOGIN_RESPONSE);
        assert_eq!(response.itt(), itt);
        let keys = text::parse(&response.data);
        (response, keys)
    }

    /// The security stage as the Microsoft initiator runs it with one-way CHAP: the first request asks to
    /// transit and is held, CHAP_A gets a challenge, and the response moves to the operational stage.
    /// Returns the last response; the caller checks whether it was accepted.
    fn chap_login(&mut self, name: &str, secret: &str) -> Pdu {
        let (response, keys) = self.login(
            0,
            1,
            &[
                ("InitiatorName", "iqn.test:client"),
                ("SessionType", "Normal"),
                ("TargetName", IQN),
                ("AuthMethod", "CHAP,None"),
            ],
        );
        assert_eq!(status(&response), (0, 0));
        assert_eq!(value(&keys, "AuthMethod"), Some("CHAP"));
        assert_eq!(value(&keys, "TargetPortalGroupTag"), Some("1"));
        assert_eq!(
            response.flags() & 0x80,
            0,
            "transit held until CHAP succeeds"
        );

        let (response, keys) = self.login_flags(0, &[("CHAP_A", "5")]);
        assert_eq!(status(&response), (0, 0));
        let id: u8 = value(&keys, "CHAP_I").unwrap().parse().unwrap();
        let challenge = chap::decode_hex(value(&keys, "CHAP_C").unwrap()).unwrap();
        let answer = chap::encode_hex(&chap::response(id, secret.as_bytes(), &challenge));
        let (response, _) = self.login(0, 1, &[("CHAP_N", name), ("CHAP_R", &answer)]);
        response
    }

    /// A login request with T=0, staying in stage `csg`.
    fn login_flags(&mut self, csg: u8, keys: &[(&str, &str)]) -> (Pdu, text::Pairs) {
        let mut request = Pdu::new(opcode::LOGIN_REQUEST);
        request.set_immediate();
        request.bhs[1] = csg << 2;
        request.bhs[8..14].copy_from_slice(&[0x40, 0, 0, 0, 0, 1]);
        let itt = self.itt();
        request.set_u32(16, itt);
        request.set_u32(24, self.cmd_sn);
        request.data = text::encode(&pairs(keys));
        self.send(&request);
        let response = self.receive();
        assert_eq!(response.opcode(), opcode::LOGIN_RESPONSE);
        let keys = text::parse(&response.data);
        (response, keys)
    }

    fn command(&mut self, cdb: &[u8], flags: u8, expected: u32, immediate: &[u8]) -> u32 {
        let mut pdu = Pdu::new(opcode::SCSI_COMMAND);
        pdu.bhs[1] = FLAG_FINAL | flags;
        let itt = self.itt();
        pdu.set_u32(16, itt);
        pdu.set_u32(20, expected);
        pdu.set_u32(24, self.cmd_sn);
        self.cmd_sn += 1;
        pdu.bhs[32..32 + cdb.len()].copy_from_slice(cdb);
        pdu.data = immediate.to_vec();
        self.send(&pdu);
        itt
    }

    /// Reads Data-In until the status-carrying one; returns data and the DataSNs seen.
    fn read_data(&mut self, itt: u32) -> (Vec<u8>, Vec<u32>) {
        let mut data = Vec::new();
        let mut data_sns = Vec::new();
        loop {
            let pdu = self.receive();
            assert_eq!(pdu.opcode(), opcode::DATA_IN);
            assert_eq!(pdu.itt(), itt);
            assert_eq!(pdu.u32_at(40) as usize, data.len());
            data.extend_from_slice(&pdu.data);
            data_sns.push(pdu.u32_at(36));
            if pdu.flags() & 0x01 != 0 {
                assert_eq!(pdu.bhs[3], 0, "status GOOD");
                return (data, data_sns);
            }
        }
    }
}

fn pairs(keys: &[(&str, &str)]) -> text::Pairs {
    keys.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn value<'a>(keys: &'a text::Pairs, key: &str) -> Option<&'a str> {
    keys.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn read10(lba: u32, blocks: u16) -> Vec<u8> {
    let mut cdb = vec![0x28, 0];
    cdb.extend_from_slice(&lba.to_be_bytes());
    cdb.push(0);
    cdb.extend_from_slice(&blocks.to_be_bytes());
    cdb
}

fn write10(lba: u32, blocks: u16) -> Vec<u8> {
    let mut cdb = read10(lba, blocks);
    cdb[0] = 0x2a;
    cdb
}

#[test]
fn discovery_session_lists_the_loopback_target() {
    let port = start_target();
    let mut initiator = Initiator::connect(port);
    let (response, keys) = initiator.login(
        0,
        3,
        &[
            ("InitiatorName", "iqn.test:client"),
            ("SessionType", "Discovery"),
            ("AuthMethod", "None"),
        ],
    );
    assert_eq!(response.bhs[36], 0, "login status class");
    assert_ne!(response.u16_at(14), 0, "TSIH assigned");
    assert!(value(&keys, "MaxRecvDataSegmentLength").is_some());

    let mut request = Pdu::new(opcode::TEXT_REQUEST);
    request.bhs[1] = FLAG_FINAL;
    request.set_u32(16, 77);
    request.set_u32(20, 0xffff_ffff);
    request.data = text::encode(&pairs(&[("SendTargets", "All")]));
    initiator.send(&request);
    let response = initiator.receive();
    assert_eq!(response.opcode(), opcode::TEXT_RESPONSE);
    let keys = text::parse(&response.data);
    assert_eq!(value(&keys, "TargetName"), Some(IQN));
    let address = format!("127.0.0.1:{port},1");
    assert_eq!(value(&keys, "TargetAddress"), Some(address.as_str()));
}

#[test]
fn normal_session_writes_with_r2t_and_reads_back() {
    let mut initiator = Initiator::connect(start_target());
    let response = initiator.chap_login(IQN, SECRET);
    assert_eq!(status(&response), (0, 0));
    assert_eq!(response.flags() & 0x83, 0x81, "transit to operational");

    let (response, keys) = initiator.login(
        1,
        3,
        &[
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("InitialR2T", "No"),
            ("ImmediateData", "Yes"),
            ("MaxRecvDataSegmentLength", "1024"),
            ("MaxBurstLength", "1024"),
            ("FirstBurstLength", "512"),
        ],
    );
    assert_eq!(response.bhs[36], 0);
    assert_ne!(response.u16_at(14), 0, "TSIH assigned");
    assert_eq!(value(&keys, "InitialR2T"), Some("Yes"));
    assert_eq!(value(&keys, "MaxBurstLength"), Some("1024"));

    // WRITE(10) of 4 blocks: 512 immediate bytes, then R2Ts of 1024 and 512.
    let written: Vec<u8> = (0..4 * BLOCK_SIZE).map(|i| (i % 253) as u8).collect();
    let itt = initiator.command(&write10(2, 4), 0x20, 2048, &written[..512]);
    for (offset, len) in [(512usize, 1024usize), (1536, 512)] {
        let r2t = initiator.receive();
        assert_eq!(r2t.opcode(), opcode::R2T);
        assert_eq!(r2t.itt(), itt);
        assert_eq!(r2t.u32_at(40) as usize, offset);
        assert_eq!(r2t.u32_at(44) as usize, len);
        let mut data_out = Pdu::new(opcode::DATA_OUT);
        data_out.bhs[1] = FLAG_FINAL;
        data_out.set_u32(16, itt);
        data_out.set_u32(20, r2t.u32_at(20));
        data_out.set_u32(40, offset as u32);
        data_out.data = written[offset..offset + len].to_vec();
        initiator.send(&data_out);
    }
    let response = initiator.receive();
    assert_eq!(response.opcode(), opcode::SCSI_RESPONSE);
    assert_eq!((response.itt(), response.bhs[3]), (itt, 0));

    // READ(10) comes back in two 1024-byte Data-In PDUs.
    let itt = initiator.command(&read10(2, 4), 0x40, 2048, &[]);
    let (read, data_sns) = initiator.read_data(itt);
    assert_eq!(read, written);
    assert_eq!(data_sns, vec![0, 1]);

    // READ CAPACITY(10): last LBA and block size.
    let itt = initiator.command(&[0x25], 0x40, 8, &[]);
    let (capacity, _) = initiator.read_data(itt);
    assert_eq!(capacity, [0, 0, 0, 63, 0, 0, 2, 0]);

    // A write past the end fails with ILLEGAL REQUEST / LBA OUT OF RANGE, no R2T.
    let itt = initiator.command(&write10(63, 2), 0x20, 1024, &[]);
    let response = initiator.receive();
    assert_eq!(response.opcode(), opcode::SCSI_RESPONSE);
    assert_eq!((response.itt(), response.bhs[3]), (itt, 0x02));
    assert_eq!((response.data[2 + 2], response.data[2 + 12]), (0x05, 0x21));

    let mut logout = Pdu::new(opcode::LOGOUT_REQUEST);
    logout.set_immediate();
    logout.bhs[1] = FLAG_FINAL;
    logout.set_u32(16, 99);
    logout.set_u32(24, initiator.cmd_sn);
    initiator.send(&logout);
    let response = initiator.receive();
    assert_eq!(
        (response.opcode(), response.itt()),
        (opcode::LOGOUT_RESPONSE, 99)
    );
}

#[test]
fn a_wrong_chap_secret_or_name_is_refused() {
    let mut initiator = Initiator::connect(start_target());
    let response = initiator.chap_login(IQN, "wrong-secret-123");
    assert_eq!(status(&response), AUTHENTICATION_FAILED);

    let mut initiator = Initiator::connect(start_target());
    let response = initiator.chap_login("iqn.someone-else", SECRET);
    assert_eq!(status(&response), AUTHENTICATION_FAILED);
}

#[test]
fn a_normal_session_without_chap_is_refused() {
    let mut initiator = Initiator::connect(start_target());
    let (response, _) = initiator.login(
        0,
        1,
        &[
            ("InitiatorName", "iqn.test:client"),
            ("SessionType", "Normal"),
            ("TargetName", IQN),
            ("AuthMethod", "None"),
        ],
    );
    assert_eq!(status(&response), AUTHENTICATION_FAILED);
}

#[test]
fn a_login_that_skips_the_security_stage_is_refused() {
    // Straight to full feature from the operational stage, as the RT-01 PoC does.
    let mut initiator = Initiator::connect(start_target());
    let (response, _) = initiator.login(
        1,
        3,
        &[
            ("InitiatorName", "iqn.test:client"),
            ("SessionType", "Normal"),
            ("TargetName", IQN),
        ],
    );
    assert_eq!(status(&response), AUTHENTICATION_FAILED);

    // Agrees to CHAP, then moves on to the operational stage without answering a challenge.
    let mut initiator = Initiator::connect(start_target());
    let (response, _) = initiator.login_flags(
        0,
        &[
            ("InitiatorName", "iqn.test:client"),
            ("SessionType", "Normal"),
            ("TargetName", IQN),
            ("AuthMethod", "CHAP"),
        ],
    );
    assert_eq!(status(&response), (0, 0));
    let (response, _) = initiator.login(1, 3, &[("HeaderDigest", "None")]);
    assert_eq!(status(&response), AUTHENTICATION_FAILED);
}
