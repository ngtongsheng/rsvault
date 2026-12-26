//! One initiator connection: login, then full feature phase until logout or disconnect.
//! Commands run one at a time; PDUs that arrive while a write waits for its Data-Out are queued.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::chap::{self, Chap};
use super::login::{
    LoginFailure, Negotiation, Params, STAGE_SECURITY, SessionType,
    TARGET_MAX_RECV_DATA_SEGMENT_LENGTH,
};
use super::pdu::{FLAG_FINAL, Pdu, opcode};
use super::scsi::{self, Command, Sense};
use super::text;
use crate::block::{BLOCK_SIZE, BlockDevice};

/// Commands the initiator may have outstanding (MaxCmdSN - ExpCmdSN + 1).
const COMMAND_WINDOW: u32 = 32;
/// PDUs that may queue behind a write waiting for its Data-Out. Immediate PDUs are not bound by
/// the command window, so without a cap a peer that withholds Data-Out grows memory without limit.
const MAX_DEFERRED_PDUS: usize = 64;
/// Largest login PDU: the RFC 7143 default segment size, far more than any initiator's keys. Anyone on this
/// machine can send one, so it is refused before memory is set aside for it.
const MAX_LOGIN_DATA: usize = 8 * 1024;
/// Largest PDU after login: what we declare as our MaxRecvDataSegmentLength.
const MAX_SESSION_DATA: usize = TARGET_MAX_RECV_DATA_SEGMENT_LENGTH as usize;
const NO_TAG: u32 = 0xffff_ffff;
const STAGE_FULL_FEATURE: u8 = 3;
const LOGIN_TRANSIT: u8 = 0x80;
const STATUS_GOOD: u8 = 0x00;
const STATUS_CHECK_CONDITION: u8 = 0x02;
const DATA_IN_STATUS: u8 = 0x01;
const RESIDUAL_OVERFLOW: u8 = 0x04;
const RESIDUAL_UNDERFLOW: u8 = 0x02;
const REJECT_COMMAND_NOT_SUPPORTED: u8 = 0x05;

/// What the target tells initiators about itself.
pub struct Target {
    pub iqn: String,
    /// The LUN's unit serial number (VPD 0x80).
    pub serial: String,
    /// TargetAddress value: `ip:port,tpgt`.
    pub address: String,
    /// What a normal session must prove at login.
    chap: Chap,
    next_tsih: AtomicU16,
}

impl Target {
    pub fn new(iqn: &str, serial: &str, address: String, chap: Chap) -> Self {
        Self {
            iqn: iqn.to_owned(),
            serial: serial.to_owned(),
            address,
            chap,
            next_tsih: AtomicU16::new(1),
        }
    }

    fn allocate_tsih(&self) -> u16 {
        // TSIH 0 means "new session" on the wire, so skip it on wrap.
        loop {
            let tsih = self.next_tsih.fetch_add(1, Ordering::Relaxed);
            if tsih != 0 {
                return tsih;
            }
        }
    }
}

pub struct Connection<R, W, D> {
    reader: R,
    writer: W,
    target: Arc<Target>,
    device: Arc<Mutex<D>>,
    params: Params,
    stat_sn: u32,
    exp_cmd_sn: u32,
    next_ttt: u32,
    deferred: VecDeque<Pdu>,
}

impl<R: Read, W: Write, D: BlockDevice> Connection<R, W, D> {
    pub fn new(reader: R, writer: W, target: Arc<Target>, device: Arc<Mutex<D>>) -> Self {
        Self {
            reader,
            writer,
            target,
            device,
            params: Params::default(),
            stat_sn: 0,
            exp_cmd_sn: 0,
            next_ttt: 1,
            deferred: VecDeque::new(),
        }
    }

    /// Serves the connection; returns when the initiator logs out or hangs up. `on_authenticated` gets the
    /// reader once the peer has proved the CHAP secret; a discovery session proves nothing, so never then.
    pub fn run(
        mut self,
        on_authenticated: impl FnOnce(&mut R) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(session_type) = self.login()? else {
            return Ok(());
        };
        if session_type == SessionType::Normal {
            on_authenticated(&mut self.reader)?;
            self.device().logged_in()?;
        }
        loop {
            let pdu = match self.next_pdu() {
                Ok(pdu) => pdu,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            if !pdu.is_immediate() && carries_cmd_sn(pdu.opcode()) {
                self.exp_cmd_sn = pdu.cmd_sn().wrapping_add(1);
            }
            match pdu.opcode() {
                opcode::SCSI_COMMAND if session_type == SessionType::Normal => {
                    self.scsi_command(&pdu)?;
                }
                opcode::NOP_OUT => self.nop_out(&pdu)?,
                opcode::TEXT_REQUEST => self.text_request(&pdu)?,
                opcode::TASK_MGMT_REQUEST => self.task_management(&pdu)?,
                opcode::LOGOUT_REQUEST => return self.logout(&pdu),
                _ => self.reject(&pdu)?,
            }
        }
    }

    /// Runs the login phase. `None` means the connection should close.
    fn login(&mut self) -> io::Result<Option<SessionType>> {
        let mut negotiation = Negotiation::default();
        let mut exchange = chap::Exchange::default();
        let mut first = true;
        loop {
            let request = match Pdu::read_limited(&mut self.reader, MAX_LOGIN_DATA) {
                Ok(pdu) => pdu,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            };
            if request.opcode() != opcode::LOGIN_REQUEST {
                eprintln!(
                    "expected a login request, got opcode {:#04x}",
                    request.opcode()
                );
                return Ok(None);
            }
            if first {
                self.stat_sn = request.u32_at(28);
                self.exp_cmd_sn = request.cmd_sn();
            }
            let offered = text::parse(&request.data);
            let current = request.flags() >> 2 & 0x03;
            let answered = self.answer_login(
                &mut negotiation,
                &mut exchange,
                first,
                current,
                request.flags() & LOGIN_TRANSIT != 0,
                &offered,
            );
            first = false;

            // Echo T, CSG and NSG, unless the transit is held: then T=0 and the stage stays.
            let flags = match answered {
                Ok((_, true)) => request.flags() & (LOGIN_TRANSIT | 0x0f),
                _ => current << 2,
            };
            let answered = answered.map(|(keys, _)| keys);
            let mut response = Pdu::new(opcode::LOGIN_RESPONSE);
            response.bhs[1] = flags;
            response.bhs[8..16].copy_from_slice(&request.bhs[8..16]);
            response.set_u32(16, request.itt());

            let mut keys = match answered {
                Ok(keys) => keys,
                Err(failure) => {
                    eprintln!("login refused: {failure:?} for {offered:?}");
                    let (class, detail) = failure.status();
                    response.bhs[1] = 0;
                    response.bhs[36] = class;
                    response.bhs[37] = detail;
                    self.send_status(response)?;
                    return Ok(None);
                }
            };
            let entering_full_feature =
                flags & LOGIN_TRANSIT != 0 && flags & 0x03 == STAGE_FULL_FEATURE;
            if entering_full_feature {
                keys.extend(negotiation.closing_keys());
                if response.u16_at(14) == 0 {
                    let tsih = self.target.allocate_tsih();
                    response.set_u16(14, tsih);
                }
            }
            response.data = text::encode(&keys);
            self.send_status(response)?;
            if entering_full_feature {
                self.params = negotiation.params;
                eprintln!(
                    "login: {} ({:?} session)",
                    negotiation.initiator_name.as_deref().unwrap_or("?"),
                    negotiation.session_type
                );
                return Ok(Some(negotiation.session_type));
            }
        }
    }

    /// Answers one login request's keys, and says whether its transit (if any) is granted.
    fn answer_login(
        &self,
        negotiation: &mut Negotiation,
        exchange: &mut chap::Exchange,
        first: bool,
        current: u8,
        transit: bool,
        offered: &[(String, String)],
    ) -> Result<(text::Pairs, bool), LoginFailure> {
        let (chap_keys, other_keys): (text::Pairs, text::Pairs) = offered
            .iter()
            .cloned()
            .partition(|(key, _)| key.starts_with("CHAP_"));
        let mut keys = negotiation.answer(&other_keys)?;
        if first {
            negotiation.check_identity(&self.target.iqn)?;
        }
        if !chap_keys.is_empty() {
            if current != STAGE_SECURITY || !negotiation.chap_chosen() {
                return Err(LoginFailure::AuthenticationFailed);
            }
            keys.extend(exchange.answer(&self.target.chap, &chap_keys)?);
        }
        let granted = negotiation.grant_transit(current, transit, exchange.is_authenticated())?;
        Ok((keys, granted))
    }

    fn scsi_command(&mut self, command: &Pdu) -> io::Result<()> {
        let mut cdb = [0; 16];
        cdb.copy_from_slice(&command.bhs[32..48]);
        let expected = command.u32_at(20) as usize;
        let capacity = self.device().block_count();
        let outcome = match scsi::parse(&cdb) {
            Err(sense) => Err(sense),
            Ok(Command::Read { lba, blocks }) => {
                scsi::check_range(lba, blocks, capacity).and_then(|()| self.read(lba, blocks))
            }
            Ok(Command::Write { lba, blocks }) => {
                let len = blocks as usize * BLOCK_SIZE;
                match scsi::check_range(lba, blocks, capacity) {
                    Ok(()) if len == expected => {
                        let data = self.receive_write_data(command, len)?;
                        self.write(lba, &data).map(|()| Vec::new())
                    }
                    Ok(()) => Err(Sense::INVALID_FIELD_IN_CDB),
                    Err(sense) => Err(sense),
                }
            }
            Ok(Command::SynchronizeCache) => self
                .device()
                .flush()
                .map(|()| Vec::new())
                .map_err(|e| device_error("flush", e, Sense::WRITE_ERROR)),
            Ok(Command::Query(query)) => query.reply(
                capacity,
                scsi::Identity {
                    serial: &self.target.serial,
                    iqn: &self.target.iqn,
                },
            ),
        };
        match outcome {
            Ok(data) if command.flags() & 0x40 != 0 => self.send_data_in(command, &data, expected),
            Ok(_) => self.send_response(command, STATUS_GOOD, None),
            Err(sense) => self.send_response(command, STATUS_CHECK_CONDITION, Some(sense)),
        }
    }

    fn read(&self, lba: u64, blocks: u32) -> Result<Vec<u8>, Sense> {
        let mut data = vec![0; blocks as usize * BLOCK_SIZE];
        self.device()
            .read_blocks(lba, &mut data)
            .map_err(|e| device_error("read", e, Sense::UNRECOVERED_READ_ERROR))?;
        Ok(data)
    }

    fn write(&self, lba: u64, data: &[u8]) -> Result<(), Sense> {
        self.device()
            .write_blocks(lba, data)
            .map_err(|e| device_error("write", e, Sense::WRITE_ERROR))
    }

    /// Collects a write's data: immediate data first, then one R2T per burst for the rest.
    fn receive_write_data(&mut self, command: &Pdu, len: usize) -> io::Result<Vec<u8>> {
        let mut data = vec![0; len];
        let immediate = command.data.len().min(len);
        data[..immediate].copy_from_slice(&command.data[..immediate]);
        let burst = self.params.max_burst_length as usize;
        let mut received = immediate;
        let mut r2t_sn = 0;
        while received < len {
            let wanted = burst.min(len - received);
            let ttt = self.next_ttt;
            self.next_ttt = self.next_ttt.wrapping_add(1).max(1);
            let mut r2t = Pdu::new(opcode::R2T);
            r2t.bhs[1] = FLAG_FINAL;
            r2t.set_lun(command.lun());
            r2t.set_u32(16, command.itt());
            r2t.set_u32(20, ttt);
            r2t.set_u32(36, r2t_sn);
            r2t.set_u32(40, received as u32);
            r2t.set_u32(44, wanted as u32);
            self.send_without_status(r2t)?;
            r2t_sn += 1;
            loop {
                let pdu = Pdu::read_limited(&mut self.reader, MAX_SESSION_DATA)?;
                if pdu.opcode() != opcode::DATA_OUT || pdu.itt() != command.itt() {
                    if self.deferred.len() == MAX_DEFERRED_PDUS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("more than {MAX_DEFERRED_PDUS} PDUs queued behind a write"),
                        ));
                    }
                    self.deferred.push_back(pdu);
                    continue;
                }
                let offset = pdu.u32_at(40) as usize;
                let Some(slot) = data.get_mut(offset..offset + pdu.data.len()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Data-Out at {offset} overruns a {len}-byte write"),
                    ));
                };
                slot.copy_from_slice(&pdu.data);
                if pdu.is_final() {
                    break;
                }
            }
            received += wanted;
        }
        Ok(data)
    }

    /// Sends read data, split by the initiator's segment size and our burst size, with the
    /// status folded into the last Data-In.
    fn send_data_in(&mut self, command: &Pdu, data: &[u8], expected: usize) -> io::Result<()> {
        let payload = &data[..data.len().min(expected)];
        if payload.is_empty() {
            return self.send_response(command, STATUS_GOOD, None);
        }
        let (residual_flag, residual) = residual(expected, data.len());
        let segment = self.params.max_send_data_segment_length as usize;
        let burst = self.params.max_burst_length as usize;
        let mut offset = 0;
        let mut data_sn = 0;
        while offset < payload.len() {
            let end = offset
                + segment
                    .min(payload.len() - offset)
                    .min(burst - offset % burst);
            let last = end == payload.len();
            let mut pdu = Pdu::new(opcode::DATA_IN);
            if last || end.is_multiple_of(burst) {
                pdu.bhs[1] = FLAG_FINAL;
            }
            pdu.set_lun(command.lun());
            pdu.set_u32(16, command.itt());
            pdu.set_u32(20, NO_TAG);
            pdu.set_u32(36, data_sn);
            pdu.set_u32(40, offset as u32);
            pdu.data = payload[offset..end].to_vec();
            if last {
                pdu.bhs[1] |= DATA_IN_STATUS | residual_flag;
                pdu.bhs[3] = STATUS_GOOD;
                pdu.set_u32(44, residual);
                self.send_status(pdu)?;
            } else {
                self.send_without_status(pdu)?;
            }
            offset = end;
            data_sn += 1;
        }
        Ok(())
    }

    fn send_response(&mut self, command: &Pdu, status: u8, sense: Option<Sense>) -> io::Result<()> {
        let mut response = Pdu::new(opcode::SCSI_RESPONSE);
        response.bhs[1] = FLAG_FINAL;
        response.bhs[3] = status;
        response.set_u32(16, command.itt());
        if let Some(sense) = sense {
            let sense = sense.fixed_format();
            response.data = (sense.len() as u16).to_be_bytes().to_vec();
            response.data.extend_from_slice(&sense);
        }
        self.send_status(response)
    }

    fn nop_out(&mut self, ping: &Pdu) -> io::Result<()> {
        // ITT 0xffffffff is the initiator answering a ping of ours; we never ping.
        if ping.itt() == NO_TAG {
            return Ok(());
        }
        let mut pong = Pdu::new(opcode::NOP_IN);
        pong.bhs[1] = FLAG_FINAL;
        pong.set_lun(ping.lun());
        pong.set_u32(16, ping.itt());
        pong.set_u32(20, NO_TAG);
        pong.data = ping.data.clone();
        self.send_status(pong)
    }

    fn text_request(&mut self, request: &Pdu) -> io::Result<()> {
        let mut answers = text::Pairs::new();
        for (key, value) in text::parse(&request.data) {
            if key == "SendTargets"
                && (value == "All" || value.is_empty() || value == self.target.iqn)
            {
                answers.push(("TargetName".to_owned(), self.target.iqn.clone()));
                answers.push(("TargetAddress".to_owned(), self.target.address.clone()));
            } else {
                answers.push((key, "NotUnderstood".to_owned()));
            }
        }
        let mut response = Pdu::new(opcode::TEXT_RESPONSE);
        response.bhs[1] = FLAG_FINAL;
        response.set_u32(16, request.itt());
        response.set_u32(20, NO_TAG);
        response.data = text::encode(&answers);
        self.send_status(response)
    }

    /// Commands run to completion before the next is read, so there is never a task to abort
    /// or reset: every task management function reports "function complete".
    fn task_management(&mut self, request: &Pdu) -> io::Result<()> {
        let mut response = Pdu::new(opcode::TASK_MGMT_RESPONSE);
        response.bhs[1] = FLAG_FINAL;
        response.set_u32(16, request.itt());
        self.send_status(response)
    }

    fn logout(&mut self, request: &Pdu) -> io::Result<()> {
        let mut response = Pdu::new(opcode::LOGOUT_RESPONSE);
        response.bhs[1] = FLAG_FINAL;
        response.set_u32(16, request.itt());
        self.send_status(response)
    }

    fn reject(&mut self, request: &Pdu) -> io::Result<()> {
        eprintln!("rejecting opcode {:#04x}", request.opcode());
        let mut response = Pdu::new(opcode::REJECT);
        response.bhs[1] = FLAG_FINAL;
        response.bhs[2] = REJECT_COMMAND_NOT_SUPPORTED;
        response.set_u32(16, NO_TAG);
        response.data = request.bhs.to_vec();
        self.send_status(response)
    }

    fn next_pdu(&mut self) -> io::Result<Pdu> {
        match self.deferred.pop_front() {
            Some(pdu) => Ok(pdu),
            None => Pdu::read_limited(&mut self.reader, MAX_SESSION_DATA),
        }
    }

    /// Sends a PDU that carries status, so it takes the next StatSN.
    fn send_status(&mut self, mut pdu: Pdu) -> io::Result<()> {
        pdu.set_u32(24, self.stat_sn);
        self.stat_sn = self.stat_sn.wrapping_add(1);
        self.send_without_status(pdu)
    }

    fn send_without_status(&mut self, mut pdu: Pdu) -> io::Result<()> {
        if pdu.opcode() == opcode::R2T {
            pdu.set_u32(24, self.stat_sn);
        }
        pdu.set_u32(28, self.exp_cmd_sn);
        pdu.set_u32(32, self.exp_cmd_sn.wrapping_add(COMMAND_WINDOW - 1));
        pdu.write_to(&mut self.writer)?;
        self.writer.flush()
    }

    fn device(&self) -> MutexGuard<'_, D> {
        // A panic mid-I/O leaves the file no worse than a crash would; keep serving.
        self.device.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn carries_cmd_sn(op: u8) -> bool {
    matches!(
        op,
        opcode::NOP_OUT
            | opcode::SCSI_COMMAND
            | opcode::TASK_MGMT_REQUEST
            | opcode::TEXT_REQUEST
            | opcode::LOGOUT_REQUEST
    )
}

fn device_error(action: &str, error: io::Error, sense: Sense) -> Sense {
    eprintln!("device {action} failed: {error}");
    sense
}

/// Residual flag and count when `actual` bytes meet an expected transfer of `expected`.
fn residual(expected: usize, actual: usize) -> (u8, u32) {
    match actual.cmp(&expected) {
        std::cmp::Ordering::Greater => (RESIDUAL_OVERFLOW, (actual - expected) as u32),
        std::cmp::Ordering::Less => (RESIDUAL_UNDERFLOW, (expected - actual) as u32),
        std::cmp::Ordering::Equal => (0, 0),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
    use std::thread;

    pub const IQN: &str = "iqn.2026-12.local.vvault:test";
    const ITT: u32 = 7;

    pub struct OneBlock;

    impl BlockDevice for OneBlock {
        fn block_count(&self) -> u64 {
            1
        }
        fn read_blocks(&mut self, _: u64, _: &mut [u8]) -> io::Result<()> {
            Ok(())
        }
        fn write_blocks(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn chap() -> Chap {
        Chap {
            username: IQN.to_owned(),
            secret: zeroize::Zeroizing::new("0123456789abcdef".to_owned()),
        }
    }

    pub fn login_request(client: &mut TcpStream, flags: u8, keys: &[(&str, &str)]) -> text::Pairs {
        let mut login = Pdu::new(opcode::LOGIN_REQUEST);
        login.set_immediate();
        login.bhs[1] = flags;
        login.data = text::encode(
            &keys
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<text::Pairs>(),
        );
        login.write_to(client).unwrap();
        let response = Pdu::read_from(client).unwrap();
        assert_eq!(response.bhs[36], 0, "login refused");
        text::parse(&response.data)
    }

    /// Logs in over CHAP straight from the security stage to full feature phase.
    pub fn chap_login(client: &mut TcpStream) {
        login_request(
            client,
            0,
            &[
                ("InitiatorName", "iqn.test:client"),
                ("SessionType", "Normal"),
                ("TargetName", IQN),
                ("AuthMethod", "CHAP"),
            ],
        );
        let challenge = login_request(client, 0, &[("CHAP_A", "5")]);
        let get = |key: &str| challenge.iter().find(|(k, _)| k == key).unwrap().1.clone();
        let id: u8 = get("CHAP_I").parse().unwrap();
        let c = chap::decode_hex(&get("CHAP_C")).unwrap();
        let answer = chap::encode_hex(&chap::response(id, chap().secret.as_bytes(), &c));
        login_request(
            client,
            LOGIN_TRANSIT | STAGE_FULL_FEATURE,
            &[("CHAP_N", IQN), ("CHAP_R", &answer)],
        );
    }

    /// Runs a session that logs in, starts a one-block write and sends `pings` NOP-Outs before
    /// the write's Data-Out.
    fn write_with_pings_before_data(pings: usize) -> io::Result<()> {
        let mut write = Pdu::new(opcode::SCSI_COMMAND);
        write.bhs[1] = FLAG_FINAL | 0x20;
        write.set_u32(16, ITT);
        write.set_u32(20, BLOCK_SIZE as u32);
        write.bhs[32] = 0x2a;
        write.bhs[40] = 1;
        let mut ping = Pdu::new(opcode::NOP_OUT);
        ping.set_immediate();
        ping.bhs[1] = FLAG_FINAL;
        ping.set_u32(16, ITT + 1);
        let mut data_out = Pdu::new(opcode::DATA_OUT);
        data_out.bhs[1] = FLAG_FINAL;
        data_out.set_u32(16, ITT);
        data_out.data = vec![0; BLOCK_SIZE];

        let mut wire = Vec::new();
        write.write_to(&mut wire)?;
        for _ in 0..pings {
            ping.write_to(&mut wire)?;
        }
        data_out.write_to(&mut wire)?;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            let target = Arc::new(Target::new(IQN, "test", String::new(), chap()));
            let device = Arc::new(Mutex::new(OneBlock));
            Connection::new(
                io::BufReader::new(stream.try_clone()?),
                stream,
                target,
                device,
            )
            .run(|_| Ok(()))
        });
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
        chap_login(&mut client);
        client.write_all(&wire)?;
        client.shutdown(Shutdown::Write)?;
        server.join().unwrap()
    }

    #[test]
    fn deferring_up_to_the_cap_completes_the_write() {
        write_with_pings_before_data(MAX_DEFERRED_PDUS).unwrap();
    }

    #[test]
    fn deferring_past_the_cap_ends_the_connection() {
        let error = write_with_pings_before_data(MAX_DEFERRED_PDUS + 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("queued behind a write"));
    }
}
