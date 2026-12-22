//! iSCSI PDU framing (RFC 7143 §11). Digests are always negotiated off, so a PDU on the wire is the
//! 48-byte basic header segment, optional AHS, then the data segment padded to 4 bytes.

use std::io::{self, Read, Write};

pub const BHS_LEN: usize = 48;
/// The F bit, in byte 1 of every PDU type that has one.
pub const FLAG_FINAL: u8 = 0x80;
const FLAG_IMMEDIATE: u8 = 0x40;
/// Largest data segment the 24-bit length field can carry.
pub const MAX_DATA_SEGMENT: usize = 0x00ff_ffff;

pub mod opcode {
    pub const NOP_OUT: u8 = 0x00;
    pub const SCSI_COMMAND: u8 = 0x01;
    pub const TASK_MGMT_REQUEST: u8 = 0x02;
    pub const LOGIN_REQUEST: u8 = 0x03;
    pub const TEXT_REQUEST: u8 = 0x04;
    pub const DATA_OUT: u8 = 0x05;
    pub const LOGOUT_REQUEST: u8 = 0x06;
    pub const NOP_IN: u8 = 0x20;
    pub const SCSI_RESPONSE: u8 = 0x21;
    pub const TASK_MGMT_RESPONSE: u8 = 0x22;
    pub const LOGIN_RESPONSE: u8 = 0x23;
    pub const TEXT_RESPONSE: u8 = 0x24;
    pub const DATA_IN: u8 = 0x25;
    pub const LOGOUT_RESPONSE: u8 = 0x26;
    pub const R2T: u8 = 0x31;
    pub const REJECT: u8 = 0x3f;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pdu {
    pub bhs: [u8; BHS_LEN],
    pub data: Vec<u8>,
}

impl Pdu {
    pub fn new(opcode: u8) -> Self {
        let mut bhs = [0; BHS_LEN];
        bhs[0] = opcode;
        Self {
            bhs,
            data: Vec::new(),
        }
    }

    pub fn opcode(&self) -> u8 {
        self.bhs[0] & 0x3f
    }

    pub fn is_immediate(&self) -> bool {
        self.bhs[0] & FLAG_IMMEDIATE != 0
    }

    pub fn set_immediate(&mut self) {
        self.bhs[0] |= FLAG_IMMEDIATE;
    }

    pub fn flags(&self) -> u8 {
        self.bhs[1]
    }

    pub fn is_final(&self) -> bool {
        self.bhs[1] & FLAG_FINAL != 0
    }

    pub fn u16_at(&self, at: usize) -> u16 {
        u16::from_be_bytes([self.bhs[at], self.bhs[at + 1]])
    }

    pub fn u32_at(&self, at: usize) -> u32 {
        let b = &self.bhs;
        u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    pub fn set_u16(&mut self, at: usize, value: u16) {
        self.bhs[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    pub fn set_u32(&mut self, at: usize, value: u32) {
        self.bhs[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Initiator Task Tag.
    pub fn itt(&self) -> u32 {
        self.u32_at(16)
    }

    pub fn cmd_sn(&self) -> u32 {
        self.u32_at(24)
    }

    pub fn lun(&self) -> [u8; 8] {
        let mut lun = [0; 8];
        lun.copy_from_slice(&self.bhs[8..16]);
        lun
    }

    pub fn set_lun(&mut self, lun: [u8; 8]) {
        self.bhs[8..16].copy_from_slice(&lun);
    }

    /// Reads one PDU of any size the wire format allows. The target itself reads with [`Self::read_limited`].
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        Self::read_limited(reader, MAX_DATA_SEGMENT)
    }

    /// Reads one PDU, refusing one that declares more than `max_data` bytes of data before allocating for it.
    /// AHS is skipped because nothing this target supports needs it.
    pub fn read_limited(reader: &mut impl Read, max_data: usize) -> io::Result<Self> {
        let mut bhs = [0; BHS_LEN];
        reader.read_exact(&mut bhs)?;
        let ahs_len = usize::from(bhs[4]) * 4;
        let data_len = usize::from(bhs[5]) << 16 | usize::from(bhs[6]) << 8 | usize::from(bhs[7]);
        if data_len > max_data {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("PDU declares {data_len} data bytes, more than {max_data}"),
            ));
        }
        let mut rest = vec![0; ahs_len + data_len.next_multiple_of(4)];
        reader.read_exact(&mut rest)?;
        rest.truncate(ahs_len + data_len);
        let data = rest.split_off(ahs_len);
        Ok(Self { bhs, data })
    }

    /// Wire bytes with TotalAHSLength 0 and DataSegmentLength filled in from `data`.
    pub fn to_bytes(&self) -> Vec<u8> {
        assert!(self.data.len() <= MAX_DATA_SEGMENT, "data segment too long");
        let padded = BHS_LEN + self.data.len().next_multiple_of(4);
        let mut out = Vec::with_capacity(padded);
        out.extend_from_slice(&self.bhs);
        out[4] = 0;
        out[5..8].copy_from_slice(&(self.data.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&self.data);
        out.resize(padded, 0);
        out
    }

    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        writer.write_all(&self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_pads_data_and_sets_length() {
        let mut pdu = Pdu::new(opcode::TEXT_RESPONSE);
        pdu.set_u32(16, 0xdead_beef);
        pdu.data = b"abcde".to_vec();
        let bytes = pdu.to_bytes();
        assert_eq!(bytes.len(), BHS_LEN + 8);
        assert_eq!(&bytes[4..8], &[0, 0, 0, 5]);
        assert_eq!(&bytes[BHS_LEN + 5..], &[0, 0, 0]);
    }

    #[test]
    fn decode_round_trips_encode() {
        let mut pdu = Pdu::new(opcode::SCSI_COMMAND);
        pdu.set_immediate();
        pdu.bhs[1] = FLAG_FINAL | 0x20;
        pdu.set_lun([0, 1, 0, 0, 0, 0, 0, 0]);
        pdu.set_u32(24, 7);
        pdu.data = vec![9; 513];
        let decoded = Pdu::read_from(&mut pdu.to_bytes().as_slice()).unwrap();
        assert_eq!(decoded.data, pdu.data);
        assert_eq!(decoded.opcode(), opcode::SCSI_COMMAND);
        assert!(decoded.is_immediate() && decoded.is_final());
        assert_eq!(decoded.cmd_sn(), 7);
        assert_eq!(decoded.lun(), pdu.lun());
    }

    #[test]
    fn decode_skips_additional_header_segment() {
        let mut bytes = Pdu::new(opcode::SCSI_COMMAND).to_bytes();
        bytes[4] = 1;
        bytes[7] = 2;
        bytes.extend_from_slice(&[0xaa; 4]);
        bytes.extend_from_slice(&[1, 2, 0, 0]);
        let decoded = Pdu::read_from(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded.data, vec![1, 2]);
    }

    #[test]
    fn decode_refuses_data_over_the_limit_before_reading_it() {
        let mut pdu = Pdu::new(opcode::LOGIN_REQUEST);
        pdu.data = vec![1; 8];
        let bytes = pdu.to_bytes();
        assert_eq!(
            Pdu::read_limited(&mut bytes.as_slice(), 8).unwrap().data,
            pdu.data
        );
        let mut over = bytes.as_slice();
        let error = Pdu::read_limited(&mut over, 7).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(over.len(), 8, "the data was read");
    }

    #[test]
    fn decode_fails_on_truncated_input() {
        let bytes = [0u8; 20];
        assert!(Pdu::read_from(&mut bytes.as_slice()).is_err());
    }
}
