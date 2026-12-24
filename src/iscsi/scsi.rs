//! SCSI command set for one direct-access LUN: CDB parsing and the replies that need no I/O.
//! Unsupported commands get CHECK CONDITION / ILLEGAL REQUEST, which Windows tolerates.

use crate::block::BLOCK_SIZE;

const VENDOR: &[u8; 8] = b"RSVAULT ";
const PRODUCT: &[u8; 16] = b"VAULT DISK      ";
const REVISION: &[u8; 4] = b"0001";
const SUPPORTED_VPD_PAGES: [u8; 3] = [0x00, 0x80, 0x83];
const PAGE_CACHING: u8 = 0x08;
const PAGE_CONTROL: u8 = 0x0a;
const PAGE_ALL: u8 = 0x3f;
const CODE_SET_ASCII: u8 = 0x02;
const CODE_SET_UTF8: u8 = 0x03;
const DESIGNATOR_T10_VENDOR: u8 = 0x01;
/// Designator type 8 with association 2 (the SCSI target device).
const DESIGNATOR_SCSI_NAME_OF_TARGET: u8 = 0x28;

/// How the LUN names itself in VPD pages 0x80 and 0x83, so Windows tells one vault's disk from another's.
#[derive(Clone, Copy, Debug)]
pub struct Identity<'a> {
    /// ASCII unit serial number. Every local account can read it.
    pub serial: &'a str,
    pub iqn: &'a str,
}

/// Sense key plus additional sense code and qualifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl Sense {
    pub const INVALID_OPCODE: Self = Self::illegal_request(0x20);
    pub const INVALID_FIELD_IN_CDB: Self = Self::illegal_request(0x24);
    pub const LBA_OUT_OF_RANGE: Self = Self::illegal_request(0x21);
    pub const UNRECOVERED_READ_ERROR: Self = Self {
        key: 0x03,
        asc: 0x11,
        ascq: 0,
    };
    pub const WRITE_ERROR: Self = Self {
        key: 0x03,
        asc: 0x0c,
        ascq: 0,
    };

    const fn illegal_request(asc: u8) -> Self {
        Self {
            key: 0x05,
            asc,
            ascq: 0,
        }
    }

    /// Fixed-format sense data (SPC-4 §4.5.3).
    pub fn fixed_format(self) -> [u8; 18] {
        let mut sense = [0; 18];
        sense[0] = 0x70;
        sense[2] = self.key;
        sense[7] = 10;
        sense[12] = self.asc;
        sense[13] = self.ascq;
        sense
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Read { lba: u64, blocks: u32 },
    Write { lba: u64, blocks: u32 },
    SynchronizeCache,
    Query(Query),
}

/// Commands answered from the disk geometry alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    TestUnitReady,
    RequestSense {
        allocation: usize,
    },
    Inquiry {
        vpd_page: Option<u8>,
        allocation: usize,
    },
    ReadCapacity10,
    ReadCapacity16 {
        allocation: usize,
    },
    ReportLuns {
        allocation: usize,
    },
    ModeSense {
        page: u8,
        allocation: usize,
        long_header: bool,
    },
}

pub fn parse(cdb: &[u8; 16]) -> Result<Command, Sense> {
    let be16 = |at: usize| usize::from(u16::from_be_bytes([cdb[at], cdb[at + 1]]));
    let be32 = |at: usize| u32::from_be_bytes([cdb[at], cdb[at + 1], cdb[at + 2], cdb[at + 3]]);
    let be64 = |at: usize| u64::from(be32(at)) << 32 | u64::from(be32(at + 4));
    let query = |q| Ok(Command::Query(q));
    match cdb[0] {
        0x00 => query(Query::TestUnitReady),
        0x03 => query(Query::RequestSense {
            allocation: usize::from(cdb[4]),
        }),
        0x12 => {
            let evpd = cdb[1] & 0x01 != 0;
            if !evpd && cdb[2] != 0 {
                return Err(Sense::INVALID_FIELD_IN_CDB);
            }
            query(Query::Inquiry {
                vpd_page: evpd.then_some(cdb[2]),
                allocation: be16(3),
            })
        }
        0x1a => query(Query::ModeSense {
            page: cdb[2] & 0x3f,
            allocation: usize::from(cdb[4]),
            long_header: false,
        }),
        0x5a => query(Query::ModeSense {
            page: cdb[2] & 0x3f,
            allocation: be16(7),
            long_header: true,
        }),
        0x25 => query(Query::ReadCapacity10),
        0x9e if cdb[1] & 0x1f == 0x10 => query(Query::ReadCapacity16 {
            allocation: be32(10) as usize,
        }),
        0xa0 => query(Query::ReportLuns {
            allocation: be32(6) as usize,
        }),
        0x28 => Ok(Command::Read {
            lba: u64::from(be32(2)),
            blocks: be16(7) as u32,
        }),
        0x88 => Ok(Command::Read {
            lba: be64(2),
            blocks: be32(10),
        }),
        0x2a => Ok(Command::Write {
            lba: u64::from(be32(2)),
            blocks: be16(7) as u32,
        }),
        0x8a => Ok(Command::Write {
            lba: be64(2),
            blocks: be32(10),
        }),
        0x35 | 0x91 => Ok(Command::SynchronizeCache),
        _ => Err(Sense::INVALID_OPCODE),
    }
}

/// Fails when `blocks` at `lba` run past the end of a `capacity`-block disk.
pub fn check_range(lba: u64, blocks: u32, capacity: u64) -> Result<(), Sense> {
    match lba.checked_add(u64::from(blocks)) {
        Some(end) if end <= capacity => Ok(()),
        _ => Err(Sense::LBA_OUT_OF_RANGE),
    }
}

impl Query {
    /// Data-In payload for a disk of `capacity` blocks, cut to the allocation length.
    pub fn reply(self, capacity: u64, identity: Identity) -> Result<Vec<u8>, Sense> {
        let (mut data, allocation) = match self {
            Self::TestUnitReady => return Ok(Vec::new()),
            Self::RequestSense { allocation } => {
                let no_sense = Sense {
                    key: 0,
                    asc: 0,
                    ascq: 0,
                };
                (no_sense.fixed_format().to_vec(), allocation)
            }
            Self::Inquiry {
                vpd_page: None,
                allocation,
            } => (standard_inquiry(), allocation),
            Self::Inquiry {
                vpd_page: Some(page),
                allocation,
            } => (vpd(page, identity)?, allocation),
            Self::ReadCapacity10 => {
                let last = u32::try_from(capacity - 1).unwrap_or(u32::MAX);
                let mut data = last.to_be_bytes().to_vec();
                data.extend_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
                (data, 8)
            }
            Self::ReadCapacity16 { allocation } => {
                let mut data = vec![0; 32];
                data[..8].copy_from_slice(&(capacity - 1).to_be_bytes());
                data[8..12].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
                (data, allocation)
            }
            Self::ReportLuns { allocation } => {
                // One LUN, number 0: list length 8, then the 8-byte LUN.
                let mut data = vec![0; 16];
                data[3] = 8;
                (data, allocation)
            }
            Self::ModeSense {
                page,
                allocation,
                long_header,
            } => (mode_sense(page, long_header)?, allocation),
        };
        data.truncate(allocation);
        Ok(data)
    }
}

fn standard_inquiry() -> Vec<u8> {
    let mut data = vec![0; 36];
    data[2] = 0x06; // SPC-4
    data[3] = 0x02; // response data format
    data[4] = 36 - 5;
    data[7] = 0x02; // CmdQue
    data[8..16].copy_from_slice(VENDOR);
    data[16..32].copy_from_slice(PRODUCT);
    data[32..36].copy_from_slice(REVISION);
    data
}

fn designator(code_set: u8, kind: u8, id: &[u8]) -> Vec<u8> {
    let mut designator = vec![code_set, kind, 0x00, id.len() as u8];
    designator.extend_from_slice(id);
    designator
}

fn vpd(page: u8, identity: Identity) -> Result<Vec<u8>, Sense> {
    let body = match page {
        0x00 => SUPPORTED_VPD_PAGES.to_vec(),
        0x80 => identity.serial.as_bytes().to_vec(),
        0x83 => {
            // T10 vendor ID (ASCII, the LU), then the target's SCSI name string: UTF-8, null terminated and
            // padded with nulls to a multiple of 4 (SPC-4 §7.8.6.11).
            let mut vendor_id = VENDOR.to_vec();
            vendor_id.extend_from_slice(identity.serial.as_bytes());
            let mut name = identity.iqn.as_bytes().to_vec();
            name.resize((name.len() + 4) & !3, 0);
            let mut body = designator(CODE_SET_ASCII, DESIGNATOR_T10_VENDOR, &vendor_id);
            body.extend(designator(
                CODE_SET_UTF8,
                DESIGNATOR_SCSI_NAME_OF_TARGET,
                &name,
            ));
            body
        }
        _ => return Err(Sense::INVALID_FIELD_IN_CDB),
    };
    let mut data = vec![0x00, page];
    data.extend_from_slice(&(body.len() as u16).to_be_bytes());
    data.extend_from_slice(&body);
    Ok(data)
}

fn mode_sense(page: u8, long_header: bool) -> Result<Vec<u8>, Sense> {
    // Caching page reports write cache off; control page all defaults.
    let caching = [PAGE_CACHING, 0x12].into_iter().chain([0; 0x12]);
    let control = [PAGE_CONTROL, 0x0a].into_iter().chain([0; 0x0a]);
    let pages: Vec<u8> = match page {
        PAGE_CACHING => caching.collect(),
        PAGE_CONTROL => control.collect(),
        PAGE_ALL => caching.chain(control).collect(),
        _ => return Err(Sense::INVALID_FIELD_IN_CDB),
    };
    let mut data = if long_header {
        let mut header = vec![0; 8];
        header[..2].copy_from_slice(&((8 + pages.len() - 2) as u16).to_be_bytes());
        header
    } else {
        vec![(4 + pages.len() - 1) as u8, 0, 0, 0]
    };
    data.extend_from_slice(&pages);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDENTITY: Identity = Identity {
        serial: "photos",
        iqn: "iqn.2026-12.local.rsvault:photos",
    };

    fn cdb(bytes: &[u8]) -> [u8; 16] {
        let mut cdb = [0; 16];
        cdb[..bytes.len()].copy_from_slice(bytes);
        cdb
    }

    #[test]
    fn parses_read_and_write_cdbs() {
        let read10 = cdb(&[0x28, 0, 0x01, 0x02, 0x03, 0x04, 0, 0x00, 0x80, 0]);
        assert_eq!(
            parse(&read10),
            Ok(Command::Read {
                lba: 0x0102_0304,
                blocks: 128
            })
        );
        let write10 = cdb(&[0x2a, 0, 0, 0, 0, 0x10, 0, 0x01, 0x00, 0]);
        assert_eq!(
            parse(&write10),
            Ok(Command::Write {
                lba: 16,
                blocks: 256
            })
        );

        let mut read16 = cdb(&[0x88, 0, 0, 0, 0, 0x01, 0, 0, 0, 0x02]);
        read16[10..14].copy_from_slice(&65_536u32.to_be_bytes());
        assert_eq!(
            parse(&read16),
            Ok(Command::Read {
                lba: 0x1_0000_0002,
                blocks: 65_536
            })
        );
        let mut write16 = read16;
        write16[0] = 0x8a;
        assert_eq!(
            parse(&write16),
            Ok(Command::Write {
                lba: 0x1_0000_0002,
                blocks: 65_536
            })
        );
    }

    #[test]
    fn rejects_unknown_opcode_and_bad_inquiry() {
        assert_eq!(parse(&cdb(&[0x4d])), Err(Sense::INVALID_OPCODE));
        assert_eq!(
            parse(&cdb(&[0x12, 0, 0x80])),
            Err(Sense::INVALID_FIELD_IN_CDB)
        );
        assert_eq!(parse(&cdb(&[0x9e, 0x11])), Err(Sense::INVALID_OPCODE));
    }

    #[test]
    fn range_check_catches_overflow_and_end() {
        assert_eq!(check_range(0, 8, 8), Ok(()));
        assert_eq!(check_range(1, 8, 8), Err(Sense::LBA_OUT_OF_RANGE));
        assert_eq!(check_range(u64::MAX, 2, 8), Err(Sense::LBA_OUT_OF_RANGE));
    }

    #[test]
    fn read_capacity_reports_last_lba_and_block_size() {
        let capacity = 64 * 1024 * 1024 / BLOCK_SIZE as u64;
        let data = Query::ReadCapacity10.reply(capacity, IDENTITY).unwrap();
        assert_eq!(data, [0, 0x01, 0xff, 0xff, 0, 0, 0x02, 0x00]);

        let Ok(Command::Query(q)) = parse(&cdb(&[0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32]))
        else {
            panic!("READ CAPACITY(16) did not parse");
        };
        let data = q.reply(capacity, IDENTITY).unwrap();
        assert_eq!(data.len(), 32);
        assert_eq!(
            &data[..12],
            &[0, 0, 0, 0, 0, 0x01, 0xff, 0xff, 0, 0, 0x02, 0]
        );
    }

    #[test]
    fn inquiry_replies_are_well_formed_and_truncated() {
        let standard = Query::Inquiry {
            vpd_page: None,
            allocation: 96,
        };
        let data = standard.reply(1, IDENTITY).unwrap();
        assert_eq!(data.len(), 36);
        assert_eq!(&data[8..16], VENDOR);

        let short = Query::Inquiry {
            vpd_page: None,
            allocation: 5,
        };
        assert_eq!(short.reply(1, IDENTITY).unwrap().len(), 5);

        for page in SUPPORTED_VPD_PAGES {
            let data = Query::Inquiry {
                vpd_page: Some(page),
                allocation: 255,
            }
            .reply(1, IDENTITY)
            .unwrap();
            assert_eq!(data[1], page);
            assert_eq!(
                usize::from(u16::from_be_bytes([data[2], data[3]])),
                data.len() - 4
            );
        }
        let unsupported = Query::Inquiry {
            vpd_page: Some(0xb0),
            allocation: 255,
        };
        assert_eq!(
            unsupported.reply(1, IDENTITY),
            Err(Sense::INVALID_FIELD_IN_CDB)
        );
    }

    #[test]
    fn mode_sense_lengths_match_headers() {
        let six = Query::ModeSense {
            page: PAGE_ALL,
            allocation: 255,
            long_header: false,
        }
        .reply(1, IDENTITY)
        .unwrap();
        assert_eq!(usize::from(six[0]), six.len() - 1);
        assert_eq!(six[4], PAGE_CACHING);

        let ten = Query::ModeSense {
            page: PAGE_CACHING,
            allocation: 255,
            long_header: true,
        }
        .reply(1, IDENTITY)
        .unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([ten[0], ten[1]])),
            ten.len() - 2
        );
        assert_eq!(ten.len(), 8 + 20);
    }

    fn vpd_page(page: u8, allocation: usize) -> Vec<u8> {
        Query::Inquiry {
            vpd_page: Some(page),
            allocation,
        }
        .reply(1, IDENTITY)
        .unwrap()
    }

    #[test]
    fn unit_serial_page_is_the_serial() {
        assert_eq!(vpd_page(0x80, 255), b"\x00\x80\x00\x06photos");
        assert_eq!(vpd_page(0x80, 6), b"\x00\x80\x00\x06ph");
    }

    #[test]
    fn device_id_page_has_vendor_serial_and_padded_scsi_name() {
        let data = vpd_page(0x83, 255);
        // Header, then the T10 vendor ID designator: ASCII, type 1, length 8 + 6.
        let mut expected = vec![0x00, 0x83, 0x00, 0x00];
        expected.extend_from_slice(&[0x02, 0x01, 0x00, 14]);
        expected.extend_from_slice(b"RSVAULT photos");
        // The 32-byte IQN plus its null terminator pads to 36: UTF-8, type 8 of the target device.
        expected.extend_from_slice(&[0x03, 0x28, 0x00, 36]);
        expected.extend_from_slice(IDENTITY.iqn.as_bytes());
        expected.extend_from_slice(&[0; 4]);
        let body_len = (expected.len() - 4) as u16;
        expected[2..4].copy_from_slice(&body_len.to_be_bytes());
        assert_eq!(data, expected);
    }

    #[test]
    fn scsi_name_is_null_terminated_and_padded_to_four() {
        for iqn in ["iqn.a", "iqn.ab", "iqn.abc", "iqn.abcd"] {
            let identity = Identity { serial: "a", iqn };
            let data = Query::Inquiry {
                vpd_page: Some(0x83),
                allocation: 255,
            }
            .reply(1, identity)
            .unwrap();
            let name = &data[4 + 4 + 9..];
            assert_eq!(&name[..2], &[0x03, 0x28]);
            let len = usize::from(name[3]);
            assert_eq!(len % 4, 0);
            assert_eq!(name.len(), 4 + len);
            assert!(len > iqn.len());
            assert_eq!(&name[4..4 + iqn.len()], iqn.as_bytes());
            assert!(name[4 + iqn.len()..].iter().all(|&b| b == 0));
        }
    }
}
