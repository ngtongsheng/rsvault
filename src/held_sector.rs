//! Keeps writes to sector 0 in memory while a new vault is formatted and checked. Without its partition table the file
//! still reads as never formatted, so a failure or crash halfway makes the next `on` start over instead of trusting it.

use std::io;

use crate::block::{BLOCK_SIZE, BlockDevice};

pub struct HeldSector<D> {
    device: D,
    /// Sector 0 as the initiator sees it, while it is held back.
    held: Option<Vec<u8>>,
}

impl<D: BlockDevice> HeldSector<D> {
    pub fn new(device: D) -> Self {
        Self { device, held: None }
    }

    /// From now on writes to sector 0 stay in memory.
    pub fn hold(&mut self) -> io::Result<()> {
        let mut sector = vec![0; BLOCK_SIZE];
        self.device.read_blocks(0, &mut sector)?;
        self.held = Some(sector);
        Ok(())
    }

    /// Writes the held sector to the device, after everything written before it.
    pub fn commit(&mut self) -> io::Result<()> {
        if let Some(sector) = &self.held {
            self.device.flush()?;
            self.device.write_blocks(0, sector)?;
            self.device.flush()?;
            self.held = None;
        }
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for HeldSector<D> {
    fn block_count(&self) -> u64 {
        self.device.block_count()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.device.read_blocks(lba, buf)?;
        if let Some(held) = &self.held
            && lba == 0
            && let Some(first) = buf.get_mut(..BLOCK_SIZE)
        {
            first.copy_from_slice(held);
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        if let Some(held) = &mut self.held
            && lba == 0
            && let Some((first, rest)) = buf.split_at_checked(BLOCK_SIZE)
        {
            if !rest.is_empty() {
                self.device.write_blocks(1, rest)?;
            }
            held.copy_from_slice(first);
            return Ok(());
        }
        self.device.write_blocks(lba, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.device.flush()
    }
}
