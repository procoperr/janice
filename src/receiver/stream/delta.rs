mod receive;
mod send;

pub(super) use receive::{offer, receive};
pub(super) use send::send;

const MIN_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BYTES: u64 = 1 << 40;
const MIN_BLOCK: u64 = 64 * 1024;
const MAX_BLOCKS: u64 = 8192;
const FINGERPRINT_BYTES: usize = 32;
const DENSE: u8 = 0;
const BLOCKS: u8 = 1;

struct Layout {
    bytes: u64,
    block: u64,
}

impl Layout {
    fn new(bytes: u64) -> Self {
        let block = bytes.div_ceil(MAX_BLOCKS).next_power_of_two().max(MIN_BLOCK);
        Self { bytes, block }
    }

    fn count(&self) -> usize {
        self.bytes.div_ceil(self.block) as usize
    }

    fn lengths(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.count()).map(|index| (self.bytes - index as u64 * self.block).min(self.block))
    }
}
