mod receive;
mod send;

use std::io::Read;

use anyhow::{bail, ensure, Result};

use super::CHECKPOINT_BYTES;
pub(super) use receive::receive;
pub(super) use send::send;

const DENSE: u8 = 0;
const EXTENTS: u8 = 1;
const HOLE: u64 = 1 << 63;
const MAX_FRAMES: usize = 8192;
const MAX_LOGICAL: u64 = 1 << 40;

pub(super) fn read_header(input: &mut impl Read, size: u64, offset: u64) -> Result<Option<u64>> {
    ensure!(offset <= size, "Invalid sparse payload offset");
    let mut mode = [0; 1];
    input.read_exact(&mut mode)?;
    match mode[0] {
        DENSE => Ok(None),
        EXTENTS => {
            ensure!(size <= MAX_LOGICAL, "Sparse file exceeds the logical size limit");
            let mut field = [0; 8];
            input.read_exact(&mut field)?;
            let bytes = u64::from_be_bytes(field);
            ensure!(bytes < size - offset, "Sparse payload does not contain a hole");
            Ok(Some(bytes))
        },
        _ => bail!("Unknown sparse file body mode"),
    }
}
