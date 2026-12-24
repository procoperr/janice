use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;

use anyhow::{ensure, Context, Result};

#[cfg(target_os = "linux")]
use super::DENSE;
use super::{Layout, BLOCKS, MAX_BYTES, MIN_BYTES};
use crate::hash::Hasher;

pub(in super::super) fn send(
    file: &mut File,
    replies: &mut impl Read,
    requests: &mut impl Write,
    buffer: &mut [u8],
    offset: u64,
    size: u64,
    sparse: bool,
) -> Result<Option<u64>> {
    let remaining = size.checked_sub(offset).context("Invalid delta source range")?;
    let mut field = [0; 8];
    replies.read_exact(&mut field)?;
    let offered = u64::from_be_bytes(field);
    if offered == 0 {
        return Ok(None);
    }
    ensure!(
        (MIN_BYTES..=MAX_BYTES).contains(&offered) && offered <= remaining,
        "Invalid delta overlap"
    );
    #[cfg(target_os = "linux")]
    if sparse && file.metadata()?.blocks().saturating_mul(512) < size {
        requests.write_all(&[DENSE])?;
        return Ok(None);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sparse;
    ensure!(!buffer.is_empty(), "Missing delta buffer");

    let layout = Layout::new(offered);
    file.seek(SeekFrom::Start(offset))?;
    requests.write_all(&[BLOCKS])?;
    for length in layout.lengths() {
        let mut block = (&mut *file).take(length);
        let mut hasher = Hasher::new();
        hasher.hash_reader(&mut block, buffer)?;
        ensure!(block.limit() == 0, "Source file ended early");
        requests.write_all(hasher.finalize().as_bytes())?;
    }
    requests.flush()?;

    let count = layout.count();
    let mut bitmap = vec![0; count.div_ceil(8)];
    replies.read_exact(&mut bitmap)?;
    let used = count % 8;
    ensure!(
        used == 0 || bitmap[bitmap.len() - 1] >> used == 0,
        "Invalid delta bitmap padding"
    );

    let mut start = offset;
    let mut literal = 0;
    let mut sent = 0;
    for (index, length) in layout.lengths().enumerate() {
        if bitmap[index / 8] & (1 << (index % 8)) == 0 {
            literal += length;
        } else {
            if literal != 0 {
                copy_exact(file, start, literal, requests)?;
                sent += literal;
            }
            start += literal + length;
            literal = 0;
        }
    }
    literal += remaining - offered;
    if literal != 0 {
        copy_exact(file, start, literal, requests)?;
    }
    Ok(Some(sent + literal))
}

fn copy_exact(file: &mut File, start: u64, length: u64, requests: &mut impl Write) -> Result<()> {
    file.seek(SeekFrom::Start(start))?;
    let copied = io::copy(&mut file.take(length), requests)?;
    ensure!(copied == length, "Source file ended early");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash_bytes;
    use crate::receiver::stream::delta::{FINGERPRINT_BYTES, MIN_BLOCK};

    #[test]
    fn sends_missing_blocks_and_suffix_after_a_resumed_offset() -> Result<()> {
        let offset = 31;
        let overlap = MIN_BYTES + 3;
        let tail = b"new tail";
        let size = offset + overlap + tail.len() as u64;
        let count = Layout::new(overlap).count();
        let mut file = tempfile::tempfile()?;
        file.set_len(size)?;
        let missing = vec![0x51; MIN_BLOCK as usize];
        file.seek(SeekFrom::Start(offset + 8 * MIN_BLOCK))?;
        file.write_all(&missing)?;
        file.seek(SeekFrom::Start(offset + MIN_BYTES))?;
        file.write_all(b"end")?;
        file.write_all(tail)?;

        let mut replies = overlap.to_be_bytes().to_vec();
        let bitmap_start = replies.len();
        replies.extend(std::iter::repeat_n(u8::MAX, count / 8));
        replies[bitmap_start + 1] &= !1;
        replies.push(0);
        let mut requests = Vec::new();
        let sent = send(
            &mut file,
            &mut replies.as_slice(),
            &mut requests,
            &mut [0; 8192],
            offset,
            size,
            false,
        )?;
        let fingerprints = &requests[1..1 + count * FINGERPRINT_BYTES];
        let mut blocks = fingerprints.chunks_exact(FINGERPRINT_BYTES);
        assert_eq!(sent, Some(MIN_BLOCK + 3 + tail.len() as u64));
        assert_eq!(requests[0], BLOCKS);
        assert_eq!(blocks.nth(8), Some(hash_bytes(&missing).as_bytes()));
        assert_eq!(blocks.last(), Some(hash_bytes(b"end").as_bytes()));
        assert_eq!(
            &requests[1 + count * FINGERPRINT_BYTES..],
            [missing.as_slice(), b"end", tail].concat()
        );
        Ok(())
    }

    #[test]
    fn declining_or_invalid_offers_do_not_emit_a_body_mode() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.seek(SeekFrom::Start(77))?;
        let mut requests = Vec::new();
        let mut buffer = [0; 8192];
        assert_eq!(
            send(
                &mut file,
                &mut [0; 8].as_slice(),
                &mut requests,
                &mut buffer,
                0,
                MIN_BYTES,
                false
            )?,
            None
        );
        for offered in [MIN_BYTES - 1, MIN_BYTES + 1, MAX_BYTES + 1] {
            assert!(send(
                &mut file,
                &mut offered.to_be_bytes().as_slice(),
                &mut requests,
                &mut buffer,
                0,
                MIN_BYTES,
                false,
            )
            .is_err());
        }
        assert!(requests.is_empty());
        assert_eq!(file.stream_position()?, 77);
        Ok(())
    }

    #[test]
    fn rejects_a_short_bitmap_or_nonzero_padding_before_sending_literals() -> Result<()> {
        let size = MIN_BYTES + 1;
        let count = Layout::new(size).count();
        let mut file = tempfile::tempfile()?;
        file.set_len(size)?;
        let mut replies = size.to_be_bytes().to_vec();
        replies.resize(replies.len() + count.div_ceil(8) - 1, 0);
        for bad in [replies.clone(), [replies.as_slice(), &[2]].concat()] {
            let mut requests = Vec::new();
            assert!(send(
                &mut file,
                &mut bad.as_slice(),
                &mut requests,
                &mut [0; 8192],
                0,
                size,
                false,
            )
            .is_err());
            assert_eq!(requests.len(), 1 + count * FINGERPRINT_BYTES);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sparse_source_uses_the_sparse_body_path_when_authorized() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        let size = MIN_BYTES;
        file.set_len(size)?;
        if file.metadata()?.blocks().saturating_mul(512) >= size {
            return Ok(());
        }
        let mut requests = Vec::new();
        let sent = send(
            &mut file,
            &mut size.to_be_bytes().as_slice(),
            &mut requests,
            &mut [0; 8192],
            0,
            size,
            true,
        )?;
        assert_eq!(sent, None);
        assert_eq!(requests, [DENSE]);
        Ok(())
    }
}
