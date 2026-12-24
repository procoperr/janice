use std::io::{self, Read};

use anyhow::{ensure, Context, Result};

use super::{CHECKPOINT_BYTES, HOLE, MAX_FRAMES, MAX_LOGICAL};
use crate::io::StagedFile;

pub(in super::super) fn receive(
    stage: &mut StagedFile,
    input: &mut impl Read,
    buffer: &mut [u8],
    offset: u64,
    size: u64,
    data_bytes: u64,
    mut checkpoint: impl FnMut(&mut StagedFile) -> Result<()>,
) -> Result<u64> {
    ensure!(offset <= size && size <= MAX_LOGICAL, "Invalid sparse payload size");
    ensure!(data_bytes <= size - offset, "Invalid sparse payload data size");
    ensure!(!buffer.is_empty(), "Missing sparse payload buffer");
    let mut position = offset;
    let mut data = data_bytes;
    let mut frames = 0;
    while position < size {
        let mut header = [0; 8];
        let mut unread = header.as_mut_slice();
        while !unread.is_empty() {
            match input.read(unread) {
                Ok(0) => return Ok(position),
                Ok(count) => unread = &mut unread[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }

        frames += 1;
        ensure!(frames <= MAX_FRAMES, "Sparse payload exceeds its frame limit");
        let frame = u64::from_be_bytes(header);
        let hole = frame & HOLE != 0;
        let mut remaining = frame & !HOLE;
        ensure!(remaining != 0 && remaining <= size - position, "Invalid sparse extent length");
        if !hole {
            data = data.checked_sub(remaining).context("Sparse extent exceeds declared data")?;
        }
        ensure!(
            data <= size - position - remaining,
            "Sparse extent leaves too little room for declared data"
        );

        while remaining != 0 {
            let count = remaining.min(CHECKPOINT_BYTES - position % CHECKPOINT_BYTES);
            if hole {
                stage.write_hole(count, buffer)?;
                position += count;
            } else {
                let copied = stage.copy_from(&mut (&mut *input).take(count), buffer)?;
                position += copied;
                if copied != count {
                    return Ok(position);
                }
            }
            remaining -= count;
            if position < size && position % CHECKPOINT_BYTES == 0 {
                checkpoint(stage)?;
            }
        }
    }

    Ok(position)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Seek, SeekFrom};

    use super::{receive, CHECKPOINT_BYTES, HOLE};
    use crate::io::StagedFile;

    #[test]
    fn splits_data_and_holes_at_logical_checkpoints() -> anyhow::Result<()> {
        let offset = CHECKPOINT_BYTES - 2;
        let size = CHECKPOINT_BYTES * 2 + 3;
        let mut file = tempfile::tempfile()?;
        file.set_len(offset)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut data = [0; 9];
        let mut stage = StagedFile::new(file.try_clone()?, false);
        let mut wire = Vec::new();
        wire.extend_from_slice(&3u64.to_be_bytes());
        wire.extend_from_slice(b"ABC");
        wire.extend_from_slice(&(HOLE | (CHECKPOINT_BYTES + 1)).to_be_bytes());
        wire.extend_from_slice(&1u64.to_be_bytes());
        wire.push(b'D');
        let mut input = wire.as_slice();
        let mut boundaries = Vec::new();
        let received = receive(&mut stage, &mut input, &mut data, offset, size, 4, |stage| {
            stage.checkpoint(size)?;
            boundaries.push(file.metadata()?.len());
            Ok(())
        })?;
        assert_eq!(received, size);
        assert!(input.is_empty());
        assert_eq!(boundaries, [CHECKPOINT_BYTES, CHECKPOINT_BYTES * 2]);
        stage.checkpoint(size)?;
        assert_eq!(file.metadata()?.len(), size);
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut data[..5])?;
        assert_eq!(&data[..5], b"ABC\0\0");
        file.seek(SeekFrom::End(-3))?;
        file.read_exact(&mut data[..3])?;
        assert_eq!(&data[..3], b"\0\0D");
        Ok(())
    }

    #[test]
    fn short_header_or_material_returns_only_the_staged_prefix() -> anyhow::Result<()> {
        let mut header = Vec::from(2u64.to_be_bytes());
        header.extend_from_slice(b"ab");
        header.extend_from_slice(&[0; 7]);
        let mut material = Vec::from(3u64.to_be_bytes());
        material.extend_from_slice(b"ab");
        for wire in [header, material] {
            let file = tempfile::tempfile()?;
            let mut stage = StagedFile::new(file.try_clone()?, false);
            let mut data = [0; 3];
            assert_eq!(
                receive(&mut stage, &mut wire.as_slice(), &mut data, 0, 4, 3, |_| Ok(()))?,
                2
            );
            stage.checkpoint(4)?;
            assert_eq!(file.metadata()?.len(), 2);
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_frames_before_writing() -> anyhow::Result<()> {
        for frame in [0u64, 5, 4, HOLE | 2] {
            let file = tempfile::tempfile()?;
            let mut stage = StagedFile::new(file.try_clone()?, false);
            let mut buffer = [0; 3];
            assert!(receive(
                &mut stage,
                &mut frame.to_be_bytes().as_slice(),
                &mut buffer,
                0,
                4,
                3,
                |_| Ok(())
            )
            .is_err());
            stage.checkpoint(4)?;
            assert_eq!(file.metadata()?.len(), 0);
        }
        Ok(())
    }

    #[test]
    fn propagates_read_errors_instead_of_retaining_a_short_frame() -> anyhow::Result<()> {
        struct Broken;

        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            }
        }

        let mut stage = StagedFile::new(tempfile::tempfile()?, false);
        let error = receive(&mut stage, &mut Broken, &mut [0; 3], 0, 4, 3, |_| Ok(())).unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof)
        );
        Ok(())
    }
}
