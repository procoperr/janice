use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;
use rustix::fs::FileType;

use super::super::{observe, CHECKPOINT_BYTES};
use super::{Layout, BLOCKS, DENSE, FINGERPRINT_BYTES, MAX_BYTES, MIN_BYTES};
use crate::hash::Hasher;
use crate::io::StagedFile;
use crate::links::Stamp;

#[cfg(target_os = "linux")]
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;

pub(in super::super) struct Basis {
    file: File,
    stamp: Stamp,
    offset: u64,
    size: u64,
    bytes: u64,
}

pub(in super::super) fn offer(
    directory: &Dir,
    relative: &Path,
    initial: Option<&Stamp>,
    offset: u64,
    size: u64,
    output: &mut impl Write,
) -> Result<Option<Basis>> {
    ensure!(offset <= size, "Invalid delta payload offset");
    if let Some(initial) =
        initial.filter(|stamp| FileType::from_raw_mode(stamp.mode as _) == FileType::RegularFile)
    {
        let bytes = initial.size.min(size).saturating_sub(offset);
        if (MIN_BYTES..=MAX_BYTES).contains(&bytes) {
            let observed = observe(directory, relative, true)?
                .with_context(|| format!("Destination basis disappeared at {relative:?}"))?;
            ensure!(observed.stamp == *initial, "Destination basis changed at {relative:?}");
            let file = observed.file.context("Destination basis is not a regular file")?;
            output.write_all(&bytes.to_be_bytes())?;
            return Ok(Some(Basis {
                file,
                stamp: observed.stamp,
                offset,
                size,
                bytes,
            }));
        }
    }
    output.write_all(&0u64.to_be_bytes())?;
    Ok(None)
}

pub(in super::super) fn receive(
    mut basis: Basis,
    stage: &mut StagedFile,
    input: &mut impl Read,
    output: &mut impl Write,
    buffer: &mut [u8],
    kernel_copy: bool,
    mut checkpoint: impl FnMut(&mut StagedFile) -> Result<()>,
) -> Result<Option<u64>> {
    let mut mode = [0; 1];
    input.read_exact(&mut mode)?;
    match mode[0] {
        DENSE => return Ok(None),
        BLOCKS => (),
        _ => bail!("Unknown delta file body mode"),
    }
    ensure!(!buffer.is_empty(), "Missing delta payload buffer");
    let layout = Layout::new(basis.bytes);
    let blocks = layout.count();
    let mut bitmap = vec![0u8; blocks.div_ceil(8)];
    let mut choices = Vec::with_capacity(blocks);
    let mut expected = [0; FINGERPRINT_BYTES];
    let shift = i64::try_from(i128::from(basis.stamp.size) - i128::from(basis.size))
        .ok()
        .filter(|&shift| shift != 0);
    let mut alignments = [Alignment::Same, Alignment::Shifted];
    let mut position = basis.offset;
    let mut basis_position = basis.file.seek(SeekFrom::Start(basis.offset))?;
    for (index, length) in layout.lengths().enumerate() {
        input.read_exact(&mut expected)?;
        let mut choice = None;
        for (candidate, alignment) in alignments.into_iter().enumerate() {
            let Some(start) = alignment.position(position, shift) else {
                continue;
            };
            let Some(end) = start.checked_add(length).filter(|&end| end <= basis.stamp.size) else {
                continue;
            };
            if basis_position != start {
                basis.file.seek(SeekFrom::Start(start))?;
            }
            let mut block = (&mut basis.file).take(length);
            let mut hasher = Hasher::new();
            hasher.hash_reader(&mut block, buffer)?;
            ensure!(block.limit() == 0, "Destination basis ended early");
            basis_position = end;
            if hasher.finalize().as_bytes() == expected.as_slice() {
                bitmap[index / 8] |= 1 << (index % 8);
                choice = Some(alignment);
                alignments.swap(0, candidate);
                break;
            }
        }
        choices.push(choice);
        position += length;
    }
    ensure!(
        Stamp::from_metadata(&basis.file.metadata()?)? == basis.stamp,
        "Destination basis changed"
    );
    output.write_all(&bitmap)?;
    output.flush()?;

    #[cfg(target_os = "linux")]
    let mut copy_block = if kernel_copy {
        rustix::fs::fstatfs(&basis.file)
            .ok()
            .filter(|stat| stat.f_type == BTRFS_SUPER_MAGIC as _)
            .and_then(|stat| u64::try_from(stat.f_bsize).ok())
            .and_then(std::num::NonZeroU64::new)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let _ = kernel_copy;
    let mut position = basis.offset;
    let mut index = 0;
    'body: while position < basis.size {
        let alignment = choices.get(index).copied().flatten();
        while choices.get(index) == Some(&alignment) {
            index += 1;
        }
        let through = if index == blocks && alignment.is_none() {
            basis.size
        } else {
            basis.offset + (index as u64 * layout.block).min(basis.bytes)
        };
        if let Some(alignment) = alignment {
            let start =
                alignment.position(position, shift).context("Invalid delta basis position")?;
            if basis_position != start {
                basis.file.seek(SeekFrom::Start(start))?;
            }
            basis_position =
                start.checked_add(through - position).context("Invalid delta basis range")?;
        }
        while position < through {
            let count = (through - position).min(CHECKPOINT_BYTES - position % CHECKPOINT_BYTES);
            let copied = if alignment.is_some() {
                #[cfg(target_os = "linux")]
                {
                    stage.copy_basis_range(&mut basis.file, count, buffer, &mut copy_block)?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    stage.copy_from(&mut (&mut basis.file).take(count), buffer)?
                }
            } else {
                stage.copy_from(&mut (&mut *input).take(count), buffer)?
            };
            position += copied;
            if copied != count {
                ensure!(alignment.is_none(), "Destination basis ended early");
                break 'body;
            }
            if position < basis.size && position % CHECKPOINT_BYTES == 0 {
                checkpoint(stage)?;
            }
        }
    }
    ensure!(
        Stamp::from_metadata(&basis.file.metadata()?)? == basis.stamp,
        "Destination basis changed"
    );
    Ok(Some(position))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alignment {
    Same,
    Shifted,
}

impl Alignment {
    fn position(self, position: u64, shift: Option<i64>) -> Option<u64> {
        match self {
            Self::Same => Some(position),
            Self::Shifted => position.checked_add_signed(shift?),
        }
    }
}

#[cfg(test)]
mod tests {
    use cap_std::ambient_authority;

    use super::*;
    use crate::hash::hash_bytes;
    use crate::receiver::stream::delta::MIN_BLOCK;

    fn make_basis(offset: u64, bytes: &[u8], size: u64) -> Result<Basis> {
        let mut file = tempfile::tempfile()?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)?;
        let stamp = Stamp::from_metadata(&file.metadata()?)?;
        Ok(Basis {
            file,
            stamp,
            offset,
            size,
            bytes: bytes.len() as u64,
        })
    }

    #[test]
    fn copies_matching_blocks_and_literals_across_logical_checkpoints() -> Result<()> {
        let offset = CHECKPOINT_BYTES - 32;
        let block = vec![b'a'; MIN_BLOCK as usize];
        let mut original = block.clone();
        original.extend_from_slice(b"BC");
        let size = offset + original.len() as u64 + 4;
        let basis = make_basis(offset, &original, size)?;
        let mut file = tempfile::tempfile()?;
        file.set_len(offset)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut stage = StagedFile::new(file.try_clone()?, false);
        let mut wire = vec![BLOCKS];
        wire.extend_from_slice(hash_bytes(&block).as_bytes());
        wire.extend_from_slice(hash_bytes(b"cd").as_bytes());
        wire.extend_from_slice(b"cdefgh");
        let mut input = wire.as_slice();
        let mut bitmap = Vec::new();
        let mut boundaries = Vec::new();
        let result =
            receive(basis, &mut stage, &mut input, &mut bitmap, &mut [0; 4096], true, |stage| {
                stage.checkpoint(size)?;
                boundaries.push(file.metadata()?.len());
                Ok(())
            })?;
        assert_eq!(result, Some(size));
        assert_eq!(bitmap, [1]);
        assert_eq!(boundaries, [CHECKPOINT_BYTES]);
        assert!(input.is_empty());
        stage.checkpoint(size)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes[..block.len()], block);
        assert_eq!(&bytes[block.len()..], b"cdefgh");
        Ok(())
    }

    #[test]
    fn reuses_shifted_blocks_after_a_prepend() -> Result<()> {
        let original = block_pattern(3 * MIN_BLOCK as usize);
        let desired = [b"small prepend".as_slice(), &original].concat();
        let basis = make_basis(0, &original, desired.len() as u64)?;
        verify_shifted_body(basis, &desired, 0b110)
    }

    #[test]
    fn reuses_both_alignments_after_an_internal_deletion_with_resume() -> Result<()> {
        let offset = 17;
        let width = MIN_BLOCK as usize;
        let seam = offset + width + 31;
        let removed = 29;
        let original = block_pattern(offset + 4 * width + removed);
        let desired = [&original[..seam], &original[seam + removed..]].concat();
        let mut basis = make_basis(0, &original, desired.len() as u64)?;
        basis.offset = offset as u64;
        basis.bytes = (desired.len() - offset) as u64;
        verify_shifted_body(basis, &desired, 0b1101)
    }

    fn block_pattern(size: usize) -> Vec<u8> {
        (0..size).map(|index| ((index * 31 + index / 257) % 251) as u8).collect()
    }

    fn verify_shifted_body(basis: Basis, desired: &[u8], expected_bitmap: u8) -> Result<()> {
        let prefix = basis.offset as usize;
        let end = prefix + basis.bytes as usize;
        let layout = Layout::new(basis.bytes);
        let blocks = desired[prefix..end].chunks(layout.block as usize);
        let mut wire = vec![BLOCKS];
        for block in blocks.clone() {
            wire.extend_from_slice(hash_bytes(block).as_bytes());
        }
        for (index, block) in blocks.enumerate() {
            if expected_bitmap & (1 << index) == 0 {
                wire.extend_from_slice(block);
            }
        }
        wire.extend_from_slice(&desired[end..]);

        let mut file = tempfile::tempfile()?;
        file.write_all(&desired[..prefix])?;
        let mut stage = StagedFile::new(file.try_clone()?, false);
        let mut input = wire.as_slice();
        let mut bitmap = Vec::new();
        let size = desired.len() as u64;
        assert_eq!(
            receive(basis, &mut stage, &mut input, &mut bitmap, &mut [0; 4096], true, |_| Ok(()))?,
            Some(size)
        );
        assert_eq!(bitmap, [expected_bitmap]);
        assert!(input.is_empty());
        stage.checkpoint(size)?;
        file.seek(SeekFrom::Start(0))?;
        let mut actual = Vec::new();
        file.read_to_end(&mut actual)?;
        assert_eq!(actual, desired);
        Ok(())
    }

    #[test]
    fn short_literals_return_only_the_staged_prefix() -> Result<()> {
        let basis = make_basis(0, b"old", 5)?;
        let file = tempfile::tempfile()?;
        let mut stage = StagedFile::new(file.try_clone()?, false);
        let mut wire = vec![BLOCKS];
        wire.extend_from_slice(hash_bytes(b"new").as_bytes());
        wire.push(b'n');
        let mut bitmap = Vec::new();
        assert_eq!(
            receive(
                basis,
                &mut stage,
                &mut wire.as_slice(),
                &mut bitmap,
                &mut [0; 9],
                true,
                |_| Ok(())
            )?,
            Some(1)
        );
        assert_eq!(bitmap, [0]);
        stage.checkpoint(5)?;
        assert_eq!(file.metadata()?.len(), 1);
        Ok(())
    }

    #[test]
    fn checks_body_mode_before_touching_the_stage() -> Result<()> {
        for (mode, fallback) in [(DENSE, true), (7, false)] {
            let basis = make_basis(0, b"match", 5)?;
            let file = tempfile::tempfile()?;
            let mut stage = StagedFile::new(file.try_clone()?, false);
            let result = receive(
                basis,
                &mut stage,
                &mut [mode].as_slice(),
                &mut Vec::new(),
                &mut [0; 8],
                true,
                |_| Ok(()),
            );
            if fallback {
                assert_eq!(result?, None);
            } else {
                assert!(result.is_err());
            }
            stage.checkpoint(5)?;
            assert_eq!(file.metadata()?.len(), 0);
        }
        Ok(())
    }

    #[test]
    fn offers_only_a_witnessed_regular_inode() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = Dir::open_ambient_dir(directory.path(), ambient_authority())?;
        let file = root.create("file")?;
        file.set_len(MIN_BYTES + 20)?;
        let stamp = Stamp::from_metadata(&file.into_std().metadata()?)?;
        let mut wire = Vec::new();
        assert!(
            offer(&root, Path::new("file"), Some(&stamp), 10, MIN_BYTES + 12, &mut wire)?.is_some()
        );
        assert_eq!(wire, (MIN_BYTES + 2).to_be_bytes());
        wire.clear();
        assert!(
            offer(&root, Path::new("file"), Some(&stamp), 11, MIN_BYTES + 10, &mut wire)?.is_none()
        );
        assert_eq!(wire, 0u64.to_be_bytes());
        wire.clear();
        root.rename("file", &root, "old")?;
        root.create("file")?.set_len(MIN_BYTES + 20)?;
        assert!(
            offer(&root, Path::new("file"), Some(&stamp), 0, MIN_BYTES + 20, &mut wire).is_err()
        );
        assert!(wire.is_empty());
        Ok(())
    }
}
