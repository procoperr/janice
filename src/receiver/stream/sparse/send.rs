use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use anyhow::{ensure, Result};
#[cfg(target_os = "linux")]
use rustix::fs::{seek, SeekFrom as Extent};
#[cfg(target_os = "linux")]
use rustix::io::Errno;

use super::DENSE;
#[cfg(target_os = "linux")]
use super::{EXTENTS, HOLE, MAX_FRAMES, MAX_LOGICAL};

pub(in super::super) fn send(
    file: &mut File,
    offset: u64,
    size: u64,
    output: &mut impl Write,
) -> Result<u64> {
    ensure!(offset <= size, "Invalid source sparse range");
    #[cfg(target_os = "linux")]
    if size <= MAX_LOGICAL {
        let layout = collect_extents(offset, size, |request| match seek(&*file, request) {
            Ok(position) => Ok(Some(position)),
            Err(Errno::NXIO) if matches!(request, Extent::Data(_)) => Ok(Some(size)),
            Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => Ok(None),
            Err(error) => Err(error.into()),
        })?;
        if let Some((material, frames)) = layout {
            output.write_all(&[EXTENTS])?;
            output.write_all(&material.to_be_bytes())?;
            let mut position = offset;
            for frame in frames {
                let length = frame & !HOLE;
                output.write_all(&frame.to_be_bytes())?;
                if frame & HOLE == 0 {
                    file.seek(SeekFrom::Start(position))?;
                    copy_exact(file, length, output)?;
                }
                position += length;
            }
            return Ok(material);
        }
    }

    file.seek(SeekFrom::Start(offset))?;
    output.write_all(&[DENSE])?;
    copy_exact(file, size - offset, output)?;
    Ok(size - offset)
}

fn copy_exact(file: &mut File, length: u64, output: &mut impl Write) -> Result<()> {
    let copied = io::copy(&mut file.take(length), output)?;
    ensure!(copied == length, "Source file ended early");
    Ok(())
}

#[cfg(target_os = "linux")]
fn collect_extents(
    offset: u64,
    size: u64,
    mut seek: impl FnMut(Extent) -> Result<Option<u64>>,
) -> Result<Option<(u64, Vec<u64>)>> {
    const FRAME_BYTES: u64 = size_of::<u64>() as u64;

    let length = size - offset;
    if length <= 2 * FRAME_BYTES {
        return Ok(None);
    }

    let mut frames = Vec::new();
    let mut position = offset;
    let mut material = 0;
    while position < size {
        let Some(hole) = seek(Extent::Hole(position))? else {
            return Ok(None);
        };
        let hole = hole.min(size);
        ensure!(hole >= position, "Invalid source hole offset");
        if hole > position {
            if frames.len() == MAX_FRAMES || (position == offset && hole == size) {
                return Ok(None);
            }
            frames.push(hole - position);
            material += hole - position;
        }
        if hole == size {
            break;
        }

        let Some(data) = seek(Extent::Data(hole))? else {
            return Ok(None);
        };
        let data = data.min(size);
        ensure!(data > hole, "Invalid source data offset");
        if frames.len() == MAX_FRAMES {
            return Ok(None);
        }
        frames.push(HOLE | (data - hole));
        position = data;
    }
    let overhead = (1 + frames.len() as u64) * FRAME_BYTES;
    Ok((material + overhead < length).then_some((material, frames)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_dense_suffix() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"prefix-tail")?;
        let mut output = Vec::new();
        assert_eq!(send(&mut file, 7, 11, &mut output)?, 4);
        assert_eq!(output, [DENSE, b't', b'a', b'i', b'l']);
        output.clear();
        assert_eq!(send(&mut file, 11, 11, &mut output)?, 0);
        assert_eq!(output, [DENSE]);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sends_resumed_all_hole_suffix_without_material() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        let size = 64 * 1024;
        let offset = 1234;
        file.set_len(size)?;
        if seek(&file, Extent::Hole(offset)) != Ok(offset)
            || seek(&file, Extent::Data(offset)) != Err(Errno::NXIO)
        {
            return Ok(());
        }
        let mut output = Vec::new();
        assert_eq!(send(&mut file, offset, size, &mut output)?, 0);
        let mut expected = vec![EXTENTS];
        expected.extend_from_slice(&0u64.to_be_bytes());
        expected.extend_from_slice(&(HOLE | (size - offset)).to_be_bytes());
        assert_eq!(output, expected);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn collects_resume_inside_hole_and_trailing_hole() -> Result<()> {
        let layout = collect_extents(32, 500, |request| {
            let position = match request {
                Extent::Hole(32) => 32,
                Extent::Data(32) => 100,
                Extent::Hole(100) => 200,
                Extent::Data(200) => 500,
                _ => panic!("Unexpected extent probe {request:?}"),
            };
            Ok(Some(position))
        })?;
        assert_eq!(layout, Some((100, vec![HOLE | 68, 100, HOLE | 300])));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn falls_back_for_late_unsupported_unprofitable_and_fragmented_extents() -> Result<()> {
        let layout = collect_extents(0, 100, |request| match request {
            Extent::Hole(0) => Ok(Some(40)),
            Extent::Data(40) => Ok(None),
            _ => panic!("Unexpected extent probe {request:?}"),
        })?;
        assert!(layout.is_none());

        let layout = collect_extents(0, 100, |request| match request {
            Extent::Hole(0) => Ok(Some(40)),
            Extent::Data(40) => Ok(Some(41)),
            Extent::Hole(41) => Ok(Some(100)),
            _ => panic!("Unexpected extent probe {request:?}"),
        })?;
        assert!(layout.is_none());

        let block = 4096;
        let size = block * (MAX_FRAMES as u64 + 2);
        let layout = collect_extents(0, size, |request| match request {
            Extent::Hole(position) | Extent::Data(position) => Ok(Some(position + block)),
            _ => panic!("Unexpected extent probe {request:?}"),
        })?;
        assert!(layout.is_none());
        Ok(())
    }
}
