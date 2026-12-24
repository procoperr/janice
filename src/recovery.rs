//! Encode the directory entries that may need a durability barrier after a restart.

#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::io::is_reserved;

#[cfg(unix)]
const HEADER: &[u8] = b"janice-pending-1\0";
#[cfg(unix)]
const MAX_DIRECTORY_BYTES: usize = 64 * 1024;

#[cfg(unix)]
pub(crate) fn write(file: &File, directories: &[&Path]) -> io::Result<()> {
    let mut writer = io::BufWriter::new(file);
    writer.write_all(HEADER)?;
    for directory in directories {
        let path = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() > MAX_DIRECTORY_BYTES || bytes.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid recovery path"));
        }
        writer.write_all(bytes)?;
        writer.write_all(&[0])?;
    }
    writer.flush()
}

#[cfg(unix)]
pub(crate) fn read(file: File) -> io::Result<Vec<PathBuf>> {
    let mut reader = BufReader::new(file);
    let mut header = [0; HEADER.len()];
    reader.read_exact(&mut header)?;
    if header != HEADER {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown recovery marker format"));
    }

    let mut directory = Vec::new();
    let mut directories = Vec::new();
    loop {
        directory.clear();
        let size = (&mut reader)
            .take(MAX_DIRECTORY_BYTES as u64 + 2)
            .read_until(0, &mut directory)?;
        if size == 0 {
            return Ok(directories);
        }
        if directory.pop() != Some(0)
            || directory.is_empty()
            || directory.len() > MAX_DIRECTORY_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid recovery directory record",
            ));
        }
        let path = Path::new(OsStr::from_bytes(&directory));
        if path != Path::new(".")
            && !path
                .components()
                .all(|part| matches!(part, Component::Normal(name) if !is_reserved(name)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid relative recovery directory",
            ));
        }
        directories.push(path.to_path_buf());
    }
}

#[cfg(not(unix))]
pub(crate) fn write(_file: &File, _directories: &[&Path]) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn read(_file: File) -> io::Result<Vec<PathBuf>> {
    Ok(Vec::new())
}
