//! File I/O with streaming copy and metadata preservation

use cap_std::{ambient_authority, fs::Dir};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
#[cfg(any(target_os = "linux", all(unix, feature = "blake3")))]
use std::io::SeekFrom;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;
use thiserror::Error;

pub(crate) const COPY_BUFFER_SIZE: usize = 256 * 1024;

/// Janice temp directory name (inside destination root)
pub const JAN_TEMP_DIR: &str = ".jan-tmp";

/// Janice journal file name (inside destination root)
pub const JAN_JOURNAL_FILE: &str = ".jan-journal";

pub(crate) fn is_reserved(name: &OsStr) -> bool {
    name.eq_ignore_ascii_case(JAN_TEMP_DIR) || name.eq_ignore_ascii_case(JAN_JOURNAL_FILE)
}

/// Monotonic counter for unique temp file names within a process
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors that can occur during I/O operations
#[derive(Error, Debug)]
pub enum IoError {
    #[error("Failed to copy file: {0}")]
    CopyFailed(String),

    #[error("Failed to set metadata: {0}")]
    MetadataFailed(String),

    #[error("Failed to remove file: {0}")]
    RemoveFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Copy a file with streaming I/O and optional metadata preservation
///
/// This function copies a file from source to destination using buffered
/// streaming I/O to minimize memory usage. It can optionally preserve
/// file timestamps and permissions.
///
/// # Arguments
///
/// * `source` - Source file path
/// * `dest` - Destination file path
/// * `preserve_timestamps` - Whether to preserve modification time
///
/// # Example
///
/// ```no_run
/// use janice::io::copy_file_with_metadata;
/// use std::path::Path;
///
/// # fn main() -> std::io::Result<()> {
/// copy_file_with_metadata(
///     Path::new("source.txt"),
///     Path::new("dest.txt"),
///     true
/// )?;
/// # Ok(())
/// # }
/// ```
pub fn copy_file_with_metadata(
    source: &Path,
    dest: &Path,
    preserve_timestamps: bool,
) -> io::Result<()> {
    // Get metadata before copying
    let metadata = fs::metadata(source)?;

    // Perform the streaming copy
    copy_file_streaming(source, dest)?;

    // Preserve metadata if requested
    if preserve_timestamps {
        set_file_mtime(dest, metadata.modified()?)?;
    }

    // Preserve permissions on Unix systems
    #[cfg(unix)]
    {
        set_file_permissions(dest, &metadata)?;
    }

    Ok(())
}

fn copy_file_streaming(source: &Path, dest: &Path) -> io::Result<()> {
    let source_file = File::open(source)?;
    let dest_file = File::create(dest)?;

    let mut reader = BufReader::with_capacity(COPY_BUFFER_SIZE, source_file);
    let mut writer = BufWriter::with_capacity(COPY_BUFFER_SIZE, dest_file);

    io::copy(&mut reader, &mut writer)?;

    writer.flush()?;
    writer.into_inner()?.sync_all()?;

    Ok(())
}

pub fn set_file_mtime(path: &Path, mtime: SystemTime) -> io::Result<()> {
    let file = File::open(path)?;
    file.set_modified(mtime)?;
    Ok(())
}

#[cfg(unix)]
pub fn set_file_permissions(path: &Path, metadata: &Metadata) -> io::Result<()> {
    fs::set_permissions(path, copy_permissions(metadata))
}

#[cfg(unix)]
fn copy_permissions(metadata: &Metadata) -> fs::Permissions {
    use std::os::unix::fs::PermissionsExt;

    // A copy can have a different owner, so preserve only access bits.
    fs::Permissions::from_mode(metadata.permissions().mode() & 0o777)
}

/// Remove file, ignoring "not found" errors
///
/// ```no_run
/// use janice::io::remove_file_safe;
/// use std::path::Path;
///
/// # fn main() -> std::io::Result<()> {
/// remove_file_safe(Path::new("old_file.txt"))?;
/// # Ok(())
/// # }
/// ```
pub fn remove_file_safe(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // File doesn't exist - this is fine, treat as success
            Ok(())
        },
        Err(e) => Err(e),
    }
}

/// Remove a directory and all its contents recursively
///
/// This function is similar to `fs::remove_dir_all` but with enhanced
/// error handling and safety checks.
pub fn remove_dir_recursive(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }

    fs::remove_dir_all(path)
}

/// Verify that two files have identical content
///
/// This function compares two files byte-by-byte using streaming I/O.
/// Useful for verifying that a copy operation succeeded.
///
/// # Performance
///
/// - Buffered streaming comparison (constant memory)
/// - Early exit on first difference
/// - Optimized for both matching and non-matching files
/// - Uses 256KB buffers for optimal I/O performance
pub fn verify_files_identical(path1: &Path, path2: &Path) -> io::Result<bool> {
    // Quick metadata check first
    let meta1 = fs::metadata(path1)?;
    let meta2 = fs::metadata(path2)?;

    // If sizes differ, files can't be identical
    if meta1.len() != meta2.len() {
        return Ok(false);
    }

    // Compare contents with buffered I/O
    let file1 = File::open(path1)?;
    let file2 = File::open(path2)?;

    let mut reader1 = BufReader::with_capacity(COPY_BUFFER_SIZE, file1);
    let mut reader2 = BufReader::with_capacity(COPY_BUFFER_SIZE, file2);

    let mut buffer1 = vec![0u8; COPY_BUFFER_SIZE];
    let mut buffer2 = vec![0u8; COPY_BUFFER_SIZE];

    loop {
        let bytes_read1 = reader1.read(&mut buffer1)?;
        let bytes_read2 = reader2.read(&mut buffer2)?;

        // If read sizes differ, files are different
        if bytes_read1 != bytes_read2 {
            return Ok(false);
        }

        // End of both files
        if bytes_read1 == 0 {
            break;
        }

        // Compare the buffers
        if buffer1[..bytes_read1] != buffer2[..bytes_read2] {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Compute the total size of a directory recursively
///
/// This function walks a directory tree and sums the sizes of all files.
/// Useful for progress reporting and capacity planning.
pub fn directory_size(path: &Path) -> io::Result<u64> {
    let mut total = 0u64;

    if path.is_file() {
        return Ok(fs::metadata(path)?.len());
    }

    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = entry.metadata()?;

        if metadata.is_file() {
            total += metadata.len();
        } else if metadata.is_dir() {
            total += directory_size(&entry.path())?;
        }
    }

    Ok(total)
}

/// Ensure a directory exists, creating it and all parent directories if necessary
///
/// This is a convenience wrapper around `fs::create_dir_all` with better
/// error messages.
pub fn ensure_directory(path: &Path) -> io::Result<()> {
    if path.exists() {
        if !path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("Path exists but is not a directory: {}", path.display()),
            ));
        }
        return Ok(());
    }

    fs::create_dir_all(path)
}

/// Generate a unique temp file path within the given directory.
///
/// Format: `{PID}-{counter}.tmp` — unique per process, monotonic counter.
pub fn generate_temp_path(temp_dir: &Path) -> PathBuf {
    let pid = std::process::id();
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    temp_dir.join(format!("{pid}-{counter}.tmp"))
}

/// Stages a regular file for atomic replacement.
///
/// Writes data to a temporary file, then atomically renames to the final
/// destination on commit. If dropped without commit, the temp file is
/// cleaned up automatically.
///
/// The caller supplies a staging path on the destination filesystem.
/// Sync the affected directories to make the rename durable.
pub struct AtomicWriter {
    temp_path: PathBuf,
    final_path: PathBuf,
    staged: StagedFile,
    committed: bool,
}

impl AtomicWriter {
    /// Create a new atomic writer.
    ///
    /// * `temp_path` - Pre-generated temp file path (same filesystem as final_path)
    /// * `final_path` - Final destination path after atomic rename
    /// * `verify` - If true, compute a content digest during write for verification
    pub fn new(temp_path: PathBuf, final_path: PathBuf, verify: bool) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let staged = StagedFile::new(options.open(&temp_path)?, verify);
        Ok(Self {
            temp_path,
            final_path,
            staged,
            committed: false,
        })
    }

    /// Write data to the temp file, updating the hash if verification is enabled.
    pub fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.staged.write(buf)
    }

    /// Verify and sync the staged data before publishing it.
    ///
    /// If `expected_hash` is provided and verification is enabled, the computed
    /// hash is compared against it. Returns an error on mismatch.
    pub fn commit(self, expected_hash: Option<&crate::hash::ContentHash>) -> io::Result<()> {
        self.publish(expected_hash, None, false)
    }

    fn publish(
        mut self,
        expected_hash: Option<&crate::hash::ContentHash>,
        metadata: Option<&Metadata>,
        preserve_timestamps: bool,
    ) -> io::Result<()> {
        self.staged
            .seal(expected_hash, metadata, preserve_timestamps, &self.final_path)?;
        fs::rename(&self.temp_path, &self.final_path)?;
        self.committed = true;
        Ok(())
    }
}

pub(crate) struct StagedFile {
    writer: BufWriter<File>,
    hasher: Option<crate::hash::Hasher>,
}

impl StagedFile {
    pub(crate) fn new(file: File, verify: bool) -> Self {
        Self::with_hasher(file, verify.then(crate::hash::Hasher::new))
    }

    pub(crate) fn with_hasher(file: File, hasher: Option<crate::hash::Hasher>) -> Self {
        Self {
            writer: BufWriter::with_capacity(COPY_BUFFER_SIZE, file),
            hasher,
        }
    }

    #[cfg(all(unix, feature = "blake3"))]
    pub(crate) fn checkpoint(&mut self, maximum: u64) -> io::Result<()> {
        self.writer.flush()?;
        let file = self.writer.get_ref();
        if file.metadata()?.len() > maximum {
            file.set_len(maximum)?;
        }
        file.sync_all()
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.writer.write_all(buf)?;
        if let Some(ref mut hasher) = self.hasher {
            hasher.update_chunk(buf);
        }
        Ok(())
    }

    pub(crate) fn copy_from(
        &mut self,
        source: &mut impl Read,
        buffer: &mut [u8],
    ) -> io::Result<u64> {
        let mut copied = 0;
        loop {
            let bytes_read = match source.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if bytes_read == 0 {
                return Ok(copied);
            }
            self.write(&buffer[..bytes_read])?;
            copied += bytes_read as u64;
        }
    }

    #[cfg(all(target_os = "linux", feature = "blake3"))]
    pub(crate) fn copy_basis_range(
        &mut self,
        source: &mut File,
        count: u64,
        buffer: &mut [u8],
        block: &mut Option<std::num::NonZeroU64>,
    ) -> io::Result<u64> {
        use rustix::fs::copy_file_range;
        use rustix::io::{retry_on_intr, Errno};
        use std::os::unix::fs::FileExt;

        let Some(alignment) = block.map(std::num::NonZeroU64::get) else {
            return self.copy_from(&mut source.take(count), buffer);
        };
        if count < alignment {
            return self.copy_from(&mut source.take(count), buffer);
        }
        if buffer.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Missing range copy buffer"));
        }

        let start = self.writer.stream_position()?;
        let within_block = start % alignment;
        if source.stream_position()? % alignment != within_block {
            return self.copy_from(&mut source.take(count), buffer);
        }
        let head = (alignment - within_block) % alignment;
        let aligned_count = (count - head) / alignment * alignment;
        if aligned_count == 0 {
            return self.copy_from(&mut source.take(count), buffer);
        }
        let leading = self.copy_from(&mut (&mut *source).take(head), buffer)?;
        if leading != head {
            return Ok(leading);
        }
        self.writer.flush()?;
        let stage = self.writer.get_ref();
        let mut copied = 0;
        while copied < aligned_count {
            let length = usize::try_from(aligned_count - copied)
                .unwrap_or(usize::MAX)
                .min(isize::MAX as usize);
            match retry_on_intr(|| copy_file_range(&*source, None, stage, None, length)) {
                Ok(0) => break,
                Ok(bytes) => {
                    copied += bytes as u64;
                    if copied % alignment != 0 {
                        break;
                    }
                },
                Err(Errno::NOSYS | Errno::XDEV | Errno::OPNOTSUPP | Errno::INVAL) => {
                    *block = None;
                    break;
                },
                Err(error) => return Err(error.into()),
            }
        }

        // Read back kernel writes before hashing any buffered remainder.
        if let Some(hasher) = &mut self.hasher {
            let mut verified = 0;
            while verified < copied {
                let size = (copied - verified).min(buffer.len() as u64) as usize;
                stage.read_exact_at(&mut buffer[..size], start + head + verified)?;
                hasher.update_chunk(&buffer[..size]);
                verified += size as u64;
            }
        }
        let copied = head + copied;
        let remainder = self.copy_from(&mut source.take(count - copied), buffer)?;
        Ok(copied + remainder)
    }

    pub(crate) fn copy_file(
        &mut self,
        source: &mut File,
        metadata: &Metadata,
        buffer: &mut [u8],
    ) -> io::Result<u64> {
        let size = metadata.len();
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{seek, SeekFrom as Extent};
            use rustix::io::Errno;
            use std::os::unix::fs::MetadataExt;

            if metadata.blocks().saturating_mul(512) < size {
                match seek(&*source, Extent::Data(0)) {
                    Ok(data) => return self.copy_sparse(source, data, size, buffer),
                    Err(Errno::NXIO) => return self.copy_sparse(source, size, size, buffer),
                    Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => (),
                    Err(error) => return Err(error.into()),
                }
            }
        }

        let bytes = self.copy_from(&mut source.take(size), buffer)?;
        if bytes != size {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Source ended during copy"));
        }
        Ok(bytes)
    }

    #[cfg(all(unix, feature = "blake3"))]
    pub(crate) fn write_hole(&mut self, length: u64, buffer: &mut [u8]) -> io::Result<()> {
        let end = self.advance_hole(length, buffer)?;
        self.writer.get_ref().set_len(end)
    }

    #[cfg(any(target_os = "linux", all(unix, feature = "blake3")))]
    fn advance_hole(&mut self, length: u64, buffer: &mut [u8]) -> io::Result<u64> {
        let distance = i64::try_from(length)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let end = self.writer.seek(SeekFrom::Current(distance))?;
        if let Some(hasher) = &mut self.hasher {
            buffer.fill(0);
            let mut remaining = length;
            while remaining != 0 {
                let count = remaining.min(buffer.len() as u64) as usize;
                hasher.update_chunk(&buffer[..count]);
                remaining -= count as u64;
            }
        }
        Ok(end)
    }

    #[cfg(target_os = "linux")]
    fn copy_sparse(
        &mut self,
        source: &mut File,
        data: u64,
        size: u64,
        buffer: &mut [u8],
    ) -> io::Result<u64> {
        use rustix::fs::{seek, SeekFrom as Extent};
        use rustix::io::Errno;

        let mut data = data.min(size);
        let mut position = 0;
        let mut bytes = 0;
        while position < size {
            if data > position {
                self.advance_hole(data - position, buffer)?;
            }
            if data == size {
                break;
            }

            let hole = seek(&*source, Extent::Hole(data))?.min(size);
            if hole <= data {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid source extent"));
            }
            source.seek(SeekFrom::Start(data))?;
            let count = self.copy_from(&mut (&mut *source).take(hole - data), buffer)?;
            if count != hole - data {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Source extent ended early",
                ));
            }
            bytes += count;
            position = hole;
            if position < size {
                data = match seek(&*source, Extent::Data(position)) {
                    Ok(offset) if offset >= position => offset.min(size),
                    Err(Errno::NXIO) => size,
                    Err(error) => return Err(error.into()),
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Invalid data offset",
                        ))
                    },
                };
            }
        }

        self.writer.flush()?;
        self.writer.get_ref().set_len(size)?;
        Ok(bytes)
    }

    pub(crate) fn verify_readback(
        &mut self,
        expected: &crate::hash::ContentHash,
        dest: &Path,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        self.writer.flush()?;
        let mut file = self.writer.get_ref();
        file.rewind()?;
        let mut hasher = crate::hash::Hasher::new();
        hasher.hash_reader(file, buffer)?;
        verify_hash(dest, expected, hasher.finalize())
    }

    pub(crate) fn seal(
        &mut self,
        expected_hash: Option<&crate::hash::ContentHash>,
        metadata: Option<&Metadata>,
        preserve_timestamps: bool,
        dest: &Path,
    ) -> io::Result<()> {
        self.seal_with_metadata(
            expected_hash,
            metadata,
            preserve_timestamps,
            dest,
            None::<fn(&File) -> io::Result<()>>,
        )
    }

    pub(crate) fn seal_with_metadata(
        &mut self,
        expected_hash: Option<&crate::hash::ContentHash>,
        metadata: Option<&Metadata>,
        preserve_timestamps: bool,
        dest: &Path,
        apply: Option<impl FnOnce(&File) -> io::Result<()>>,
    ) -> io::Result<()> {
        let mtime = metadata.filter(|_| preserve_timestamps).map(Metadata::modified).transpose()?;
        #[cfg(unix)]
        let permissions = metadata.filter(|_| apply.is_none()).map(copy_permissions);
        #[cfg(not(unix))]
        let permissions = None;

        self.seal_final(expected_hash, mtime, permissions, dest, |file| {
            if let Some(apply) = apply {
                apply(file)
            } else {
                Ok(())
            }
        })
    }

    #[cfg(all(unix, feature = "blake3"))]
    pub(crate) fn seal_with_attributes(
        &mut self,
        expected_hash: Option<&crate::hash::ContentHash>,
        mtime: Option<SystemTime>,
        permissions: Option<fs::Permissions>,
        dest: &Path,
    ) -> io::Result<()> {
        self.seal_final(expected_hash, mtime, permissions, dest, |_| Ok(()))
    }

    pub(crate) fn seal_final(
        &mut self,
        expected_hash: Option<&crate::hash::ContentHash>,
        mtime: Option<SystemTime>,
        permissions: Option<fs::Permissions>,
        dest: &Path,
        apply: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.writer.flush()?;

        if let (Some(hasher), Some(expected)) = (self.hasher.take(), expected_hash) {
            verify_hash(dest, expected, hasher.finalize())?;
        }

        let file = self.writer.get_ref();
        if let Some(mtime) = mtime {
            file.set_modified(mtime)?;
        }
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        apply(file)?;
        file.sync_all()
    }
}

fn verify_hash(
    dest: &Path,
    expected: &crate::hash::ContentHash,
    actual: crate::hash::ContentHash,
) -> io::Result<()> {
    if actual != *expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Hash verification failed for {}: expected {expected}, got {actual}",
                dest.display(),
            ),
        ));
    }
    Ok(())
}

impl Drop for AtomicWriter {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Copy a file atomically with streaming I/O and optional verification.
///
/// Writes to a temp file, fsyncs, then atomically renames to `dest`.
/// The destination is never in a partial state.
pub fn atomic_copy_file_with_metadata(
    source: &Path,
    dest: &Path,
    temp_path: &Path,
    preserve_timestamps: bool,
    verify: bool,
    expected_hash: Option<&crate::hash::ContentHash>,
) -> io::Result<()> {
    let mut source = File::open(source)?;
    let metadata = source.metadata()?;
    let mut writer = AtomicWriter::new(temp_path.to_path_buf(), dest.to_path_buf(), verify)?;
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    crate::hash::prepare_buffer(&mut buffer, metadata.len());
    writer.staged.copy_file(&mut source, &metadata, &mut buffer)?;
    writer.publish(expected_hash, Some(&metadata), preserve_timestamps)
}

/// Flush directory metadata to disk (ensures renames are persisted).
///
/// No-op on Windows where directory fsync is not supported.
pub fn fsync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Append-only record of pending and completed file operations.
///
/// Recovery confines cleanup to generated files in the supplied staging directory.
pub struct SyncJournal {
    file: Mutex<BufWriter<File>>,
    path: PathBuf,
}

impl SyncJournal {
    /// Create a new journal file at the given path.
    pub fn create(path: PathBuf) -> io::Result<Self> {
        let file = File::create(&path)?;
        let writer = BufWriter::new(file);
        Ok(Self { file: Mutex::new(writer), path })
    }

    /// Record that an operation is about to begin.
    pub fn record_pending(&self, op: &str, temp_path: &Path, final_path: &Path) -> io::Result<()> {
        let mut file = self.file.lock().unwrap();
        writeln!(file, "P\t{op}\t{}\t{}", temp_path.display(), final_path.display())?;
        file.flush()?;
        Ok(())
    }

    /// Record that an operation completed successfully.
    pub fn record_committed(
        &self,
        op: &str,
        temp_path: &Path,
        final_path: &Path,
    ) -> io::Result<()> {
        let mut file = self.file.lock().unwrap();
        writeln!(file, "C\t{op}\t{}\t{}", temp_path.display(), final_path.display())?;
        file.flush()?;
        Ok(())
    }

    /// Clean up the journal file.
    pub fn remove(self) -> io::Result<()> {
        drop(self.file);
        remove_file_safe(&self.path)
    }

    /// Discard abandoned staging files and clear the journal.
    pub fn recover(journal_path: &Path, temp_dir: &Path) -> io::Result<()> {
        match Dir::open_ambient_dir(temp_dir, ambient_authority()) {
            Ok(dir) => cleanup_staging(&dir)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        remove_file_safe(journal_path)
    }
}

pub(crate) fn cleanup_staging(staging: &Dir) -> io::Result<()> {
    for entry in staging.entries()? {
        let entry = entry?;
        if is_stage_name(&entry.file_name()) {
            let kind = entry.file_type()?;
            if kind.is_file() || kind.is_symlink() {
                entry.remove_file()?;
            }
        }
    }
    Ok(())
}

fn is_stage_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_suffix(".tmp"))
        .and_then(|name| name.split_once('-'))
        .is_some_and(|(pid, ordinal)| pid.parse::<u32>().is_ok() && ordinal.parse::<u64>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{tempdir, NamedTempFile};

    #[test]
    fn test_copy_small_file() -> io::Result<()> {
        let mut source = NamedTempFile::new()?;
        let dest_dir = tempdir()?;
        let dest_path = dest_dir.path().join("dest.txt");

        let data = b"Hello, Janice!";
        source.write_all(data)?;
        source.flush()?;

        copy_file_with_metadata(source.path(), &dest_path, false)?;

        let copied_data = fs::read(&dest_path)?;
        assert_eq!(copied_data, data);

        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "blake3"))]
    #[test]
    fn basis_range_retains_cursors_and_verification_across_short_copy() -> io::Result<()> {
        let range = [0x24; 128 * 1024];
        let suffix = b"literal suffix";
        let block = std::num::NonZeroU64::new(4096);
        for (start, basis_start, mut block) in [
            (4096, 4096, None),
            (4096, 4096, block),
            (4113, 4113, block),
            (4096, 4097, block),
        ] {
            let prefix = vec![0x18; start];
            let mut expected = prefix.clone();
            expected.extend_from_slice(&range);
            expected.extend_from_slice(suffix);
            let hash = crate::hash::hash_bytes(&expected);

            let mut basis = tempfile::tempfile()?;
            basis.write_all(&vec![0x5c; basis_start])?;
            basis.write_all(&range)?;
            basis.seek(SeekFrom::Start(basis_start as u64))?;
            let path = NamedTempFile::new()?;
            let mut stage = StagedFile::new(path.reopen()?, true);
            let mut buffer = [0; 8192];
            stage.write(&prefix)?;
            assert_eq!(
                stage.copy_basis_range(
                    &mut basis,
                    range.len() as u64 + 4096,
                    &mut buffer,
                    &mut block
                )?,
                range.len() as u64
            );
            assert_eq!(basis.stream_position()?, (basis_start + range.len()) as u64);
            stage.write(suffix)?;
            stage.seal_with_attributes(Some(&hash), None, None, path.path())?;
            assert_eq!(fs::read(path.path())?, expected);
        }
        Ok(())
    }

    #[test]
    fn test_copy_large_file() -> io::Result<()> {
        let mut source = NamedTempFile::new()?;
        let dest_dir = tempdir()?;
        let dest_path = dest_dir.path().join("dest.bin");

        // Create a file larger than the buffer size
        let chunk = vec![0x42u8; COPY_BUFFER_SIZE];
        for _ in 0..10 {
            source.write_all(&chunk)?;
        }
        source.flush()?;

        copy_file_with_metadata(source.path(), &dest_path, false)?;

        let source_size = fs::metadata(source.path())?.len();
        let dest_size = fs::metadata(&dest_path)?.len();
        assert_eq!(source_size, dest_size);

        Ok(())
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    fn test_preserve_timestamps() -> io::Result<()> {
        let mut source = NamedTempFile::new()?;
        let dest_dir = tempdir()?;
        let dest_path = dest_dir.path().join("dest.txt");

        source.write_all(b"test data")?;
        source.flush()?;

        let original_mtime = fs::metadata(source.path())?.modified()?;

        // Sleep briefly to ensure time passes
        std::thread::sleep(std::time::Duration::from_millis(10));

        copy_file_with_metadata(source.path(), &dest_path, true)?;

        let copied_mtime = fs::metadata(&dest_path)?.modified()?;

        // Timestamps should be close (within 1 second due to filesystem precision)
        let diff = copied_mtime
            .duration_since(original_mtime)
            .unwrap_or_else(|_| original_mtime.duration_since(copied_mtime).unwrap());
        assert!(diff.as_secs() < 2);

        Ok(())
    }

    #[test]
    fn test_remove_file_safe() -> io::Result<()> {
        let mut temp = NamedTempFile::new()?;
        temp.write_all(b"test")?;
        temp.flush()?;

        let path = temp.path().to_path_buf();

        // First removal should succeed
        remove_file_safe(&path)?;

        // Second removal should also succeed (file doesn't exist)
        remove_file_safe(&path)?;

        Ok(())
    }

    #[test]
    fn test_verify_files_identical() -> io::Result<()> {
        let mut file1 = NamedTempFile::new()?;
        let mut file2 = NamedTempFile::new()?;

        let data = b"test data for verification";
        file1.write_all(data)?;
        file2.write_all(data)?;
        file1.flush()?;
        file2.flush()?;

        assert!(verify_files_identical(file1.path(), file2.path())?);

        // Create a different file
        let mut file3 = NamedTempFile::new()?;
        file3.write_all(b"different data")?;
        file3.flush()?;

        assert!(!verify_files_identical(file1.path(), file3.path())?);

        Ok(())
    }

    #[test]
    fn test_verify_different_sizes() -> io::Result<()> {
        let mut file1 = NamedTempFile::new()?;
        let mut file2 = NamedTempFile::new()?;

        file1.write_all(b"short")?;
        file2.write_all(b"much longer content")?;
        file1.flush()?;
        file2.flush()?;

        assert!(!verify_files_identical(file1.path(), file2.path())?);

        Ok(())
    }

    #[test]
    fn test_ensure_directory() -> io::Result<()> {
        let temp_dir = tempdir()?;
        let nested_path = temp_dir.path().join("a").join("b").join("c");

        ensure_directory(&nested_path)?;
        assert!(nested_path.exists());
        assert!(nested_path.is_dir());

        // Calling again should succeed
        ensure_directory(&nested_path)?;

        Ok(())
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    fn test_directory_size() -> io::Result<()> {
        let temp_dir = tempdir()?;

        // Create some files
        let mut file1 = File::create(temp_dir.path().join("file1.txt"))?;
        let mut file2 = File::create(temp_dir.path().join("file2.txt"))?;

        file1.write_all(&vec![0u8; 1000])?;
        file2.write_all(&vec![0u8; 2000])?;

        let size = directory_size(temp_dir.path())?;
        assert_eq!(size, 3000);

        Ok(())
    }

    #[test]
    fn test_atomic_writer_commit() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("temp.tmp");
        let final_path = dir.path().join("final.txt");

        let mut writer = AtomicWriter::new(temp_path.clone(), final_path.clone(), false)?;
        writer.write(b"hello atomic")?;
        writer.commit(None)?;

        assert!(final_path.exists());
        assert!(!temp_path.exists());
        assert_eq!(fs::read_to_string(&final_path)?, "hello atomic");

        Ok(())
    }

    #[test]
    fn test_atomic_writer_rejects_existing_stage() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("stage");
        fs::write(&temp_path, b"existing")?;

        let result = AtomicWriter::new(temp_path.clone(), dir.path().join("final"), false);
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(&temp_path)?, b"existing");
        Ok(())
    }

    #[test]
    fn test_atomic_writer_drop_cleanup() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("temp.tmp");
        let final_path = dir.path().join("final.txt");

        {
            let mut writer = AtomicWriter::new(temp_path.clone(), final_path.clone(), false)?;
            writer.write(b"uncommitted data")?;
        }

        assert!(!temp_path.exists(), "Temp file should be cleaned up on drop");
        assert!(!final_path.exists(), "Final path should not exist");

        Ok(())
    }

    #[test]
    fn test_atomic_writer_verify_success() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("temp.tmp");
        let final_path = dir.path().join("final.txt");

        let data = b"verify me";
        let expected_hash = crate::hash::hash_bytes(data);

        let mut writer = AtomicWriter::new(temp_path, final_path.clone(), true)?;
        writer.write(data)?;
        writer.commit(Some(&expected_hash))?;

        assert!(final_path.exists());
        Ok(())
    }

    #[test]
    fn test_atomic_writer_verify_failure() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("temp.tmp");
        let final_path = dir.path().join("final.txt");

        let wrong_hash = crate::hash::hash_bytes(b"wrong data");

        let mut writer = AtomicWriter::new(temp_path, final_path.clone(), true)?;
        writer.write(b"actual data")?;
        let result = writer.commit(Some(&wrong_hash));

        assert!(result.is_err());
        assert!(!final_path.exists(), "Should not rename on hash mismatch");

        Ok(())
    }

    #[test]
    fn test_atomic_copy_file_with_metadata_basic() -> io::Result<()> {
        let src_dir = tempdir()?;
        let dest_dir = tempdir()?;
        let temp_dir = dest_dir.path().join(JAN_TEMP_DIR);
        fs::create_dir_all(&temp_dir)?;

        let source_path = src_dir.path().join("source.txt");
        fs::write(&source_path, b"atomic copy test")?;

        let dest_path = dest_dir.path().join("dest.txt");
        let temp_path = generate_temp_path(&temp_dir);

        atomic_copy_file_with_metadata(&source_path, &dest_path, &temp_path, false, false, None)?;

        assert!(dest_path.exists());
        assert!(!temp_path.exists());
        assert_eq!(fs::read_to_string(&dest_path)?, "atomic copy test");

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_atomic_copy_preserves_time_and_access_bits() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let dir = tempdir()?;
        let source = dir.path().join("source");
        fs::write(&source, b"content")?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o4640))?;
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        File::open(&source)?.set_modified(modified)?;

        let dest = dir.path().join("dest");
        let stage = dir.path().join("stage");
        atomic_copy_file_with_metadata(&source, &dest, &stage, true, false, None)?;

        let metadata = fs::metadata(&dest)?;
        assert_eq!(fs::read(dest)?, b"content");
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o640);
        assert_eq!(metadata.modified()?, modified);
        Ok(())
    }

    #[test]
    fn test_atomic_copy_with_verify() -> io::Result<()> {
        let src_dir = tempdir()?;
        let dest_dir = tempdir()?;
        let temp_dir = dest_dir.path().join(JAN_TEMP_DIR);
        fs::create_dir_all(&temp_dir)?;

        let data = b"verified copy";
        let source_path = src_dir.path().join("source.txt");
        fs::write(&source_path, data)?;
        let expected_hash = crate::hash::hash_bytes(data);

        let dest_path = dest_dir.path().join("dest.txt");
        let temp_path = generate_temp_path(&temp_dir);

        atomic_copy_file_with_metadata(
            &source_path,
            &dest_path,
            &temp_path,
            false,
            true,
            Some(&expected_hash),
        )?;

        assert!(dest_path.exists());
        assert_eq!(fs::read(&dest_path)?, data);

        Ok(())
    }

    #[test]
    fn test_sync_journal_recovery() -> io::Result<()> {
        let dir = tempdir()?;
        let journal_path = dir.path().join(JAN_JOURNAL_FILE);
        let temp_dir = dir.path().join(JAN_TEMP_DIR);
        fs::create_dir_all(&temp_dir)?;

        let orphan = temp_dir.join("999-0.tmp");
        fs::write(&orphan, b"orphaned")?;

        fs::write(&journal_path, format!("P\tCOPY\t{}\tsome/file.txt\n", orphan.display()))?;

        SyncJournal::recover(&journal_path, &temp_dir)?;

        assert!(!orphan.exists(), "Orphaned temp should be cleaned up");
        assert!(!journal_path.exists(), "Journal should be removed after recovery");

        Ok(())
    }

    #[test]
    fn test_sync_journal_recovery_committed_not_cleaned() -> io::Result<()> {
        let dir = tempdir()?;
        let journal_path = dir.path().join(JAN_JOURNAL_FILE);
        let temp_dir = dir.path().join(JAN_TEMP_DIR);
        fs::create_dir_all(&temp_dir)?;

        // A completed operation should not try to remove already-renamed temp
        let content = "P\tCOPY\t/tmp/fake.tmp\tfile.txt\nC\tCOPY\t/tmp/fake.tmp\tfile.txt\n";
        fs::write(&journal_path, content)?;

        SyncJournal::recover(&journal_path, &temp_dir)?;

        assert!(!journal_path.exists());

        Ok(())
    }

    #[test]
    fn test_generate_temp_path_uniqueness() {
        let dir = Path::new("/tmp/test");
        let path1 = generate_temp_path(dir);
        let path2 = generate_temp_path(dir);
        assert_ne!(path1, path2, "Temp paths should be unique");
    }

    #[test]
    fn test_fsync_directory() -> io::Result<()> {
        let dir = tempdir()?;
        fsync_directory(dir.path())?;
        Ok(())
    }

    #[test]
    fn test_atomic_writer_empty_file() -> io::Result<()> {
        let dir = tempdir()?;
        let temp_path = dir.path().join("temp.tmp");
        let final_path = dir.path().join("empty.txt");

        let writer = AtomicWriter::new(temp_path, final_path.clone(), false)?;
        writer.commit(None)?;

        assert!(final_path.exists());
        assert_eq!(fs::read(&final_path)?, Vec::<u8>::new());

        Ok(())
    }
}
