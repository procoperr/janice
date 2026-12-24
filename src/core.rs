//! Core synchronization logic for scanning, diffing, and syncing directories.

use crate::hash::{prepare_buffer, ContentHash, Hasher, HASH_BUFFER_SIZE};
use crate::receiver::{open_regular, Receiver};
use ahash::{HashMap, HashMapExt};
use anyhow::{Context, Result};
use cap_std::{ambient_authority, fs::Dir};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use thiserror::Error;

/// Errors that can occur during synchronization operations
#[derive(Error, Debug)]
pub enum SyncError {
    #[error("Failed to read directory: {0}")]
    DirectoryRead(String),

    #[error("Failed to hash file: {0}")]
    HashError(String),

    #[error("Failed to copy file: {0}")]
    CopyError(String),

    #[error("Invalid path: {0}")]
    InvalidPath(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Metadata for a single file including content hash
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    /// Relative path from scan root
    pub path: PathBuf,
    /// File size in bytes
    pub size: u64,
    /// Last modified time
    pub mtime: SystemTime,
    /// Content hash (BLAKE3 or SHA-256)
    pub hash: ContentHash,
    /// Unix permissions (if available)
    pub permissions: Option<u32>,
}

/// Result of scanning a directory
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Root directory that was scanned
    pub root: PathBuf,
    /// List of all files found
    pub files: Vec<FileMeta>,
    /// Timestamp when scan was performed
    pub scan_time: SystemTime,
}

impl ScanResult {
    /// Calculate total size of all files
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Result of comparing two scans
#[derive(Debug, Clone, Default)]
pub struct DiffResult {
    /// Files present in source but not in destination
    pub added: Vec<FileMeta>,
    /// Files present in destination but not in source
    pub removed: Vec<FileMeta>,
    /// Files present in both but with different content
    pub modified: Vec<FileMeta>,
    /// Files that were renamed (old, new)
    pub renamed: Vec<(FileMeta, FileMeta)>,
}

/// Options for sync operations
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Delete files in destination not present in source
    pub delete_removed: bool,
    /// Preserve file timestamps
    pub preserve_timestamps: bool,
    /// Verify staged bytes by reading them back before publication
    pub verify_after_copy: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            delete_removed: false,
            preserve_timestamps: true,
            verify_after_copy: false,
        }
    }
}

/// Scan a directory and compute content hashes for regular files.
///
/// Directory enumeration and hashing run in parallel. Each worker streams
/// file content through a reusable buffer. The result retains one record per
/// included file.
pub fn scan_directory(root: &Path) -> Result<ScanResult> {
    scan_directory_with_excludes(root, &[])
}

/// Scan a directory with custom exclude patterns
pub fn scan_directory_with_excludes(
    root: &Path,
    exclude_patterns: &[String],
) -> Result<ScanResult> {
    let root_metadata = match fs::metadata(root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(SyncError::InvalidPath(format!(
                "Directory does not exist: {}",
                root.display()
            ))
            .into());
        },
        result => result.with_context(|| format!("Cannot inspect {}", root.display()))?,
    };
    if !root_metadata.is_dir() {
        return Err(SyncError::InvalidPath(format!("Not a directory: {}", root.display())).into());
    }

    let directory = Dir::open_ambient_dir(root, ambient_authority())
        .with_context(|| format!("Cannot open {}", root.display()))?;
    scan_with_dir(root, &directory, exclude_patterns)
}

pub(crate) fn scan_with_dir(
    root: &Path,
    directory: &Dir,
    exclude_patterns: &[String],
) -> Result<ScanResult> {
    hash_paths(root, directory, crate::walk::paths(directory, exclude_patterns)?)
}

/// Compare matching paths by size, modification time, and access bits before hashing.
pub fn scan_quick(
    source: &Path,
    dest: &Path,
    exclude_patterns: &[String],
) -> Result<(ScanResult, ScanResult)> {
    let directory = Dir::open_ambient_dir(dest, ambient_authority())?;
    scan_quick_with_dir(source, dest, &directory, exclude_patterns)
}

pub(crate) fn scan_quick_with_dir(
    source: &Path,
    dest: &Path,
    dest_directory: &Dir,
    exclude_patterns: &[String],
) -> Result<(ScanResult, ScanResult)> {
    let source_directory = Dir::open_ambient_dir(source, ambient_authority())?;
    let mut source_paths =
        crate::walk::paths(&source_directory, exclude_patterns)?.into_iter().peekable();
    let mut dest_paths =
        crate::walk::paths(dest_directory, exclude_patterns)?.into_iter().peekable();

    let mut source_candidates = Vec::new();
    let mut dest_candidates = Vec::new();
    let mut common = Vec::new();

    while let (Some(a), Some(b)) = (source_paths.peek(), dest_paths.peek()) {
        match a.cmp(b) {
            std::cmp::Ordering::Less => source_candidates.extend(source_paths.next()),
            std::cmp::Ordering::Greater => dest_candidates.extend(dest_paths.next()),
            std::cmp::Ordering::Equal => {
                common.extend(source_paths.next());
                dest_paths.next();
            },
        }
    }
    source_candidates.extend(source_paths);
    dest_candidates.extend(dest_paths);

    let changed = common
        .into_par_iter()
        .filter_map(|path| {
            match metadata_match(&source_directory, dest_directory, &path, false)
                .with_context(|| format!("Cannot compare metadata for {}", path.display()))
            {
                Ok(true) => None,
                Ok(false) => Some(Ok(path)),
                Err(error) => Some(Err(error)),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    source_candidates.extend(changed.iter().cloned());
    dest_candidates.extend(changed);

    Ok((
        hash_paths(source, &source_directory, source_candidates)?,
        hash_paths(dest, dest_directory, dest_candidates)?,
    ))
}

pub(crate) fn metadata_match(
    source: &Dir,
    dest: &Dir,
    path: &Path,
    hard_links: bool,
) -> std::io::Result<bool> {
    let source = source.symlink_metadata(path)?;
    let dest = dest.symlink_metadata(path)?;
    if !source.is_file() || !dest.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Expected regular files",
        ));
    }
    #[cfg(unix)]
    let permissions_match = {
        use cap_std::fs::MetadataExt;

        if hard_links && (source.nlink() > 1 || dest.nlink() > 1) {
            return Ok(false);
        }
        source.mode() & 0o777 == dest.mode() & 0o7777
    };
    #[cfg(not(unix))]
    let permissions_match = {
        let _ = hard_links;
        true
    };

    Ok(source.len() == dest.len() && source.modified()? == dest.modified()? && permissions_match)
}

fn hash_paths(root: &Path, directory: &Dir, paths: Vec<PathBuf>) -> Result<ScanResult> {
    let mut files = paths
        .into_par_iter()
        .map_init(
            || vec![0u8; HASH_BUFFER_SIZE],
            |buffer, path| hash_path(directory, path, buffer),
        )
        .collect::<Result<Vec<_>>>()?;

    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));

    Ok(ScanResult {
        root: root.to_path_buf(),
        files,
        scan_time: SystemTime::now(),
    })
}

pub(crate) fn hash_path(directory: &Dir, path: PathBuf, buffer: &mut Vec<u8>) -> Result<FileMeta> {
    let (file, metadata) = open_regular(directory, &path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    hash_opened(file, metadata, path, buffer)
}

pub(crate) fn hash_opened(
    file: fs::File,
    metadata: fs::Metadata,
    path: PathBuf,
    buffer: &mut Vec<u8>,
) -> Result<FileMeta> {
    let size = metadata.len();
    let mtime = metadata.modified()?;

    // Get permissions on Unix systems
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode())
    };
    #[cfg(not(unix))]
    let permissions = None;

    // Compute content hash using streaming
    let mut hasher = Hasher::new();
    prepare_buffer(buffer, size);
    let read_limit = size.saturating_add(1);
    let mut contents = (&file).take(read_limit);
    hasher
        .hash_reader(&mut contents, buffer)
        .with_context(|| format!("Cannot hash {}", path.display()))?;
    let current = file
        .metadata()
        .with_context(|| format!("Cannot revalidate {}", path.display()))?;
    let changed = read_limit - contents.limit() != size
        || current.len() != size
        || current.modified()? != mtime;
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;

        changed
            || (metadata.ctime(), metadata.ctime_nsec()) != (current.ctime(), current.ctime_nsec())
    };
    if changed {
        return Err(
            SyncError::HashError(format!("File changed during scan: {}", path.display(),)).into()
        );
    }
    let hash = hasher.finalize();

    Ok(FileMeta { path, size, mtime, hash, permissions })
}

/// Compare two scans and match any rename candidates by content digest.
pub fn diff_scans(source: &ScanResult, dest: &ScanResult) -> Result<DiffResult> {
    compare(source, dest, |source, dest| source.hash == dest.hash)
}

/// Compare content, permission bits, and optionally modification times.
pub fn diff_scans_with_metadata(
    source: &ScanResult,
    dest: &ScanResult,
    preserve_timestamps: bool,
) -> Result<DiffResult> {
    compare(source, dest, |source, dest| same_file(source, dest, preserve_timestamps))
}

pub(crate) fn same_file(source: &FileMeta, dest: &FileMeta, preserve_timestamps: bool) -> bool {
    source.hash == dest.hash
        && (!preserve_timestamps || source.mtime == dest.mtime)
        && source.permissions.map(|mode| mode & 0o777) == dest.permissions.map(|mode| mode & 0o7777)
}

fn compare(
    source: &ScanResult,
    dest: &ScanResult,
    matches: impl Fn(&FileMeta, &FileMeta) -> bool,
) -> Result<DiffResult> {
    let mut diff = DiffResult::default();

    if source.files.len() == dest.files.len()
        && source
            .files
            .iter()
            .zip(&dest.files)
            .all(|(source, dest)| source.path == dest.path && matches(source, dest))
    {
        return Ok(diff);
    }

    let mut unmatched: HashMap<&Path, &FileMeta> =
        HashMap::from_iter(dest.files.iter().map(|file| (file.path.as_path(), file)));
    let mut additions = Vec::new();

    for source in &source.files {
        match unmatched.remove(source.path.as_path()) {
            Some(dest) if !matches(source, dest) => diff.modified.push(source.clone()),
            Some(_) => (),
            None => additions.push(source),
        }
    }

    let mut removals: Vec<_> = unmatched.into_values().map(Some).collect();
    removals.sort_unstable_by(|a, b| a.map(|file| &file.path).cmp(&b.map(|file| &file.path)));
    additions.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    diff.modified.sort_unstable_by(|a, b| a.path.cmp(&b.path));

    let mut by_hash = HashMap::<&ContentHash, Vec<(usize, &Path)>>::new();
    if !additions.is_empty() {
        for (index, file) in removals.iter().enumerate().rev() {
            if let Some(file) = file {
                by_hash.entry(&file.hash).or_default().push((index, &file.path));
            }
        }
    }

    const MAX_SCORED_CANDIDATES: usize = 32;
    for source in additions {
        let candidate = by_hash.get_mut(&source.hash).and_then(|candidates| {
            if candidates.len() <= 1 || candidates.len() > MAX_SCORED_CANDIDATES {
                return candidates.pop();
            }

            let best = candidates
                .iter()
                .enumerate()
                .map(|(index, (_, path))| (index, *path, path_similarity(&source.path, path)))
                .max_by(|(_, a, score_a), (_, b, score_b)| {
                    score_a.total_cmp(score_b).then_with(|| b.cmp(a))
                })
                .map(|(index, _, _)| index)?;
            Some(candidates.swap_remove(best))
        });

        match candidate.and_then(|(index, _)| removals[index].take()) {
            Some(basis) => diff.renamed.push((basis.clone(), source.clone())),
            None => diff.added.push(source.clone()),
        }
    }

    diff.removed.extend(removals.into_iter().flatten().cloned());
    Ok(diff)
}

/// Compute path similarity score between two paths (0.0 to 1.0)
///
/// Uses Damerau-Levenshtein distance for accurate rename detection.
/// Handles typos, case changes, and partial renames correctly.
fn path_similarity(path1: &Path, path2: &Path) -> f64 {
    let name1 = path1.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let name2 = path2.file_name().and_then(|n| n.to_str()).unwrap_or("");

    // Exact filename match (case-insensitive)
    if name1.eq_ignore_ascii_case(name2) {
        return 0.95;
    }

    // Use Damerau-Levenshtein for filename similarity
    let filename_sim = strsim::normalized_damerau_levenshtein(name1, name2);

    // Directory similarity (keep Jaccard for speed)
    let dir1 = path1.parent().map(|p| p.to_string_lossy());
    let dir2 = path2.parent().map(|p| p.to_string_lossy());

    let dir_sim = match (dir1, dir2) {
        (Some(d1), Some(d2)) => simple_string_similarity(&d1, &d2),
        _ => 0.0,
    };

    // Weight filename more heavily than directory
    filename_sim * 0.7 + dir_sim * 0.3
}

/// Jaccard similarity on character sets
fn simple_string_similarity(s1: &str, s2: &str) -> f64 {
    if s1 == s2 {
        return 1.0;
    }
    if s1.is_empty() || s2.is_empty() {
        return 0.0;
    }

    let mut chars1: HashSet<char> = HashSet::with_capacity(s1.len());
    chars1.extend(s1.chars());

    let mut chars2: HashSet<char> = HashSet::with_capacity(s2.len());
    chars2.extend(s2.chars());

    let intersection = chars1.intersection(&chars2).count();
    let union = chars1.union(&chars2).count();

    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

/// Synchronize changes from source to destination based on diff results
///
/// Stages and syncs files before publication. Copies are published before
/// the receiver removes obsolete paths.
///
/// # Arguments
///
/// * `source_root` - Source directory root
/// * `dest_root` - Destination directory root
/// * `diff` - Diff results to apply
/// * `options` - Sync options
pub fn sync_changes(
    source_root: &Path,
    dest_root: &Path,
    diff: &DiffResult,
    options: &SyncOptions,
) -> Result<()> {
    Receiver::open(dest_root)?.apply_diff(source_root, None, diff, options)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_similarity() {
        // Exact filename match (case-insensitive with Levenshtein)
        let p1 = Path::new("dir1/file.txt");
        let p2 = Path::new("dir2/file.txt");
        assert!(path_similarity(p1, p2) > 0.9); // Case-insensitive exact match returns 0.95

        // Different files in same directory (directory similarity pulls score up)
        let p1 = Path::new("dir/foo.txt");
        let p2 = Path::new("dir/bar.txt");
        let score = path_similarity(p1, p2);
        assert!(score > 0.3); // Same dir boosts similarity
        assert!(score < 0.75); // But still not very similar (Levenshtein gives ~0.7)
    }

    #[test]
    fn test_string_similarity() {
        assert_eq!(simple_string_similarity("hello", "hello"), 1.0);
        assert_eq!(simple_string_similarity("", ""), 1.0); // Equal empty strings
        assert!(simple_string_similarity("hello", "hallo") > 0.5);
    }
}
