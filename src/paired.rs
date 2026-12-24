use std::cmp::Ordering;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::sync::Mutex;
use std::time::SystemTime;

use anyhow::{Context, Result};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use ignore::overrides::Override;
use rayon::prelude::*;

use crate::core::{hash_opened, metadata_match, same_file, FileMeta, ScanResult};
#[cfg(unix)]
use crate::disk_plan::hardlinks::Observation;
use crate::hash::HASH_BUFFER_SIZE;
#[cfg(unix)]
use crate::links::{self, LinkChange, Stamp};
use crate::receiver::open_regular;
#[cfg(unix)]
use crate::tape::{FrontierTape, Scratch};
use crate::walk::{self, Leaf, Task};

const DIRECTORY_BATCH: usize = 32;
const FILE_BATCH: usize = 512;

pub(crate) type DirectoryPair = (Option<Task>, Option<Task>);
pub(crate) type FilePair = (Option<Leaf>, Option<Leaf>);
pub(crate) type Totals = [(usize, u64); 2];
pub(crate) type BatchSink<'a> = dyn Fn(Compared) -> Result<()> + Sync + 'a;

/// The comparison required before a same-named file can be skipped.
#[derive(Clone, Copy)]
pub enum Comparison {
    /// Compare content and synchronization metadata.
    Content,
    /// Accept equal size, modification time and access bits.
    Quick,
}

/// Local comparison settings.
#[derive(Clone, Copy)]
pub struct ScanOptions {
    /// How to compare regular files.
    pub comparison: Comparison,
    /// Compare symbolic link leaves.
    pub links: bool,
    /// Preserve hard-link groups among selected regular files.
    pub hard_links: bool,
}

#[derive(Default)]
pub struct PreviewPaths {
    pub added: Vec<PathBuf>,
    pub modified: Vec<PathBuf>,
    pub renamed: Vec<(PathBuf, PathBuf)>,
    pub removed: Vec<PathBuf>,
}

#[derive(Clone, Copy)]
pub(crate) struct Trees<'a> {
    pub(crate) source: &'a Dir,
    pub(crate) dest: &'a Dir,
    pub(crate) options: ScanOptions,
    #[cfg(unix)]
    pub(crate) for_apply: bool,
    #[cfg(unix)]
    pub(crate) directory_metadata: crate::disk_plan::DirectoryMetadata,
    #[cfg(target_os = "linux")]
    pub(crate) file_metadata: bool,
}

/// Records retained by a strict comparison and totals for the two complete scans.
pub struct PairedScan {
    /// Source records for paths which differ or have no destination counterpart.
    pub source: ScanResult,
    /// Destination records for paths which differ or have no source counterpart.
    pub dest: ScanResult,
    /// File counts and total logical bytes for source and destination, in that order.
    pub totals: Totals,
}

#[cfg(unix)]
pub(crate) struct FileWitness {
    pub(crate) stamp: Stamp,
    pub(crate) attributes: crate::hash::ContentHash,
}

pub(crate) struct FileRecord {
    pub(crate) file: FileMeta,
    #[cfg(unix)]
    pub(crate) witness: Option<FileWitness>,
}

impl From<FileMeta> for FileRecord {
    fn from(file: FileMeta) -> Self {
        Self {
            file,
            #[cfg(unix)]
            witness: None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Compared {
    pub(crate) files: [Vec<FileRecord>; 2],
    #[cfg(unix)]
    pub(crate) links: Vec<LinkChange>,
    #[cfg(unix)]
    pub(crate) hard_links: Vec<Observation>,
    pub(crate) totals: Totals,
    #[cfg(unix)]
    pub(crate) directory: Option<crate::disk_plan::directories::Directory>,
}

impl Compared {
    pub(crate) fn extend(&mut self, other: Self) {
        #[cfg(unix)]
        {
            self.links.extend(other.links);
            self.hard_links.extend(other.hard_links);
        }
        for (all, files) in self.files.iter_mut().zip(other.files) {
            all.extend(files);
        }
        for ((count, bytes), (new_count, new_bytes)) in self.totals.iter_mut().zip(other.totals) {
            *count += new_count;
            *bytes = bytes.saturating_add(new_bytes);
        }
    }

    #[cfg(unix)]
    pub(crate) fn observe_hard_link(
        &mut self,
        path: &Path,
        source: &Metadata,
        dest: Option<&Metadata>,
        dest_is_symlink: bool,
    ) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;

        if source.nlink() <= 1 && dest.is_none_or(|metadata| metadata.nlink() <= 1) {
            return Ok(false);
        }
        self.hard_links.push(Observation {
            path: path.to_path_buf(),
            source: Stamp::from_metadata(source)?,
            dest: dest.map(Stamp::from_metadata).transpose()?,
            present: dest.is_some() || dest_is_symlink,
            old_hash: None,
            destination_attributes: None,
        });
        Ok(true)
    }
}

/// Compare two trees and retain records for paths which need further planning.
pub fn scan(source: &Path, dest: &Path, excludes: &[String]) -> Result<PairedScan> {
    let directory = Dir::open_ambient_dir(dest, ambient_authority())
        .with_context(|| format!("Cannot open {}", dest.display()))?;
    scan_with_dest(source, dest, &directory, excludes)
}

pub(crate) fn scan_with_dest(
    source: &Path,
    dest: &Path,
    dest_directory: &Dir,
    excludes: &[String],
) -> Result<PairedScan> {
    let source_directory = Dir::open_ambient_dir(source, ambient_authority())
        .with_context(|| format!("Cannot open {}", source.display()))?;
    let combined = Mutex::new(Compared::default());
    #[cfg(unix)]
    let scratch = Scratch::new(std::env::temp_dir(), [source, dest]);
    scan_batches(
        Trees {
            source: &source_directory,
            dest: dest_directory,
            options: ScanOptions {
                comparison: Comparison::Content,
                links: false,
                hard_links: false,
            },
            #[cfg(unix)]
            for_apply: false,
            #[cfg(unix)]
            directory_metadata: crate::disk_plan::DirectoryMetadata::None,
            #[cfg(target_os = "linux")]
            file_metadata: false,
        },
        excludes,
        #[cfg(unix)]
        &scratch,
        &|batch| {
            combined
                .lock()
                .map_err(|_| anyhow::anyhow!("Comparison state unavailable"))?
                .extend(batch);
            Ok(())
        },
    )?;
    let combined = combined
        .into_inner()
        .map_err(|_| anyhow::anyhow!("Comparison state unavailable"))?;
    let [source_files, dest_files] = combined.files;
    let scan_time = SystemTime::now();
    Ok(PairedScan {
        source: ScanResult {
            root: source.to_path_buf(),
            files: source_files.into_iter().map(|record| record.file).collect(),
            scan_time,
        },
        dest: ScanResult {
            root: dest.to_path_buf(),
            files: dest_files.into_iter().map(|record| record.file).collect(),
            scan_time,
        },
        totals: combined.totals,
    })
}

enum Children {
    Memory(std::vec::IntoIter<DirectoryPair>),
    #[cfg(unix)]
    Spill(Box<crate::spill::Children>),
}

impl Children {
    fn is_empty(&self) -> bool {
        match self {
            Self::Memory(children) => children.len() == 0,
            #[cfg(unix)]
            Self::Spill(children) => children.is_empty(),
        }
    }

    fn next(&mut self) -> io::Result<Option<DirectoryPair>> {
        match self {
            Self::Memory(children) => Ok(children.next()),
            #[cfg(unix)]
            Self::Spill(children) => children.next(),
        }
    }
}

pub(crate) fn scan_batches(
    trees: Trees<'_>,
    excludes: &[String],
    #[cfg(unix)] scratch: &Scratch,
    visit: &BatchSink<'_>,
) -> Result<()> {
    let overrides = walk::overrides(excludes)?;
    #[cfg(unix)]
    let frontier = FrontierTape::new(scratch);
    let mut pending = vec![Children::Memory(
        vec![(Some(Task::default()), Some(Task::default()))].into_iter(),
    )];

    while let Some(mut children) = pending.pop() {
        let mut batch = Vec::with_capacity(DIRECTORY_BATCH);
        while batch.len() < DIRECTORY_BATCH {
            let Some(next) = children.next()? else { break };
            batch.push(next);
        }
        if !children.is_empty() {
            pending.push(children);
        }
        if batch.is_empty() {
            continue;
        }
        let workers = rayon::current_num_threads().div_ceil(batch.len());
        let nested = batch
            .into_par_iter()
            .map_init(
                || vec![0; HASH_BUFFER_SIZE],
                |buffer, pair| {
                    compare_directory(
                        trees,
                        pair,
                        &overrides,
                        buffer,
                        workers,
                        #[cfg(unix)]
                        &frontier,
                        visit,
                    )
                },
            )
            .collect::<Result<Vec<_>>>()?;
        pending.extend(nested.into_iter().rev().filter(|next| !next.is_empty()));
    }

    Ok(())
}

fn compare_directory(
    trees: Trees<'_>,
    (left, right): DirectoryPair,
    overrides: &Override,
    buffer: &mut Vec<u8>,
    workers: usize,
    #[cfg(unix)] frontier: &Arc<FrontierTape>,
    visit: &BatchSink<'_>,
) -> Result<Children> {
    #[cfg(unix)]
    let (name_budget, child_budget) = (2 * 1024 * 1024, 128);
    #[cfg(not(unix))]
    let (name_budget, child_budget) = (usize::MAX, usize::MAX);
    #[cfg(unix)]
    let directory = if trees.directory_metadata != crate::disk_plan::DirectoryMetadata::None {
        crate::disk_plan::directories::Directory::observe(trees, left.as_ref(), right.as_ref())?
    } else {
        None
    };
    let left_entries = left
        .as_ref()
        .map(|task| {
            walk::list_up_to(
                trees.source,
                task,
                overrides,
                trees.options.links,
                name_budget,
                child_budget,
            )
        })
        .transpose()?
        .unwrap_or_default();
    let right_entries = right
        .as_ref()
        .map(|task| {
            walk::list_up_to(
                trees.dest,
                task,
                overrides,
                trees.options.links,
                name_budget,
                child_budget,
            )
        })
        .transpose()?
        .unwrap_or_default();
    #[cfg(unix)]
    if left_entries.is_wide || right_entries.is_wide {
        drop(left_entries);
        drop(right_entries);
        let mut spilled = crate::spill::compare(
            trees,
            left.as_ref(),
            right.as_ref(),
            overrides,
            frontier.scratch(),
            visit,
        )?;
        if let Some(directory) = directory {
            directory.emit(trees, spilled.opaque(), visit)?;
        }
        spilled.park(frontier)?;
        return Ok(Children::Spill(Box::new(spilled)));
    }
    #[cfg(unix)]
    let parents = [left.as_ref(), right.as_ref()];
    #[cfg(unix)]
    if let Some(directory) = directory {
        directory.emit(trees, left_entries.opaque || right_entries.opaque, visit)?;
    }
    let mut left = left_entries;
    let mut right = right_entries;
    left.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    right.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    left.directories.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    right.directories.sort_unstable_by(|a, b| a.path.cmp(&b.path));

    let width = left.files.len().max(right.files.len());
    let parallel_batch = if width > 2 * FILE_BATCH {
        Some(FILE_BATCH)
    } else if workers > 1 && width >= 32 {
        Some(width.div_ceil(workers * 2).max(16))
    } else {
        None
    };
    let mut files = pairs(left.files, right.files, |a, b| a.path.cmp(&b.path));
    if let Some(batch_size) = parallel_batch {
        std::iter::from_fn(|| {
            let batch: Vec<_> = files.by_ref().take(batch_size).collect();
            (!batch.is_empty()).then_some(batch)
        })
        .par_bridge()
        .map_init(
            || vec![0; HASH_BUFFER_SIZE],
            |buffer, batch| {
                trees.compare_files(
                    batch,
                    buffer,
                    #[cfg(unix)]
                    parents,
                    #[cfg(unix)]
                    overrides,
                )
            },
        )
        .try_for_each(|batch| visit(batch?))?;
    } else {
        visit(trees.compare_files(
            files,
            buffer,
            #[cfg(unix)]
            parents,
            #[cfg(unix)]
            overrides,
        )?)?;
    }

    let children: Vec<_> =
        pairs(left.directories, right.directories, |a, b| a.path.cmp(&b.path)).collect();
    Ok(Children::Memory(children.into_iter()))
}

impl Trees<'_> {
    pub(crate) fn compare_files(
        self,
        files: impl IntoIterator<Item = FilePair>,
        buffer: &mut Vec<u8>,
        #[cfg(unix)] parents: [Option<&Task>; 2],
        #[cfg(unix)] overrides: &Override,
    ) -> Result<Compared> {
        let mut compared = Compared::default();
        #[cfg(target_os = "linux")]
        let mut attributes = crate::file_metadata::Attributes::default();
        #[cfg(target_os = "linux")]
        let file_metadata = self.file_metadata;
        #[cfg(not(target_os = "linux"))]
        let file_metadata = false;
        for (a, b) in files {
            #[cfg(unix)]
            if self.options.links
                && [a.as_ref(), b.as_ref()].into_iter().flatten().any(|file| file.is_link)
            {
                let change = links::compare(self, a, b, buffer, &mut compared, parents, overrides)?;
                compared.links.extend(change);
                continue;
            }
            let a = a.map(|file| file.path);
            let b = b.map(|file| file.path);
            if let (Comparison::Quick, Some(path), Some(_)) = (self.options.comparison, &a, &b) {
                if !file_metadata
                    && metadata_match(self.source, self.dest, path, self.options.hard_links)
                        .with_context(|| {
                            format!("Cannot compare metadata for {}", path.display())
                        })?
                {
                    continue;
                }
            }
            let mut a = a.map(|path| Opened::open(self.source, path)).transpose()?;
            let mut b = b.map(|path| Opened::open(self.dest, path)).transpose()?;
            for ((count, bytes), file) in compared.totals.iter_mut().zip([a.as_ref(), b.as_ref()]) {
                if let Some(file) = file {
                    *count += 1;
                    *bytes = bytes.saturating_add(file.metadata.len());
                }
            }
            #[cfg(unix)]
            let hard_link = if let Some(source) = a.as_ref().filter(|_| self.options.hard_links) {
                compared.observe_hard_link(
                    &source.path,
                    &source.metadata,
                    b.as_ref().map(|file| &file.metadata),
                    false,
                )?
            } else {
                false
            };
            #[cfg(not(unix))]
            let hard_link = false;
            #[cfg(target_os = "linux")]
            let [mut left, mut right] = [None, None];
            #[cfg(all(unix, not(target_os = "linux")))]
            let [left, right]: [Option<FileWitness>; 2] = [None, None];
            #[cfg(target_os = "linux")]
            if file_metadata {
                left = a.as_ref().map(|file| file.witness(&mut attributes)).transpose()?;
                right = b.as_ref().map(|file| file.witness(&mut attributes)).transpose()?;
                if hard_link {
                    let observation =
                        compared.hard_links.last_mut().context("Missing hard link observation")?;
                    observation.destination_attributes =
                        right.as_ref().map(|witness| witness.attributes.clone());
                }
            }
            #[cfg(unix)]
            let policy_matches = left.as_ref().map(|witness: &FileWitness| &witness.attributes)
                == right.as_ref().map(|witness| &witness.attributes);
            #[cfg(not(unix))]
            let policy_matches = true;

            if let (Some(a), Some(b)) = (&mut a, &mut b) {
                let read_contents =
                    matches!(self.options.comparison, Comparison::Content) || hard_link;
                if policy_matches
                    && (read_contents || file_metadata)
                    && equal_payload(a, b, buffer, read_contents)
                        .with_context(|| format!("Cannot compare {}", a.path.display()))?
                {
                    #[cfg(target_os = "linux")]
                    if file_metadata {
                        a.check_witness(left.as_ref().context("Missing source file observation")?)?;
                        b.check_witness(
                            right.as_ref().context("Missing destination file observation")?,
                        )?;
                    }
                    continue;
                }
            }
            let a = a
                .map(|file| {
                    file.record(
                        buffer,
                        #[cfg(unix)]
                        left,
                    )
                })
                .transpose()?;
            let b = b
                .map(|file| {
                    file.record(
                        buffer,
                        #[cfg(unix)]
                        right,
                    )
                })
                .transpose()?;
            if !matches!((&a, &b), (Some(a), Some(b)) if policy_matches && same_file(&a.file, &b.file, true))
            {
                #[cfg(unix)]
                if let Some(old) = b.as_ref().filter(|_| hard_link) {
                    let observation =
                        compared.hard_links.last_mut().context("Missing hard link observation")?;
                    observation.old_hash = Some(old.file.hash.clone());
                }
                compared.files[0].extend(a);
                compared.files[1].extend(b);
            }
        }
        Ok(compared)
    }
}

struct Opened {
    file: File,
    metadata: Metadata,
    path: PathBuf,
}

impl Opened {
    fn open(root: &Dir, path: PathBuf) -> Result<Self> {
        let (file, metadata) =
            open_regular(root, &path).with_context(|| format!("Cannot open {}", path.display()))?;
        Ok(Self { file, metadata, path })
    }

    #[cfg(target_os = "linux")]
    fn witness(&self, attributes: &mut crate::file_metadata::Attributes) -> Result<FileWitness> {
        attributes
            .observe(&self.file, Stamp::from_metadata(&self.metadata)?)
            .with_context(|| format!("Cannot observe file attributes at {:?}", self.path))
    }

    #[cfg(target_os = "linux")]
    fn check_witness(&self, witness: &FileWitness) -> Result<()> {
        anyhow::ensure!(
            Stamp::from_metadata(&self.file.metadata()?)? == witness.stamp,
            "File changed during comparison at {:?}",
            self.path
        );
        Ok(())
    }

    fn record(
        self,
        buffer: &mut Vec<u8>,
        #[cfg(unix)] witness: Option<FileWitness>,
    ) -> Result<FileRecord> {
        #[cfg(target_os = "linux")]
        if let Some(expected) = &witness {
            let hash = hash_opened(
                self.file.try_clone()?,
                self.metadata.clone(),
                self.path.clone(),
                buffer,
            )?;
            self.check_witness(expected)?;
            return Ok(FileRecord { file: hash, witness });
        }
        let file = hash_opened(self.file, self.metadata, self.path, buffer)?;
        Ok(FileRecord {
            file,
            #[cfg(unix)]
            witness,
        })
    }
}

fn equal_payload(
    a: &mut Opened,
    b: &mut Opened,
    buffer: &mut Vec<u8>,
    read_contents: bool,
) -> io::Result<bool> {
    let size = a.metadata.len();
    if b.metadata.len() != size || a.metadata.modified()? != b.metadata.modified()? {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if a.metadata.permissions().mode() & 0o777 != b.metadata.permissions().mode() & 0o7777 {
            return Ok(false);
        }
    }

    if !read_contents {
        return Ok(true);
    }

    let chunk = size.min(HASH_BUFFER_SIZE as u64) as usize;
    if buffer.len() < 2 * chunk {
        buffer.resize(2 * chunk, 0);
    }
    let (left, right) = buffer.split_at_mut(chunk);
    let mut remaining = size;
    while remaining > 0 {
        let read = remaining.min(chunk as u64) as usize;
        a.file.read_exact(&mut left[..read])?;
        b.file.read_exact(&mut right[..read])?;
        if left[..read] != right[..read] {
            a.file.rewind()?;
            b.file.rewind()?;
            return Ok(false);
        }
        remaining -= read as u64;
    }

    let mut extra = [0];
    for file in [a, b] {
        let has_extra = match file.file.read_exact(&mut extra) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => false,
            Err(error) => return Err(error),
        };
        let actual = file.file.metadata()?;
        if has_extra
            || actual.len() != file.metadata.len()
            || actual.modified()? != file.metadata.modified()?
        {
            return Err(io::Error::other("File changed during scan"));
        }
    }
    Ok(true)
}

pub(crate) fn pairs<T>(
    left: Vec<T>,
    right: Vec<T>,
    compare: impl Fn(&T, &T) -> Ordering,
) -> impl Iterator<Item = (Option<T>, Option<T>)> {
    let mut left = left.into_iter().peekable();
    let mut right = right.into_iter().peekable();
    std::iter::from_fn(move || match (left.peek(), right.peek()) {
        (Some(a), Some(b)) => match compare(a, b) {
            Ordering::Less => Some((left.next(), None)),
            Ordering::Greater => Some((None, right.next())),
            Ordering::Equal => Some((left.next(), right.next())),
        },
        (Some(_), None) => Some((left.next(), None)),
        (None, Some(_)) => Some((None, right.next())),
        (None, None) => None,
    })
}
