use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ahash::HashMap;
use anyhow::{anyhow, ensure, Context, Result};
use cap_std::{ambient_authority, fs::Dir};

use crate::core::{diff_scans, DiffResult, FileMeta, ScanResult, SyncOptions};
use crate::hash::ContentHash;
use crate::links::{Contents, Desired, Destination, Link, LinkChange, Stamp};
use crate::paired::{
    self, Compared, FileRecord, FileWitness, PreviewPaths, ScanOptions, Totals, Trees,
};
use crate::receiver::{check_roots, ApplyStats, BatchMetadata, Receiver};
use crate::tape::{read_record, Records as TapeRecords, Scratch, Sort};

pub(crate) mod directories;
#[cfg(target_os = "linux")]
pub(crate) mod directory_permissions;
#[path = "disk_plan/hardlinks.rs"]
pub(crate) mod hardlinks;

const SCORED_CANDIDATES: usize = 32;
const APPLY_BATCH: usize = 512;
const LINK_OPERATION: u8 = 2;

#[repr(u8)]
#[derive(Clone, Copy)]
enum Change {
    Added,
    Modified,
    Renamed,
    Removed,
}

/// Directory metadata included in a local plan.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DirectoryMetadata {
    /// Leave directory metadata outside the plan.
    None,
    /// Preserve modification times.
    Times,
    /// Preserve modification times, permission bits and Linux POSIX ACLs.
    Permissions,
}

/// Optional metadata policies for a local plan.
pub struct MetadataOptions {
    /// Directory metadata to preserve.
    pub directories: DirectoryMetadata,
    /// Preserve regular-file POSIX access ACLs and user attributes on Linux.
    pub files: bool,
}

impl Default for MetadataOptions {
    fn default() -> Self {
        Self {
            directories: DirectoryMetadata::None,
            files: false,
        }
    }
}

/// Counts and leading entries from a completed plan.
pub struct Preview {
    /// File counts and logical bytes from both scans.
    pub totals: Totals,
    /// Added, modified, renamed and removed file counts.
    pub counts: [usize; 4],
    /// Hard-link repairs implied by the observed topology before copies.
    pub hard_link_repairs: usize,
    /// Directory creations and potential timestamp changes observed during planning.
    pub directory_changes: usize,
    /// Leading entries of each operation in report order.
    pub sample: PreviewPaths,
}

pub(crate) fn path_key(out: &mut Vec<u8>, path: &Path) -> Result<()> {
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(anyhow!("Invalid relative plan path"));
        };
        ensure!(!name.as_bytes().contains(&0), "NUL in plan path");
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out.push(0);
    Ok(())
}

fn attributes(out: &mut Vec<u8>, file: &FileMeta) {
    out.extend_from_slice(&file.size.to_le_bytes());
    timestamp(out, file.mtime);
    out.push(u8::from(file.permissions.is_some()));
    out.extend_from_slice(&file.permissions.unwrap_or_default().to_le_bytes());
}

pub(crate) fn timestamp(out: &mut Vec<u8>, mtime: SystemTime) {
    let (negative, since_epoch) = match mtime.duration_since(UNIX_EPOCH) {
        Ok(since) => (0, since),
        Err(before) => (1, before.duration()),
    };
    out.push(negative);
    out.extend_from_slice(&since_epoch.as_secs().to_le_bytes());
    out.extend_from_slice(&since_epoch.subsec_nanos().to_le_bytes());
}

pub(crate) fn stamp(out: &mut Vec<u8>, meta: &Stamp) {
    out.extend_from_slice(&meta.device.to_le_bytes());
    out.extend_from_slice(&meta.inode.to_le_bytes());
    out.extend_from_slice(&meta.size.to_le_bytes());
    out.extend_from_slice(&meta.mode.to_le_bytes());
    timestamp(out, meta.mtime);
    out.extend_from_slice(&meta.changed.0.to_le_bytes());
    out.extend_from_slice(&meta.changed.1.to_le_bytes());
}

pub(crate) fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = input.split_at_checked(N).ok_or_else(|| anyhow!("Truncated metadata"))?;
    *input = rest;
    Ok(field.try_into()?)
}

fn decode(mut input: &[u8]) -> Result<FileRecord> {
    let hash = read_hash(&mut input)?;
    let path = read_path(&mut input)?;
    let file = read_attributes(&mut input, path, hash)?;
    let witness = read_witness(&mut input)?;
    ensure!(input.is_empty(), "Trailing plan metadata");
    Ok(FileRecord { file, witness })
}

pub(crate) fn read_path(input: &mut &[u8]) -> Result<PathBuf> {
    let end = input
        .windows(2)
        .position(|pair| pair == [0, 0])
        .filter(|&end| end != 0)
        .ok_or_else(|| anyhow!("Missing plan path"))?;
    let path = OsString::from_vec(
        input[..end].iter().map(|&byte| if byte == 0 { b'/' } else { byte }).collect(),
    )
    .into();
    *input = &input[end + 2..];
    Ok(path)
}

pub(crate) fn read_hash(input: &mut &[u8]) -> Result<ContentHash> {
    let algorithm = take::<1>(input)?[0];
    let bytes = take(input)?;
    match algorithm {
        #[cfg(feature = "blake3")]
        0 => Ok(ContentHash::Blake3(bytes)),
        #[cfg(feature = "sha256")]
        1 => Ok(ContentHash::Sha256(bytes)),
        _ => Err(anyhow!("Invalid plan digest algorithm")),
    }
}

fn read_attributes(input: &mut &[u8], path: PathBuf, hash: ContentHash) -> Result<FileMeta> {
    let size = u64::from_le_bytes(take(input)?);
    let mtime = read_timestamp(input)?;
    let has_permissions = take::<1>(input)?[0];
    let mode = u32::from_le_bytes(take(input)?);
    ensure!(has_permissions <= 1, "Invalid plan metadata");
    let permissions = (has_permissions == 1).then_some(mode);
    Ok(FileMeta { path, size, mtime, hash, permissions })
}

pub(crate) fn read_timestamp(input: &mut &[u8]) -> Result<SystemTime> {
    let negative = take::<1>(input)?[0];
    let seconds = u64::from_le_bytes(take(input)?);
    let nanos = u32::from_le_bytes(take(input)?);
    ensure!(nanos < 1_000_000_000 && negative <= 1, "Invalid plan timestamp");
    let offset = Duration::new(seconds, nanos);
    if negative == 1 {
        UNIX_EPOCH.checked_sub(offset)
    } else {
        UNIX_EPOCH.checked_add(offset)
    }
    .ok_or_else(|| anyhow!("Plan timestamp overflow"))
}

pub(crate) fn read_stamp(input: &mut &[u8]) -> Result<Stamp> {
    Ok(Stamp {
        device: u64::from_le_bytes(take(input)?),
        inode: u64::from_le_bytes(take(input)?),
        size: u64::from_le_bytes(take(input)?),
        mode: u32::from_le_bytes(take(input)?),
        mtime: read_timestamp(input)?,
        changed: (i64::from_le_bytes(take(input)?), i64::from_le_bytes(take(input)?)),
    })
}

fn write_witness(out: &mut Vec<u8>, witness: Option<&FileWitness>) {
    out.push(u8::from(witness.is_some()));
    if let Some(witness) = witness {
        stamp(out, &witness.stamp);
        put_hash(out, &witness.attributes);
    }
}

fn read_witness(input: &mut &[u8]) -> Result<Option<FileWitness>> {
    match take::<1>(input)? {
        [0] => Ok(None),
        [1] => Ok(Some(FileWitness {
            stamp: read_stamp(input)?,
            attributes: read_hash(input)?,
        })),
        _ => Err(anyhow!("Invalid file metadata observation")),
    }
}

struct Records {
    tape: TapeRecords,
    head: Option<FileRecord>,
    bytes: Vec<u8>,
}

impl Records {
    fn new(tape: TapeRecords) -> Result<Self> {
        let mut records = Self { tape, head: None, bytes: Vec::new() };
        records.next()?;
        Ok(records)
    }

    fn next(&mut self) -> Result<Option<FileRecord>> {
        let next = if read_record(&mut self.tape, &mut self.bytes)? {
            Some(decode(&self.bytes)?)
        } else {
            None
        };
        Ok(std::mem::replace(&mut self.head, next))
    }

    fn next_if_hash(&mut self, hash: &ContentHash) -> Result<Option<FileRecord>> {
        if self.head.as_ref().is_some_and(|record| record.file.hash == *hash) {
            self.next()
        } else {
            Ok(None)
        }
    }
}

pub(crate) fn put_hash(out: &mut Vec<u8>, hash: &ContentHash) {
    out.push(u8::from(hash.algorithm() == "SHA-256"));
    out.extend_from_slice(hash.as_bytes());
}

fn entry(
    bytes: &mut Vec<u8>,
    kind: Change,
    file: &FileRecord,
    old: Option<&FileRecord>,
) -> Result<()> {
    bytes.clear();
    bytes.push(kind as u8);
    for record in std::iter::once(file).chain(old) {
        path_key(bytes, &record.file.path)?;
        put_hash(bytes, &record.file.hash);
        attributes(bytes, &record.file);
        write_witness(bytes, record.witness.as_ref());
    }
    Ok(())
}

fn scan(files: impl IntoIterator<Item = FileMeta>) -> ScanResult {
    ScanResult {
        root: PathBuf::new(),
        files: files.into_iter().collect(),
        scan_time: UNIX_EPOCH,
    }
}

fn split_records(
    records: impl IntoIterator<Item = FileRecord>,
) -> (ScanResult, HashMap<PathBuf, FileWitness>) {
    let mut witnesses = HashMap::default();
    let files = scan(records.into_iter().map(|record| {
        if let Some(witness) = record.witness {
            witnesses.insert(record.file.path.clone(), witness);
        }
        record.file
    }));
    (files, witnesses)
}

fn emit_remaining(
    source: impl IntoIterator<Item = FileRecord>,
    dest: impl IntoIterator<Item = FileRecord>,
    emit: &mut impl FnMut(Change, &FileRecord, Option<&FileRecord>) -> Result<()>,
) -> Result<()> {
    let (source, mut source_witnesses) = split_records(source);
    let (dest, mut dest_witnesses) = split_records(dest);
    let diff = diff_scans(&source, &dest)?;
    let restore = |file: FileMeta, witnesses: &mut HashMap<PathBuf, FileWitness>| FileRecord {
        witness: witnesses.remove(&file.path),
        file,
    };

    ensure!(diff.modified.is_empty(), "Expected unmatched files");
    for file in diff.added {
        emit(Change::Added, &restore(file, &mut source_witnesses), None)?;
    }
    for (old, new) in diff.renamed {
        emit(
            Change::Renamed,
            &restore(new, &mut source_witnesses),
            Some(&restore(old, &mut dest_witnesses)),
        )?;
    }
    for file in diff.removed {
        emit(Change::Removed, &restore(file, &mut dest_witnesses), None)?;
    }
    Ok(())
}

fn plan(
    mut source: Records,
    mut dest: Records,
    emit: &mut impl FnMut(Change, &FileRecord, Option<&FileRecord>) -> Result<()>,
) -> Result<()> {
    use std::cmp::Ordering::*;
    let mut tail = VecDeque::with_capacity(SCORED_CANDIDATES);
    while source.head.is_some() || dest.head.is_some() {
        let ordering = match (&source.head, &dest.head) {
            (Some(a), Some(b)) => (a.file.hash.algorithm(), a.file.hash.as_bytes())
                .cmp(&(b.file.hash.algorithm(), b.file.hash.as_bytes())),
            (Some(_), None) => Less,
            (None, _) => Greater,
        };
        match ordering {
            Less => emit(
                Change::Added,
                &source.next()?.ok_or_else(|| anyhow!("Missing plan source"))?,
                None,
            )?,
            Greater => emit(
                Change::Removed,
                &dest.next()?.ok_or_else(|| anyhow!("Missing plan destination"))?,
                None,
            )?,
            Equal => {
                let hash = source
                    .head
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing plan source"))?
                    .file
                    .hash
                    .clone();
                while tail.len() < SCORED_CANDIDATES {
                    let Some(old) = dest.next_if_hash(&hash)? else {
                        break;
                    };
                    tail.push_back(old);
                }
                while let Some(next) = dest.next_if_hash(&hash)? {
                    let old =
                        tail.pop_front().ok_or_else(|| anyhow!("Missing rename candidate"))?;
                    tail.push_back(next);
                    if let Some(new) = source.next_if_hash(&hash)? {
                        emit(Change::Renamed, &new, Some(&old))?;
                    } else {
                        emit(Change::Removed, &old, None)?;
                    }
                }
                let mut remaining = Vec::with_capacity(tail.len());
                while remaining.len() < tail.len() {
                    let Some(new) = source.next_if_hash(&hash)? else {
                        break;
                    };
                    remaining.push(new);
                }
                emit_remaining(remaining, tail.drain(..), emit)?;
            },
        }
    }
    Ok(())
}

struct Report {
    sort: Sort,
    bytes: Vec<u8>,
    counts: [usize; 4],
}

impl Report {
    fn push_link(&mut self, change: LinkChange) -> Result<()> {
        let kind = match (&change.desired, &change.observed) {
            (Some(_), None) => Change::Added,
            (Some(_), Some(_)) => Change::Modified,
            (None, Some(_)) => Change::Removed,
            (None, None) => return Err(anyhow!("Empty symbolic link change")),
        };
        let bytes = &mut self.bytes;
        bytes.clear();
        bytes.push(kind as u8);
        path_key(bytes, &change.path)?;
        bytes.push(LINK_OPERATION);
        match &change.desired {
            None => bytes.push(0),
            Some(Desired::File(record)) => {
                bytes.push(1);
                put_hash(bytes, &record.file.hash);
                attributes(bytes, &record.file);
                write_witness(bytes, record.witness.as_ref());
            },
            Some(Desired::Link(link)) => {
                bytes.push(2);
                stamp(bytes, &link.stamp);
                put_target(bytes, &link.target)?;
            },
        }
        if let Some(observed) = &change.observed {
            bytes.push(match &observed.contents {
                None => 1,
                Some(Contents::File(_)) => 2,
                Some(Contents::Link(_)) => 3,
            });
            stamp(bytes, &observed.stamp);
            match &observed.contents {
                None => (),
                Some(Contents::File(hash)) => put_hash(bytes, hash),
                Some(Contents::Link(target)) => put_target(bytes, target)?,
            }
        } else {
            bytes.push(0);
        }
        self.sort.push(bytes)?;
        self.counts[kind as usize] += 1;
        Ok(())
    }

    fn push(&mut self, kind: Change, file: &FileRecord, old: Option<&FileRecord>) -> Result<()> {
        entry(&mut self.bytes, kind, file, old)?;
        self.sort.push(&self.bytes)?;
        self.counts[kind as usize] += 1;
        Ok(())
    }
}

struct Builder {
    source: Sort,
    dest: Sort,
    report: Report,
    topology: Option<hardlinks::Builder>,
    directories: Option<directories::Plan>,
    directory_changes: usize,
    bytes: Vec<u8>,
    totals: Totals,
}

impl Builder {
    fn observe(&mut self, batch: Compared) -> Result<()> {
        if let Some(directory) = batch.directory {
            let plan = self.directories.as_mut().context("Missing directory plan")?;
            self.directory_changes += usize::from(directory.changed());
            return plan.push(&directory, &mut self.bytes);
        }
        for ((count, bytes), (new_count, new_bytes)) in self.totals.iter_mut().zip(batch.totals) {
            *count += new_count;
            *bytes = bytes.saturating_add(new_bytes);
        }
        for change in batch.links {
            self.report.push_link(change)?;
        }
        if let Some(topology) = &mut self.topology {
            for observation in &batch.hard_links {
                topology.push(observation)?;
            }
        }
        let [mut left, mut right] = batch.files;
        left.sort_unstable_by(|a, b| a.file.path.cmp(&b.file.path));
        right.sort_unstable_by(|a, b| a.file.path.cmp(&b.file.path));

        for (new, old) in paired::pairs(left, right, |a, b| a.file.path.cmp(&b.file.path)) {
            let (sort, file) = match (new, old) {
                (Some(new), Some(old)) => {
                    self.report.push(Change::Modified, &new, Some(&old))?;
                    continue;
                },
                (Some(new), None) => (&mut self.source, new),
                (None, Some(old)) => (&mut self.dest, old),
                (None, None) => continue,
            };
            self.bytes.clear();
            put_hash(&mut self.bytes, &file.file.hash);
            path_key(&mut self.bytes, &file.file.path)?;
            attributes(&mut self.bytes, &file.file);
            write_witness(&mut self.bytes, file.witness.as_ref());
            sort.push(&self.bytes)?;
        }

        Ok(())
    }
}

fn read_report_entry(path: PathBuf, input: &mut &[u8]) -> Result<FileRecord> {
    let hash = read_hash(input)?;
    let file = read_attributes(input, path, hash)?;
    let witness = read_witness(input)?;
    Ok(FileRecord { file, witness })
}

fn put_target(bytes: &mut Vec<u8>, target: &Path) -> Result<()> {
    let target = target.as_os_str().as_bytes();
    bytes.extend_from_slice(&u32::try_from(target.len())?.to_le_bytes());
    bytes.extend_from_slice(target);
    Ok(())
}

fn read_target(input: &mut &[u8]) -> Result<PathBuf> {
    let length = usize::try_from(u32::from_le_bytes(take(input)?))?;
    let (target, remaining) =
        input.split_at_checked(length).context("Truncated symbolic link target")?;
    *input = remaining;
    Ok(OsString::from_vec(target.to_vec()).into())
}

fn read_link_change(path: PathBuf, input: &mut &[u8]) -> Result<LinkChange> {
    ensure!(take::<1>(input)?[0] == LINK_OPERATION, "Invalid symbolic link marker");
    let desired = match take::<1>(input)?[0] {
        0 => None,
        1 => Some(Desired::File(read_report_entry(path.clone(), input)?)),
        2 => Some(Desired::Link(Link {
            stamp: read_stamp(input)?,
            target: read_target(input)?,
        })),
        _ => return Err(anyhow!("Invalid symbolic link operation")),
    };
    let observed = match take::<1>(input)?[0] {
        0 => None,
        1 => Some(Destination {
            stamp: read_stamp(input)?,
            contents: None,
        }),
        2 => Some(Destination {
            stamp: read_stamp(input)?,
            contents: Some(Contents::File(read_hash(input)?)),
        }),
        3 => Some(Destination {
            stamp: read_stamp(input)?,
            contents: Some(Contents::Link(read_target(input)?)),
        }),
        _ => return Err(anyhow!("Invalid symbolic link precondition")),
    };
    Ok(LinkChange { path, desired, observed })
}

fn sample(report: &mut TapeRecords, counts: [usize; 4]) -> Result<PreviewPaths> {
    let mut sample = PreviewPaths::default();
    let mut remaining = counts.map(|count| count.min(5));
    let mut bytes = Vec::new();
    while remaining.iter().any(|&count| count != 0) && read_record(report, &mut bytes)? {
        let kind = *bytes.first().context("Empty plan record")?;
        let count = remaining
            .get_mut(kind as usize)
            .ok_or_else(|| anyhow!("Invalid plan operation"))?;
        if *count == 0 {
            continue;
        }
        let (_, mutation) = operation(&bytes)?;
        let (path, old) = match mutation {
            Operation::File(file, old) => (file.file.path, old.map(|record| record.file.path)),
            Operation::Link(change) => (change.path, None),
        };
        match kind {
            0 => sample.added.push(path),
            1 => sample.modified.push(path),
            2 => sample.renamed.push((old.context("Missing rename source")?, path)),
            3 => sample.removed.push(path),
            _ => return Err(anyhow!("Invalid plan operation")),
        }
        *count -= 1;
    }
    ensure!(remaining == [0; 4], "Incomplete plan report");
    Ok(sample)
}

struct Built {
    totals: Totals,
    counts: [usize; 4],
    tape: TapeRecords,
    topology: Option<hardlinks::Prepared>,
    directories: Option<directories::Plan>,
    directory_changes: usize,
}

fn build(trees: Trees<'_>, excludes: &[String], scratch: &Scratch) -> Result<Built> {
    let builder = Mutex::new(Builder {
        source: Sort::new(scratch),
        dest: Sort::new(scratch),
        topology: trees.options.hard_links.then(|| hardlinks::Builder::new(scratch)),
        directories: (trees.directory_metadata != DirectoryMetadata::None)
            .then(|| directories::Plan::new(scratch)),
        directory_changes: 0,
        report: Report {
            sort: Sort::new(scratch),
            bytes: Vec::new(),
            counts: [0; 4],
        },
        bytes: Vec::new(),
        totals: [(0, 0); 2],
    });

    paired::scan_batches(trees, excludes, scratch, &|batch| {
        builder
            .lock()
            .map_err(|_| anyhow!("Plan construction state unavailable"))?
            .observe(batch)
    })?;

    let Builder {
        source,
        dest,
        mut report,
        topology,
        totals,
        directories,
        directory_changes,
        ..
    } = builder
        .into_inner()
        .map_err(|_| anyhow!("Plan construction state unavailable"))?;
    if dest.is_empty() {
        source.replay(|bytes| report.push(Change::Added, &decode(bytes)?, None))?;
    } else if source.is_empty() {
        dest.replay(|bytes| report.push(Change::Removed, &decode(bytes)?, None))?;
    } else {
        plan(
            Records::new(source.finish()?)?,
            Records::new(dest.finish()?)?,
            &mut |kind, file, old| report.push(kind, file, old),
        )?;
    }
    Ok(Built {
        totals,
        counts: report.counts,
        tape: report.sort.finish()?,
        topology: topology.map(hardlinks::Builder::finish).transpose()?,
        directories,
        directory_changes,
    })
}

/// A complete plan with the directory handles used to observe it.
pub struct Prepared {
    /// Counts and leading entries to present before applying the plan.
    pub preview: Preview,
    tape: TapeRecords,
    topology: Option<hardlinks::Prepared>,
    directories: Option<directories::Plan>,
    metadata: MetadataOptions,
    source: Dir,
    receiver: Option<Receiver>,
}

/// Prepare a complete plan before making changes to destination files.
pub fn prepare(
    source: &Path,
    dest: &Path,
    excludes: &[String],
    dry_run: bool,
    verbose: bool,
    options: ScanOptions,
) -> Result<Prepared> {
    prepare_with_directory_times(source, dest, excludes, dry_run, verbose, options, false)
}

/// Prepare regular file work with optional directory timestamp preservation.
pub fn prepare_with_directory_times(
    source: &Path,
    dest: &Path,
    excludes: &[String],
    dry_run: bool,
    verbose: bool,
    options: ScanOptions,
    directory_times: bool,
) -> Result<Prepared> {
    let attributes = if directory_times {
        DirectoryMetadata::Times
    } else {
        DirectoryMetadata::None
    };
    prepare_with_directory_metadata(source, dest, excludes, dry_run, verbose, options, attributes)
}

/// Prepare regular file work with a selected directory metadata policy.
pub fn prepare_with_directory_metadata(
    source: &Path,
    dest: &Path,
    excludes: &[String],
    dry_run: bool,
    verbose: bool,
    options: ScanOptions,
    directory_metadata: DirectoryMetadata,
) -> Result<Prepared> {
    let metadata = MetadataOptions {
        directories: directory_metadata,
        files: false,
    };
    prepare_with_metadata(source, dest, excludes, dry_run, verbose, options, metadata)
}

/// Prepare regular file work with selected local metadata policies.
pub fn prepare_with_metadata(
    source: &Path,
    dest: &Path,
    excludes: &[String],
    dry_run: bool,
    verbose: bool,
    options: ScanOptions,
    metadata: MetadataOptions,
) -> Result<Prepared> {
    let scratch = std::env::temp_dir();
    prepare_in(source, dest, excludes, dry_run, verbose, (options, metadata), &scratch)
}

fn prepare_in(
    source: &Path,
    dest: &Path,
    excludes: &[String],
    dry_run: bool,
    verbose: bool,
    (options, metadata): (ScanOptions, MetadataOptions),
    scratch: &Path,
) -> Result<Prepared> {
    #[cfg(not(target_os = "linux"))]
    ensure!(
        metadata.directories != DirectoryMetadata::Permissions && !metadata.files,
        "ACL and extended attribute preservation require Linux"
    );
    check_roots(source, dest)?;
    let scratch = Scratch::new(scratch.to_path_buf(), [source, dest]);
    let source = Dir::open_ambient_dir(source, ambient_authority())?;
    let receiver = (!dry_run)
        .then(|| {
            Receiver::open_for_plan(dest, metadata.directories == DirectoryMetadata::Permissions)
        })
        .transpose()?;
    let Built {
        totals,
        counts,
        mut tape,
        mut topology,
        directories,
        directory_changes,
    } = if let Some(receiver) = &receiver {
        build(
            Trees {
                source: &source,
                dest: receiver.directory(),
                options,
                for_apply: true,
                directory_metadata: metadata.directories,
                #[cfg(target_os = "linux")]
                file_metadata: metadata.files,
            },
            excludes,
            &scratch,
        )?
    } else {
        let dest = Dir::open_ambient_dir(dest, ambient_authority())?;
        build(
            Trees {
                source: &source,
                dest: &dest,
                options,
                for_apply: false,
                directory_metadata: metadata.directories,
                #[cfg(target_os = "linux")]
                file_metadata: metadata.files,
            },
            excludes,
            &scratch,
        )?
    };
    let hard_link_repairs = topology
        .as_mut()
        .map(hardlinks::Prepared::preview)
        .transpose()?
        .unwrap_or_default();
    let sample = if verbose {
        let start = tape.stream_position()?;
        let sample = sample(&mut tape, counts)?;
        tape.seek(SeekFrom::Start(start))?;
        sample
    } else {
        PreviewPaths::default()
    };
    Ok(Prepared {
        preview: Preview {
            totals,
            counts,
            hard_link_repairs,
            directory_changes,
            sample,
        },
        tape,
        topology,
        directories,
        metadata,
        source,
        receiver,
    })
}

enum Operation {
    File(FileRecord, Option<FileRecord>),
    Link(LinkChange),
}

fn next_operation(tape: &mut TapeRecords, buffer: &mut Vec<u8>) -> Result<(u8, Operation)> {
    ensure!(read_record(tape, buffer)?, "Incomplete plan");
    operation(buffer)
}

fn operation(bytes: &[u8]) -> Result<(u8, Operation)> {
    let (&kind, mut input) = bytes.split_first().ok_or_else(|| anyhow!("Empty plan record"))?;
    let path = read_path(&mut input)?;
    let operation = if input.first() == Some(&LINK_OPERATION) {
        Operation::Link(read_link_change(path, &mut input)?)
    } else {
        let file = read_report_entry(path, &mut input)?;
        let old = match kind {
            0 | 3 => None,
            1 | 2 => {
                let path = read_path(&mut input)?;
                Some(read_report_entry(path, &mut input)?)
            },
            _ => return Err(anyhow!("Invalid plan operation")),
        };
        Operation::File(file, old)
    };
    ensure!(input.is_empty(), "Trailing plan operation data");
    Ok((kind, operation))
}

fn add_stats(total: &mut ApplyStats, batch: ApplyStats) {
    total.copied_bytes += batch.copied_bytes;
    total.reused_bytes += batch.reused_bytes;
    total.cloned_bytes += batch.cloned_bytes;
    total.deleted_files += batch.deleted_files;
    total.protected_files += batch.protected_files;
    total.hard_link_repairs += batch.hard_link_repairs;
}

struct CopyPaths {
    tape: TapeRecords,
    start: u64,
    head: Option<(PathBuf, hardlinks::Payload)>,
    buffer: Vec<u8>,
}

impl CopyPaths {
    fn new(mut tape: TapeRecords) -> Result<Self> {
        let start = tape.stream_position()?;
        let mut paths = Self {
            tape,
            start,
            head: None,
            buffer: Vec::new(),
        };
        paths.advance()?;
        Ok(paths)
    }

    fn advance(&mut self) -> Result<()> {
        self.head = if read_record(&mut self.tape, &mut self.buffer)? {
            Some(hardlinks::copy_record(&self.buffer)?)
        } else {
            None
        };
        Ok(())
    }

    fn restart(&mut self) -> Result<()> {
        self.tape.seek(SeekFrom::Start(self.start))?;
        self.advance()
    }

    fn policy(&mut self, path: &Path) -> Result<Option<&hardlinks::Payload>> {
        while self.head.as_ref().is_some_and(|(head, _)| head.as_path() < path) {
            self.advance()?;
        }
        Ok(self.head.as_ref().filter(|(head, _)| head == path).map(|(_, policy)| policy))
    }
}

/// Namespace and timestamp changes made by the directory plan.
#[derive(Default)]
pub struct DirectoryStats {
    /// Selected directories created before payload publication.
    pub created: usize,
    /// Directory modification times synchronized.
    pub timestamps: usize,
    /// Directories whose permission bits or ACLs were synchronized.
    pub permissions: usize,
}

fn remember(record: FileRecord, witnesses: &mut HashMap<PathBuf, FileWitness>) -> FileMeta {
    if let Some(witness) = record.witness {
        witnesses.insert(record.file.path.clone(), witness);
    }
    record.file
}

impl Prepared {
    /// Publish all copies before beginning authorized removals.
    pub fn apply(
        self,
        options: &SyncOptions,
        checkpoint: impl FnMut(&str) -> Result<()>,
    ) -> Result<ApplyStats> {
        self.apply_with_directory_stats(options, checkpoint).map(|(stats, _)| stats)
    }

    /// Publish the plan and return regular file and directory statistics.
    pub fn apply_with_directory_stats(
        mut self,
        options: &SyncOptions,
        checkpoint: impl FnMut(&str) -> Result<()>,
    ) -> Result<(ApplyStats, DirectoryStats)> {
        let mut receiver = self.receiver.take().context("A dry-run plan cannot be applied")?;
        #[cfg(target_os = "linux")]
        {
            receiver.enable_directory_access(
                self.metadata.directories == DirectoryMetadata::Permissions,
            );
            receiver.enable_file_metadata(self.metadata.files);
        }
        let result = self.apply_to(&mut receiver, options, checkpoint);
        #[cfg(target_os = "linux")]
        if let Err(restore) = receiver.finish_directory_access() {
            return match result {
                Ok(_) => Err(restore.context("Cannot restore destination directory access")),
                Err(error) => Err(error
                    .context(format!("Cannot restore destination directory access ({restore:#})"))),
            };
        }
        result
    }

    fn apply_to(
        self,
        receiver: &mut Receiver,
        options: &SyncOptions,
        mut checkpoint: impl FnMut(&str) -> Result<()>,
    ) -> Result<(ApplyStats, DirectoryStats)> {
        let Self {
            preview,
            mut tape,
            mut topology,
            directories,
            metadata,
            source,
            ..
        } = self;
        let [added, modified, renamed, removed] = preview.counts;
        let copies = added + modified + renamed;
        let first_rename = added + modified;
        let mut copy_paths = topology
            .as_mut()
            .map(hardlinks::Prepared::copy_paths)
            .transpose()?
            .flatten()
            .map(CopyPaths::new)
            .transpose()?;
        let mut start_removals = None;
        let mut buffer = Vec::new();
        let mut stats = ApplyStats::default();
        let mut directory_stats = DirectoryStats::default();
        let directories = if let Some(plan) = directories {
            let (opened, count) =
                plan.prepare(&source, receiver, metadata.directories, &mut checkpoint)?;
            directory_stats.created = count;
            Some(opened)
        } else {
            None
        };
        let mut publish_options = options.clone();
        publish_options.delete_removed = false;
        checkpoint("before-copy")?;

        for offset in (0..copies).step_by(APPLY_BATCH) {
            let mut diff = DiffResult::default();
            let mut observed = Vec::new();
            let mut links = Vec::new();
            let mut hard_links = HashMap::default();
            let [mut source_witnesses, mut dest_witnesses] =
                [HashMap::default(), HashMap::default()];
            for index in offset..copies.min(offset + APPLY_BATCH) {
                if renamed != 0 && index == first_rename && options.delete_removed {
                    start_removals = Some(tape.stream_position()?);
                }
                if index == added || index == first_rename {
                    if let Some(paths) = &mut copy_paths {
                        paths.restart()?;
                    }
                }
                let (kind, operation) = next_operation(&mut tape, &mut buffer)?;
                if let (Operation::File(file, _), Some(paths)) = (&operation, &mut copy_paths) {
                    match paths.policy(&file.file.path)? {
                        Some(hardlinks::Payload::Alias) => continue,
                        Some(hardlinks::Payload::Replace(stamps)) => {
                            ensure!(
                                kind == Change::Modified as u8,
                                "Unexpected hard link replacement"
                            );
                            hard_links.insert(file.file.path.clone(), stamps.clone());
                        },
                        None => (),
                    }
                }
                match (kind, operation) {
                    (0, Operation::File(file, None)) => {
                        diff.added.push(remember(file, &mut source_witnesses));
                    },
                    (1, Operation::File(file, Some(old))) => {
                        observed.push(remember(old, &mut dest_witnesses));
                        diff.modified.push(remember(file, &mut source_witnesses));
                    },
                    (2, Operation::File(file, Some(old))) => {
                        diff.renamed.push((old.file, remember(file, &mut source_witnesses)))
                    },
                    (0 | 1, Operation::Link(change)) => links.push(change),
                    _ => return Err(anyhow!("Unexpected operation in copy phase")),
                }
            }
            #[cfg(target_os = "linux")]
            let files = [source_witnesses, dest_witnesses];
            add_stats(
                &mut stats,
                receiver
                    .apply_batch(
                        &source,
                        Some(&observed),
                        &diff,
                        &links,
                        BatchMetadata {
                            hard_links: Some(&hard_links),
                            #[cfg(target_os = "linux")]
                            files: Some(&files),
                        },
                        &publish_options,
                    )
                    .with_context(|| format!("Cannot publish copy batch at {offset}"))?,
            );
            checkpoint("copy-batch")?;
        }

        drop(copy_paths);
        if let Some(topology) = topology {
            add_stats(
                &mut stats,
                receiver.apply_hard_links(&source, topology, options, &mut checkpoint)?,
            );
        }

        if options.delete_removed && renamed + removed != 0 {
            checkpoint("before-removals")?;
            if let Some(position) = start_removals {
                tape.seek(SeekFrom::Start(position))?;
            }
            let removals = renamed + removed;
            for offset in (0..removals).step_by(APPLY_BATCH) {
                let mut diff = DiffResult::default();
                let mut links = Vec::new();
                let mut witnesses = HashMap::default();
                for _ in offset..removals.min(offset + APPLY_BATCH) {
                    match next_operation(&mut tape, &mut buffer)? {
                        (2, Operation::File(_, Some(old))) => {
                            diff.removed.push(remember(old, &mut witnesses))
                        },
                        (3, Operation::File(file, None)) => {
                            diff.removed.push(remember(file, &mut witnesses))
                        },
                        (3, Operation::Link(change)) => links.push(change),
                        _ => return Err(anyhow!("Unexpected operation in removal phase")),
                    }
                }
                add_stats(
                    &mut stats,
                    receiver
                        .apply_batch(
                            &source,
                            None,
                            &diff,
                            &links,
                            BatchMetadata {
                                hard_links: None,
                                #[cfg(target_os = "linux")]
                                files: Some(&[HashMap::default(), witnesses]),
                            },
                            options,
                        )
                        .with_context(|| format!("Cannot apply removal batch at {offset}"))?,
                );
                checkpoint("removal-batch")?;
            }
        }

        #[cfg(target_os = "linux")]
        receiver.finish_directory_access()?;
        if let Some(records) = directories {
            let (times, permissions) = directories::finish(
                records,
                &source,
                receiver,
                metadata.directories,
                &mut checkpoint,
            )?;
            directory_stats.timestamps = times;
            directory_stats.permissions = permissions;
        }

        Ok((stats, directory_stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, FileTimes, Permissions};
    use std::os::unix::fs::PermissionsExt;

    fn fixture(root: &Path, path: &Path, contents: &[u8], mode: u32) -> Result<()> {
        let path = root.join(path);
        fs::create_dir_all(path.parent().ok_or_else(|| anyhow!("Missing fixture parent"))?)?;
        fs::write(&path, contents)?;
        fs::set_permissions(&path, Permissions::from_mode(mode))?;
        File::open(path)?.set_times(
            FileTimes::new().set_modified(UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)),
        )?;
        Ok(())
    }

    #[test]
    fn filesystem_plan_matches_all_operations_and_preconditions() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source_root = root.path().join("source");
        let dest_root = root.path().join("dest");
        // APFS requires valid UTF-8 when creating filenames.
        let name = if cfg!(target_vendor = "apple") {
            OsString::from("aa/added-雪\n\t")
        } else {
            OsString::from_vec(b"aa/added-\xff\n\t".to_vec())
        };
        fixture(&source_root, Path::new(&name), b"new", 0o644)?;
        fixture(&source_root, Path::new("aa!/added"), b"new", 0o644)?;
        fixture(&source_root, Path::new("same"), b"same", 0o644)?;
        fixture(&dest_root, Path::new("same"), b"same", 0o644)?;
        fixture(&source_root, Path::new("changed"), b"new!", 0o600)?;
        fixture(&dest_root, Path::new("changed"), b"old!", 0o644)?;
        fixture(&dest_root, Path::new("removed"), b"removed", 0o604)?;
        for count in [31usize, 32, 33, 5_000] {
            let group = format!("group-{count}/{}", "long".repeat(52));
            let payload = count.to_le_bytes();
            for index in 0..count {
                let name = format!("{group}/renamed-{index:04}");
                fixture(&source_root, &Path::new("new").join(&name), &payload, 0o640)?;
                fixture(&dest_root, &Path::new("old").join(&name), &payload, 0o644)?;
            }
        }

        let reference = paired::scan(&source_root, &dest_root, &[])?;
        let diff = crate::core::diff_scans_with_metadata(&reference.source, &reference.dest, true)?;
        let Prepared { preview, mut tape, .. } = prepare_in(
            &source_root,
            &dest_root,
            &[],
            true,
            true,
            (
                ScanOptions {
                    comparison: paired::Comparison::Content,
                    links: false,
                    hard_links: false,
                },
                MetadataOptions::default(),
            ),
            root.path(),
        )?;
        assert_eq!(preview.counts, [2, 1, 5_096, 1]);
        assert_eq!(preview.totals, reference.totals);
        let mut bytes = Vec::new();
        let mut expected = Vec::new();
        for (kind, file, old) in diff
            .added
            .iter()
            .map(|file| (Change::Added, file, None))
            .chain(diff.modified.iter().map(|file| {
                let observed = reference.dest.files.iter().find(|dest| dest.path == file.path);
                (Change::Modified, file, observed)
            }))
            .chain(diff.renamed.iter().map(|(old, new)| (Change::Renamed, new, Some(old))))
            .chain(diff.removed.iter().map(|file| (Change::Removed, file, None)))
        {
            assert!(read_record(&mut tape, &mut bytes)?);
            entry(
                &mut expected,
                kind,
                &file.clone().into(),
                old.map(|file| file.clone().into()).as_ref(),
            )?;
            assert_eq!(bytes, expected);
        }
        assert!(!read_record(&mut tape, &mut bytes)?);
        assert!(prepare_in(
            &source_root,
            &dest_root,
            &[],
            true,
            false,
            (
                ScanOptions {
                    comparison: paired::Comparison::Content,
                    links: false,
                    hard_links: false,
                },
                MetadataOptions::default()
            ),
            &dest_root
        )
        .is_err());
        assert!(!dest_root.join(".jan-tmp").exists());
        Ok(())
    }
}
