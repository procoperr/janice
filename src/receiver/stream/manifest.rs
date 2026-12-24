use std::ffi::{OsStr, OsString};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use cap_std::{ambient_authority, fs::Dir};
use rayon::prelude::*;

use crate::core::hash_opened;
use crate::disk_plan::DirectoryMetadata;
use crate::hash::{hash_bytes, HASH_BUFFER_SIZE};
use crate::links::Link;
use crate::receiver::{open_regular, validate_path};
use crate::tape::{read_record, Records, Scratch, Sort, Tape};
use crate::walk::{ignore_witness, visit_leaves, IgnoreWitness};

use super::{
    delete,
    directories::{DirectorySource, SourceBuilder},
    empty_hash,
    link::MAX_TARGET_BYTES,
    session_fields, Entry, LinkDeclaration, LinkTarget, LiteralTarget, ReceiveOptions,
    SourceIdentity, Stamp, CONTENT_OFFSET, FILE_FIELDS_LEN, MAX_LITERAL_BYTES, MAX_PATH_BYTES,
    MAX_STREAM_BYTES,
};

const BATCH_FILES: usize = 512;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024 * 1024;

/// A validated source manifest and the directory used to observe it.
pub struct PreparedSession {
    source: Dir,
    records: Records,
    index: Option<Index>,
    buffer: Vec<u8>,
    pub(super) links: bool,
    pub(super) hard_links: bool,
    pub(super) file_metadata: bool,
    pub(super) directories: Option<DirectorySource>,
    pub(super) deletion: Option<delete::Source>,
    pub(super) sparse: bool,
    pub(super) delta: bool,
}

impl PreparedSession {
    /// Complete all source preflight before opening the transport.
    pub fn new(source: &Path, excludes: &[String], links: bool) -> Result<Self> {
        Self::with_options(source, excludes, ReceiveOptions { links, ..ReceiveOptions::default() })
    }

    /// Prepare a bounded source manifest with regular-file inode groups.
    pub fn with_hard_links(source: &Path, excludes: &[String], links: bool) -> Result<Self> {
        Self::with_options(
            source,
            excludes,
            ReceiveOptions {
                links,
                hard_links: true,
                ..ReceiveOptions::default()
            },
        )
    }

    /// Prepare a Linux metadata session using the indexed sender.
    pub fn with_file_metadata(
        source: &Path,
        excludes: &[String],
        links: bool,
        hard_links: bool,
    ) -> Result<Self> {
        Self::with_options(
            source,
            excludes,
            ReceiveOptions {
                links,
                hard_links,
                file_metadata: true,
                ..ReceiveOptions::default()
            },
        )
    }

    /// Prepare an indexed source manifest with directory modification times.
    pub fn with_directory_times(
        source: &Path,
        excludes: &[String],
        links: bool,
        hard_links: bool,
        file_metadata: bool,
    ) -> Result<Self> {
        Self::with_options(
            source,
            excludes,
            ReceiveOptions {
                links,
                hard_links,
                file_metadata,
                directory_times: true,
                ..ReceiveOptions::default()
            },
        )
    }

    /// Prepare an indexed source manifest with Linux directory permissions and times.
    pub fn with_directory_permissions(
        source: &Path,
        excludes: &[String],
        links: bool,
        hard_links: bool,
        file_metadata: bool,
    ) -> Result<Self> {
        Self::with_options(
            source,
            excludes,
            ReceiveOptions {
                links,
                hard_links,
                file_metadata,
                directory_permissions: true,
                ..ReceiveOptions::default()
            },
        )
    }

    /// Prepare a session that authorizes scoped destination-only removal.
    #[doc(hidden)]
    pub fn with_delete(
        source: &Path,
        excludes: &[String],
        links: bool,
        hard_links: bool,
        file_metadata: bool,
        metadata: DirectoryMetadata,
    ) -> Result<Self> {
        Self::with_options(
            source,
            excludes,
            ReceiveOptions {
                links,
                hard_links,
                file_metadata,
                directory_times: metadata == DirectoryMetadata::Times,
                directory_permissions: metadata == DirectoryMetadata::Permissions,
                delete: true,
                ..ReceiveOptions::default()
            },
        )
    }

    /// Complete source preflight for the selected SSH session options.
    #[doc(hidden)]
    pub fn with_options(
        source: &Path,
        excludes: &[String],
        options: ReceiveOptions,
    ) -> Result<Self> {
        let ReceiveOptions {
            links,
            hard_links,
            file_metadata,
            directory_times,
            directory_permissions: permissions,
            delete,
            sparse,
            delta,
        } = options;
        ensure!(
            !(file_metadata || permissions) || cfg!(target_os = "linux"),
            "SSH ACL and extended attribute preservation requires Linux"
        );
        let directory_times = directory_times || permissions;
        let indexed = hard_links || file_metadata || directory_times || delete || sparse || delta;
        let canonical = source.canonicalize()?;
        let scratch = Scratch::new(std::env::temp_dir(), [canonical.as_path()]);
        let source = Dir::open_ambient_dir(&canonical, ambient_authority())
            .with_context(|| format!("Cannot open {}", canonical.display()))?;
        let deletion = if delete {
            Some(delete::Source {
                scratch: scratch.clone(),
                excludes: excludes.to_vec(),
                root: Stamp::read(&source.dir_metadata()?)?,
                root_rules: ignore_witness(&source)?,
                directory_times,
            })
        } else {
            None
        };
        let mut builder = Builder {
            sort: Sort::new(&scratch),
            shared: hard_links.then(|| Sort::new(&scratch)),
            manifest_bytes: if indexed { 4 } else { 0 },
            indexed,
            entries: 0,
        };
        let mut directories =
            (directory_times || delete).then(|| SourceBuilder::new(&scratch, permissions, delete));
        let root = &source;
        let visit_directory = directories.as_mut().map(|builder| {
            move |path: PathBuf, stamp: Stamp, opaque: bool, rules: Option<IgnoreWitness>| {
                ensure!(
                    path.as_os_str().len() <= MAX_PATH_BYTES,
                    "Source directory path exceeds the session limit"
                );
                builder.push(root, &path, &stamp, opaque, rules)
            }
        });
        let mut batch = Vec::with_capacity(BATCH_FILES);
        visit_leaves(
            &source,
            excludes,
            links,
            |path, is_link| {
                ensure!(
                    path.as_os_str().len() <= MAX_PATH_BYTES,
                    "Source path exceeds the session limit"
                );
                batch.push((path, is_link));
                if batch.len() == BATCH_FILES {
                    builder.hash_batch(&source, &mut batch)?;
                }
                Ok(())
            },
            visit_directory,
            delete,
        )?;
        if let Some(configuration) = &deletion {
            ensure!(
                Stamp::read(&source.dir_metadata()?)? == configuration.root
                    && ignore_witness(&source)? == configuration.root_rules,
                "Source root or its ignore rules changed during scan"
            );
        }
        let directories = directories.map(SourceBuilder::finish).transpose()?;
        builder.hash_batch(&source, &mut batch)?;
        builder.hash_groups(&source)?;
        let mut records = builder.sort.finish()?;
        let index = if indexed {
            Some(Index {
                scratch,
                start: records.stream_position()?,
                entries: builder.entries,
                offsets: None,
            })
        } else {
            None
        };
        Ok(Self {
            source,
            records,
            index,
            buffer: Vec::new(),
            links,
            hard_links,
            file_metadata,
            directories,
            deletion,
            sparse,
            delta,
        })
    }

    pub(super) fn directory_source(&mut self) -> Option<(&Dir, &mut DirectorySource)> {
        self.directories.as_mut().map(|plan| (&self.source, plan))
    }

    pub(super) fn source(&self) -> &Dir {
        &self.source
    }

    pub(super) fn next_file(&mut self) -> Result<Option<(Entry, SourceIdentity)>> {
        if read_record(&mut self.records, &mut self.buffer)? {
            Ok(Some(decode(&self.buffer)?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn grouped_count(&self) -> Result<u32> {
        Ok(self.index.as_ref().context("Expected a grouped source manifest")?.entries)
    }

    pub(super) fn rewind_grouped(&mut self) -> Result<()> {
        let index = self.index.as_ref().context("Expected a grouped source manifest")?;
        self.records.seek(SeekFrom::Start(index.start))?;
        Ok(())
    }

    pub(super) fn next_grouped(&mut self) -> Result<Option<(Entry, SourceIdentity, u32)>> {
        ensure!(self.index.is_some(), "Expected a grouped source manifest");
        if !read_record(&mut self.records, &mut self.buffer)? {
            return Ok(None);
        }
        Ok(Some(decode_grouped(&self.buffer)?))
    }

    pub(super) fn grouped_at(&mut self, ordinal: u32) -> Result<(Entry, SourceIdentity, u32)> {
        let index = self.index.as_mut().context("Expected a grouped source manifest")?;
        let (start, end) = index.range(ordinal, &mut self.records)?;
        decode_grouped(self.records.record_at(start, end, &mut self.buffer)?)
    }
}

fn decode_grouped(record: &[u8]) -> Result<(Entry, SourceIdentity, u32)> {
    let (entry, group) = record.split_last_chunk::<4>().context("Missing source group")?;
    let (entry, identity) = decode(entry)?;
    Ok((entry, identity, u32::from_be_bytes(*group)))
}

struct Index {
    scratch: Scratch,
    start: u64,
    entries: u32,
    offsets: Option<Tape>,
}

impl Index {
    fn build(&self, records: &mut Records) -> Result<Tape> {
        let mut offsets = self.scratch.open()?;
        offsets.reserve(4 * (u64::from(self.entries) + 1))?;
        let position = records.stream_position()?;
        records.seek(SeekFrom::Start(self.start))?;
        let mut writer = BufWriter::with_capacity(32 * 1024, offsets);
        let mut record = Vec::new();
        for _ in 0..self.entries {
            let offset = u32::try_from(records.stream_position()?)?;
            ensure!(read_record(records, &mut record)?, "Missing source manifest entry");
            writer.write_all(&offset.to_be_bytes())?;
        }
        ensure!(!read_record(records, &mut record)?, "Unexpected trailing source entry");
        let end = u32::try_from(records.stream_position()?)?;
        writer.write_all(&end.to_be_bytes())?;
        records.seek(SeekFrom::Start(position))?;
        Ok(writer.into_inner().map_err(|error| error.into_error())?)
    }

    fn range(&mut self, ordinal: u32, records: &mut Records) -> Result<(u32, u32)> {
        ensure!(ordinal < self.entries, "Invalid source manifest ordinal");
        let offsets = match &self.offsets {
            Some(offsets) => offsets,
            None => {
                let offsets = self.build(records)?;
                self.offsets.insert(offsets)
            },
        };
        let mut range = [0; 8];
        offsets.read_exact_at(&mut range, 4 * u64::from(ordinal))?;
        let (start, end) = range.split_at(4);
        Ok((u32::from_be_bytes(start.try_into()?), u32::from_be_bytes(end.try_into()?)))
    }
}

struct Builder {
    sort: Sort,
    shared: Option<Sort>,
    indexed: bool,
    manifest_bytes: u64,
    entries: u32,
}

enum Scanned {
    Hashed(Entry, SourceIdentity),
    Shared(PathBuf, SourceIdentity, [u8; CONTENT_OFFSET]),
}

impl Builder {
    fn hash_batch(&mut self, source: &Dir, paths: &mut Vec<(PathBuf, bool)>) -> Result<()> {
        let grouped = self.shared.is_some();
        let entries = paths
            .par_drain(..)
            .map_init(Vec::new, |buffer, (path, is_link)| {
                if is_link {
                    let link = Link::read(source, &path)?;
                    let target = link.target.as_os_str().as_bytes();
                    ensure!(
                        (1..=MAX_TARGET_BYTES).contains(&target.len()),
                        "Symbolic link target exceeds the session limit: {}",
                        path.display()
                    );
                    let target = if target.len() <= MAX_LITERAL_BYTES {
                        LinkTarget::Literal(LiteralTarget::new(target)?)
                    } else {
                        LinkTarget::Digest {
                            size: target.len() as u64,
                            hash: hash_bytes(target),
                        }
                    };
                    let entry =
                        Entry::Link(LinkDeclaration { path, mtime: link.stamp.mtime, target });
                    return Ok(Scanned::Hashed(entry, link.stamp.source_identity()));
                }
                let (file, metadata) = open_regular(source, &path)
                    .with_context(|| format!("Cannot open {}", path.display()))?;
                ensure!(
                    metadata.len() <= MAX_STREAM_BYTES,
                    "File exceeds receiver limits: {}",
                    path.display()
                );
                let stamp = Stamp::from_metadata(&metadata)?;
                let identity = stamp.source_identity();
                if grouped && metadata.nlink() > 1 {
                    let fields = attributes(&path, &stamp)?;
                    return Ok(Scanned::Shared(path, identity, fields));
                }
                if buffer.is_empty() {
                    buffer.resize(HASH_BUFFER_SIZE, 0);
                }
                let meta = hash_opened(file, metadata, path, buffer)?;
                Ok(Scanned::Hashed(Entry::File(meta), identity))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut record = Vec::new();
        for entry in entries {
            match entry {
                Scanned::Hashed(entry, identity) => {
                    encode(&entry, &identity, &mut record)?;
                    if self.indexed {
                        record.extend_from_slice(&0u32.to_be_bytes());
                    }
                    self.account(record.len(), self.indexed)?;
                    self.sort.push(&record)?;
                },
                Scanned::Shared(path, identity, fields) => {
                    validate_path(&path)?;
                    let bytes = path.as_os_str().as_bytes();
                    self.account(bytes.len() + 2 + FILE_FIELDS_LEN + identity.len() + 4, true)?;
                    record.clear();
                    record.extend_from_slice(&identity);
                    record.extend_from_slice(&fields);
                    record.extend_from_slice(bytes);
                    self.shared.as_mut().context("Missing inode sort")?.push(&record)?;
                },
            }
        }
        Ok(())
    }

    fn account(&mut self, length: usize, grouped: bool) -> Result<()> {
        self.manifest_bytes += length as u64 + 12 + if grouped { 4 } else { 0 };
        ensure!(
            self.manifest_bytes <= MAX_MANIFEST_BYTES,
            "SSH manifest exceeds its scratch budget"
        );
        self.entries = self.entries.checked_add(1).context("Too many source manifest entries")?;
        Ok(())
    }

    fn hash_groups(&mut self, source: &Dir) -> Result<()> {
        let Some(sort) = self.shared.take().filter(|sort| !sort.is_empty()) else {
            return Ok(());
        };
        let mut records = sort.finish()?;
        let mut row = Vec::new();
        let mut next = Vec::new();
        let mut available = read_record(&mut records, &mut row)?;
        let mut buffer = vec![0; HASH_BUFFER_SIZE];
        let mut output = Vec::new();
        let mut previous: Option<(SourceIdentity, [u8; FILE_FIELDS_LEN], u32)> = None;
        let mut groups = 0u32;

        while available {
            let (identity, tail) =
                row.split_first_chunk::<32>().context("Missing source identity")?;
            let (observed, path) =
                tail.split_first_chunk::<CONTENT_OFFSET>().context("Missing source metadata")?;
            let path = Path::new(OsStr::from_bytes(path));
            available = read_record(&mut records, &mut next)?;
            let has_alias = available && next.starts_with(&identity[..16]);
            output.clear();
            encode_path(path, &mut output)?;
            let (fields, group) = if let Some((first, fields, group)) = previous.take() {
                ensure!(
                    first == *identity && fields[..CONTENT_OFFSET] == *observed,
                    "Source hard-link group changed since scanning: {}",
                    path.display()
                );
                (fields, group)
            } else {
                let (file, metadata) = open_regular(source, path)
                    .with_context(|| format!("Cannot open {}", path.display()))?;
                let stamp = Stamp::from_metadata(&metadata)?;
                ensure!(
                    stamp.source_identity() == *identity && attributes(path, &stamp)? == *observed,
                    "Source hard-link group changed since scanning: {}",
                    path.display()
                );
                let fields = if stamp.size == 0 {
                    session_fields(
                        path,
                        0,
                        stamp.mtime,
                        stamp.mode & 0o777,
                        empty_hash().as_bytes(),
                        false,
                    )?
                } else {
                    Entry::File(hash_opened(file, metadata, path.to_path_buf(), &mut buffer)?)
                        .fields()?
                };
                let group = if has_alias {
                    groups = groups.checked_add(1).context("Too many source hard-link groups")?;
                    groups
                } else {
                    0
                };
                (fields, group)
            };
            output.extend_from_slice(&fields);
            output.extend_from_slice(identity);
            output.extend_from_slice(&group.to_be_bytes());
            self.sort.push(&output)?;
            if has_alias {
                previous = Some((*identity, fields, group));
            }
            std::mem::swap(&mut row, &mut next);
        }
        Ok(())
    }
}

fn attributes(path: &Path, stamp: &Stamp) -> Result<[u8; CONTENT_OFFSET]> {
    let fields = session_fields(path, stamp.size, stamp.mtime, stamp.mode & 0o777, &[], false)?;
    Ok(fields[..CONTENT_OFFSET].try_into()?)
}

fn encode_path(path: &Path, record: &mut Vec<u8>) -> Result<()> {
    validate_path(path)?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(anyhow!("Invalid relative source path"));
        };
        ensure!(!name.as_bytes().contains(&0), "NUL in source path");
        record.extend_from_slice(name.as_bytes());
        record.push(0);
    }
    record.push(0);
    Ok(())
}

fn encode(entry: &Entry, identity: &SourceIdentity, record: &mut Vec<u8>) -> Result<()> {
    let fields = entry.fields()?;
    record.clear();
    encode_path(entry.path(), record)?;
    record.extend_from_slice(&fields);
    record.extend_from_slice(identity);
    if matches!(entry, Entry::Link(_)) {
        record.push(if entry.literal().is_some() { 2 } else { 1 });
    }
    Ok(())
}

fn decode(record: &[u8]) -> Result<(Entry, SourceIdentity)> {
    let end = record
        .windows(2)
        .position(|pair| pair == [0, 0])
        .filter(|&end| end != 0)
        .ok_or_else(|| anyhow!("Missing source plan path"))?;
    let path = OsString::from_vec(
        record[..end].iter().map(|&byte| if byte == 0 { b'/' } else { byte }).collect(),
    );
    let path = PathBuf::from(path);
    validate_path(&path)?;
    let record = &record[end + 2..];
    let (fields, tail) = record
        .split_first_chunk::<FILE_FIELDS_LEN>()
        .context("Invalid source plan metadata")?;
    let (identity, tag) = tail
        .split_first_chunk::<{ size_of::<SourceIdentity>() }>()
        .context("Invalid source plan identity")?;
    let (is_link, literal) = match tag {
        [] => (false, false),
        [1] => (true, false),
        [2] => (true, true),
        _ => return Err(anyhow!("Invalid source plan type")),
    };
    Ok((
        Entry::from_fields(path, *fields, MAX_STREAM_BYTES, is_link, literal)?,
        *identity,
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn grouped_manifest_keeps_ordinals_and_selected_members() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path();
        fs::create_dir(source.join("a"))?;
        fs::write(source.join("a/first"), b"same bytes")?;
        fs::hard_link(source.join("a/first"), source.join("z-member"))?;
        fs::write(source.join("a-other"), b"same bytes")?;
        fs::write(source.join("selected-once"), b"same bytes")?;
        fs::hard_link(source.join("selected-once"), source.join("skip"))?;
        std::os::unix::fs::symlink("a//first", source.join("raw-link"))?;
        let mut plan = PreparedSession::with_hard_links(source, &["skip".into()], true)?;

        let (first, original, group) = plan.next_grouped()?.context("Missing first")?;
        assert_eq!(first.path(), Path::new("a/first"));
        assert_ne!(group, 0);
        let (last, identity, indexed_group) = plan.grouped_at(4)?;
        assert_eq!(last.path(), Path::new("z-member"));
        assert_eq!(identity, original);
        assert_eq!(indexed_group, group);
        assert_eq!(last.fields()?, first.fields()?);
        assert!(plan.grouped_at(5).is_err());
        for path in ["a-other", "raw-link", "selected-once"] {
            let (entry, _, group) = plan.next_grouped()?.context("Missing singleton")?;
            assert_eq!(entry.path(), Path::new(path));
            assert_eq!(group, 0);
        }
        let (last, _, sequential_group) = plan.next_grouped()?.context("Missing final member")?;
        assert_eq!(last.path(), Path::new("z-member"));
        assert_eq!(sequential_group, group);
        assert!(plan.next_grouped()?.is_none());
        Ok(())
    }

    #[test]
    fn grouped_offsets_survive_spill() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path();
        fs::write(source.join("anchor"), b"small payload")?;
        let prefix = "p".repeat(165);
        for id in 0..4400 {
            fs::hard_link(source.join("anchor"), source.join(format!("{prefix}-{id:04}")))?;
        }
        let mut plan = PreparedSession::with_hard_links(source, &[], false)?;
        assert!(matches!(plan.records, Records::Disk(_)));
        let mut count = 0;
        while plan.next_grouped()?.is_some() {
            count += 1;
        }
        assert_eq!(count, 4401);
        assert_eq!(count, plan.grouped_count()?);
        plan.rewind_grouped()?;
        assert!(plan.index.as_ref().unwrap().offsets.is_none());
        let (first, identity, group) = plan.next_grouped()?.context("Missing representative")?;
        assert_eq!(first.path(), Path::new("anchor"));
        assert_ne!(group, 0);
        let (middle, middle_identity, middle_group) = plan.grouped_at(2201)?;
        assert_eq!(middle.path(), Path::new(&format!("{prefix}-2200")));
        assert_eq!(middle_identity, identity);
        assert_eq!(middle_group, group);
        let (last, _, last_group) = plan.grouped_at(4400)?;
        assert_eq!(last.path(), Path::new(&format!("{prefix}-4399")));
        assert_eq!(last_group, group);
        let (following, _, next_group) = plan.next_grouped()?.context("Missing second name")?;
        assert_eq!(following.path(), Path::new(&format!("{prefix}-0000")));
        assert_eq!(next_group, group);
        plan.rewind_grouped()?;
        let (replayed, _, first_group) =
            plan.next_grouped()?.context("Missing replayed representative")?;
        assert_eq!(replayed.path(), Path::new("anchor"));
        assert_eq!(first_group, group);
        Ok(())
    }
}
