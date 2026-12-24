use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{bail, ensure, Context, Result};
use cap_std::{
    ambient_authority,
    fs::{Dir, MetadataExt as CapMetadataExt},
};
use rustix::fs::FileType;

use super::{
    batch::{self, compact::Compact, Body},
    delete, expect_reply, link, lock_incoming, lock_receiver, matches_file, observe, observe_match,
    partial_key, publish_incoming, receive_payload, remove_other_partials, staging_capacity,
    stream_partial_name, Directories, Entry, Framing, PreparedSession, Receiver, Stamp,
    CONTENT_OFFSET, COPY_BUFFER_SIZE, FILE_FIELDS_LEN, INCOMING, INCOMING_PREFIX, MAX_STREAM_BYTES,
    SESSION_PARTIAL_PREFIX, STAGED_PREFIX,
};
use crate::core::{FileMeta, SyncOptions};
use crate::disk_plan::{hardlinks::Ownership, put_hash, read_hash, read_stamp, stamp, take};
use crate::hash::{ContentHash, Hasher};
use crate::links::{Contents, Destination, Link};
use crate::receiver::{
    hardlinks::{self, Pivot},
    open_parent, open_regular, Copy, Observed,
};
use crate::tape::{read_record, Records, Scratch, Sort};

const VERSION: [u8; 4] = *b"JHPL";
const APPLY_VERSION: [u8; 4] = *b"JSMD";
pub(super) const METADATA_VERSION: [u8; 4] = *b"JSME";
const DIRECTORY_VERSION: [u8; 4] = *b"JSDT";
const PERMISSIONS_VERSION: [u8; 4] = *b"JSDP";
const DELETE_VERSION: [u8; 4] = *b"JSDX";
pub(super) const SPARSE_VERSION: [u8; 4] = *b"JSPS";
const DELTA_VERSION: [u8; 4] = *b"JSDL";
const REPEAT_POLICY: u8 = 4;
const FEED: &[u8; 5] = b"FEED\n";
const NEGOTIATE: &[u8; 5] = b"NEXT\n";
const BATCH_SIZE: usize = 128;
const MAX_WINDOW_SIZE: usize = 512;
const INLINE_WINDOW_SIZE: usize = MAX_WINDOW_SIZE;
const MAX_STAGED_BYTES: u64 = 8 * 1024 * 1024;
const MATCH_ONLY: u16 = u16::MAX;
const MATCH_CHECK_FILES: usize = 512;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024 * 1024;
const DESTINATION_KEY_LEN: usize = 22;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Transfer {
    Eager,
    Grouped,
    Feed,
    InlineFeed,
    Metadata,
    DirectoryTimes,
    DirectoryPermissions,
    Delete,
    Sparse,
    Delta,
}

impl Transfer {
    pub(super) fn from_version(tag: [u8; 4]) -> Option<Self> {
        match &tag {
            b"JSMA" => Some(Self::Eager),
            b"JSMB" => Some(Self::Grouped),
            b"JSMC" => Some(Self::Feed),
            b"JSMD" => Some(Self::InlineFeed),
            b"JSME" => Some(Self::Metadata),
            b"JSDT" => Some(Self::DirectoryTimes),
            b"JSDP" => Some(Self::DirectoryPermissions),
            b"JSDX" => Some(Self::Delete),
            b"JSPS" => Some(Self::Sparse),
            b"JSDL" => Some(Self::Delta),
            _ => None,
        }
    }
    pub(super) fn metadata(self) -> bool {
        self == Self::Metadata
    }

    pub(super) fn directory_times(self) -> bool {
        matches!(self, Self::DirectoryTimes | Self::DirectoryPermissions | Self::Delete)
    }

    pub(super) fn directory_permissions(self) -> bool {
        self == Self::DirectoryPermissions
    }

    pub(super) fn delete(self) -> bool {
        self == Self::Delete
    }

    pub(super) fn sparse(self) -> bool {
        self == Self::Sparse
    }

    pub(super) fn delta(self) -> bool {
        self == Self::Delta
    }

    fn inline(self) -> bool {
        self.directory_times()
            || self.sparse()
            || self.delta()
            || matches!(self, Self::InlineFeed | Self::Metadata)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Keep,
    Fetch,
    Split,
    Alias(u32),
    Stage,
}

impl Action {
    fn write(self, output: &mut impl Write) -> Result<()> {
        let (kind, pivot) = match self {
            Self::Keep => (1, None),
            Self::Fetch => (2, None),
            Self::Split => (3, None),
            Self::Alias(ordinal) => (4, Some(ordinal)),
            Self::Stage => (5, None),
        };
        output.write_all(&[kind])?;
        if let Some(pivot) = pivot {
            output.write_all(&pivot.to_be_bytes())?;
        }
        Ok(())
    }

    fn read(input: &mut impl Read) -> Result<Self> {
        let mut kind = [0; 1];
        input.read_exact(&mut kind)?;
        Ok(match kind {
            [1] => Self::Keep,
            [2] => Self::Fetch,
            [3] => Self::Split,
            [4] => {
                let mut ordinal = [0; 4];
                input.read_exact(&mut ordinal)?;
                Self::Alias(u32::from_be_bytes(ordinal))
            },
            [5] => Self::Stage,
            _ => bail!("Invalid remote plan action"),
        })
    }

    fn print(self, output: &mut impl Write, path: &Path, pivot: Option<&Path>) -> Result<()> {
        let verb = match self {
            Self::Keep => "keep",
            Self::Fetch | Self::Stage => "fetch",
            Self::Split => "split",
            Self::Alias(_) => "alias",
        };
        write!(output, "{verb}\t")?;
        write_path(output, path)?;
        if let Some(pivot) = pivot {
            output.write_all(b"\t")?;
            write_path(output, pivot)?;
        }
        output.write_all(b"\n")?;
        Ok(())
    }
}

fn write_path(output: &mut impl Write, path: &Path) -> Result<()> {
    let path = path.as_os_str().as_bytes();
    ensure!(
        !path.contains(&b'\t') && !path.contains(&b'\n'),
        "Path cannot be printed as TSV"
    );
    output.write_all(path)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Policy {
    desired: [u8; 32],
    old: Option<[u8; 32]>,
}

#[derive(Clone)]
struct Row {
    ordinal: u32,
    group: u32,
    entry: Entry,
    matched: bool,
    old: Option<Destination>,
    policy: Option<Policy>,
}

impl Row {
    fn key(&self) -> u64 {
        group_key(self.group, self.ordinal)
    }

    fn inode(&self) -> Option<(u64, u64)> {
        regular_inode(self.old.as_ref())
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.ordinal.to_be_bytes());
        out.extend_from_slice(&self.group.to_be_bytes());
        out.push(u8::from(self.matched));
        if let Some(old) = &self.old {
            out.push(match &old.contents {
                None => 1,
                Some(Contents::File(_)) => 2,
                Some(Contents::Link(_)) => 3,
            });
            stamp(out, &old.stamp);
            match &old.contents {
                None => (),
                Some(Contents::File(hash)) => put_hash(out, hash),
                Some(Contents::Link(target)) => {
                    let bytes = target.as_os_str().as_bytes();
                    out.extend_from_slice(&u16::try_from(bytes.len())?.to_be_bytes());
                    out.extend_from_slice(bytes);
                },
            }
        } else {
            out.push(0);
        }
        out.push(u8::from(self.policy.is_some()));
        if let Some(policy) = &self.policy {
            out.extend_from_slice(&policy.desired);
            out.push(u8::from(policy.old.is_some()));
            if let Some(old) = &policy.old {
                out.extend_from_slice(old);
            }
        }
        out.push(match self.entry {
            Entry::File(_) => 0,
            Entry::Link(_) if self.entry.literal().is_some() => 2,
            Entry::Link(_) => 1,
        });
        out.extend_from_slice(&self.entry.fields()?);
        out.extend_from_slice(self.entry.path().as_os_str().as_bytes());
        Ok(())
    }

    fn refresh(&self, root: &Dir) -> Result<Option<Stamp>> {
        refresh(
            root,
            self.entry.path(),
            self.old.as_ref(),
            self.policy.as_ref().and_then(|policy| policy.old.as_ref()),
        )
    }
}

fn check_policy(root: &Dir, path: &Path, stamp: &Stamp, expected: &[u8; 32]) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (file, _) = open_regular(root, path)?;
        crate::file_metadata::Attributes::default().verify(
            &file,
            stamp,
            &ContentHash::Blake3(*expected),
        )?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, path, stamp, expected);
        bail!("SSH file metadata requires Linux")
    }
}

fn refresh(
    root: &Dir,
    path: &Path,
    old: Option<&Destination>,
    old_policy: Option<&[u8; 32]>,
) -> Result<Option<Stamp>> {
    let observed = (|| {
        let (parent, name) = open_parent(root, path)?;
        let metadata = parent.as_ref().unwrap_or(root).symlink_metadata(name)?;
        Ok::<_, io::Error>((parent, name, metadata))
    })();
    match (observed, old) {
        (Err(error), None) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        (Ok((parent, name, metadata)), Some(old)) => {
            let parent = parent.as_ref().unwrap_or(root);
            let current = Stamp::read(&metadata)?;
            if current == old.stamp {
                return Ok(Some(current));
            }
            Observed::Destination(old).check(parent, name, &metadata)?;
            if let Some(expected) = old_policy {
                check_policy(parent, Path::new(name), &current, expected)?;
            }
            current.check(&parent.symlink_metadata(name)?)?;
            Ok(Some(current))
        },
        _ => bail!("Destination changed after hard-link planning at {path:?}"),
    }
}

fn group_key(group: u32, ordinal: u32) -> u64 {
    if group == 0 {
        (1u64 << 32) | u64::from(ordinal)
    } else {
        u64::from(group)
    }
}

fn regular_inode(old: Option<&Destination>) -> Option<(u64, u64)> {
    let stamp = &old?.stamp;
    FileType::from_raw_mode(stamp.mode as _)
        .is_file()
        .then_some((stamp.device, stamp.inode))
}

struct EncodedRow<'a> {
    ordinal: u32,
    group: u32,
    matched: bool,
    old: Option<Destination>,
    policy: Option<Policy>,
    kind: u8,
    fields: [u8; FILE_FIELDS_LEN],
    path: &'a Path,
}

impl<'a> EncodedRow<'a> {
    fn read(mut input: &'a [u8]) -> Result<Self> {
        let ordinal = u32::from_be_bytes(take(&mut input)?);
        let group = u32::from_be_bytes(take(&mut input)?);
        let matched = take::<1>(&mut input)? == [1];
        let old = match take::<1>(&mut input)?[0] {
            0 => None,
            1 => Some(Destination {
                stamp: read_stamp(&mut input)?,
                contents: None,
            }),
            2 => Some(Destination {
                stamp: read_stamp(&mut input)?,
                contents: Some(Contents::File(read_hash(&mut input)?)),
            }),
            3 => {
                let stamp = read_stamp(&mut input)?;
                let length = usize::from(u16::from_be_bytes(take(&mut input)?));
                let (target, remaining) =
                    input.split_at_checked(length).context("Truncated old symbolic link target")?;
                input = remaining;
                Some(Destination {
                    stamp,
                    contents: Some(Contents::Link(OsString::from_vec(target.to_vec()).into())),
                })
            },
            _ => bail!("Invalid destination observation"),
        };
        let policy = match take::<1>(&mut input)?[0] {
            0 => None,
            1 => Some(Policy {
                desired: take(&mut input)?,
                old: match take::<1>(&mut input)?[0] {
                    0 => None,
                    1 => Some(take(&mut input)?),
                    _ => bail!("Invalid destination file policy"),
                },
            }),
            _ => bail!("Invalid declared file policy"),
        };
        let [kind] = take::<1>(&mut input)?;
        ensure!(kind <= 2, "Invalid declaration kind");
        let fields = take::<FILE_FIELDS_LEN>(&mut input)?;
        let path = Path::new(OsStr::from_bytes(input));
        Ok(Self {
            ordinal,
            group,
            matched,
            old,
            policy,
            kind,
            fields,
            path,
        })
    }

    fn body_reusable(&self) -> bool {
        let Some(Contents::File(hash)) = self.old.as_ref().and_then(|old| old.contents.as_ref())
        else {
            return false;
        };
        self.kind == 0 && hash.as_bytes() == &self.fields[CONTENT_OFFSET..]
    }

    fn decode(self) -> Result<Row> {
        let entry = Entry::from_fields(
            self.path.to_path_buf(),
            self.fields,
            MAX_STREAM_BYTES,
            self.kind != 0,
            self.kind == 2,
        )?;
        Ok(Row {
            ordinal: self.ordinal,
            group: self.group,
            matched: self.matched,
            old: self.old,
            policy: self.policy,
            entry,
        })
    }
}

fn witness(dest: &Dir, path: &Path, stamp: Stamp, buffer: &mut [u8]) -> Result<Destination> {
    let (parent, name) = open_parent(dest, path)?;
    let parent = parent.as_ref().unwrap_or(dest);
    let metadata = parent.symlink_metadata(name)?;
    stamp.check(&metadata)?;
    let contents = if metadata.nlink() <= 1 {
        None
    } else if metadata.is_symlink() {
        let link = Link::read_after_stat(parent, name, stamp.clone())?;
        Some(Contents::Link(link.target))
    } else {
        match open_regular(parent, Path::new(name)) {
            Ok((mut file, metadata)) => {
                ensure!(
                    Stamp::from_metadata(&metadata)? == stamp,
                    "Destination changed while checking {path:?}"
                );
                Some(Contents::File(old_digest(&mut file, &stamp, path, buffer)?))
            },
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => None,
            Err(error) => return Err(error.into()),
        }
    };
    Ok(Destination { stamp, contents })
}

fn old_digest(
    file: &mut File,
    stamp: &Stamp,
    path: &Path,
    buffer: &mut [u8],
) -> Result<ContentHash> {
    file.rewind()?;
    let mut hasher = Hasher::new();
    let mut body = (&mut *file).take(stamp.size);
    hasher.hash_reader(&mut body, buffer)?;
    ensure!(
        body.limit() == 0 && Stamp::from_metadata(&file.metadata()?)? == *stamp,
        "Destination changed while checking {path:?}"
    );
    Ok(hasher.finalize())
}

struct Builder {
    scratch: Scratch,
    dest_order: Sort,
    bytes: Vec<u8>,
    hash_buffer: Vec<u8>,
    #[cfg(target_os = "linux")]
    attributes: crate::file_metadata::Attributes,
    previous: Option<PathBuf>,
    count: u32,
    decoded_bytes: usize,
    matched: bool,
    hard_links: bool,
}

impl Builder {
    fn new(scratch: &Scratch, hard_links: bool) -> Self {
        Self {
            scratch: scratch.clone(),
            dest_order: Sort::new(scratch),
            bytes: Vec::new(),
            hash_buffer: vec![0; COPY_BUFFER_SIZE],
            #[cfg(target_os = "linux")]
            attributes: crate::file_metadata::Attributes::default(),
            previous: None,
            count: 0,
            decoded_bytes: 0,
            matched: true,
            hard_links,
        }
    }

    fn push(
        &mut self,
        dest: &Dir,
        group: u32,
        entry: Entry,
        links: bool,
        desired_policy: Option<[u8; 32]>,
    ) -> Result<()> {
        let path = entry.path();
        ensure!(
            self.previous
                .as_deref()
                .is_none_or(|last| last < path && !path.starts_with(last)),
            "Declarations must name distinct leaves in component order"
        );
        ensure!(
            group == 0 || matches!(entry, Entry::File(_)),
            "A link group requires regular files"
        );
        self.decoded_bytes += FILE_FIELDS_LEN
            + size_of::<u32>()
            + path.as_os_str().len()
            + 2
            + if desired_policy.is_some() { 32 } else { 0 };
        ensure!(
            self.decoded_bytes <= MAX_MANIFEST_BYTES,
            "Decoded declarations exceed the manifest budget"
        );
        self.previous = Some(path.to_path_buf());

        let mut policy = desired_policy.map(|desired| Policy { desired, old: None });
        let (old, matched) = match &entry {
            Entry::File(file) => {
                let mut existing = observe(dest, path, links)?;
                #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                let mut reusable = false;
                let matched = if let Some(policy) = &mut policy {
                    if let Some(observation) = existing.as_mut() {
                        if let Some(opened) = observation.file.as_mut() {
                            #[cfg(target_os = "linux")]
                            {
                                reusable = super::matches_body(
                                    opened,
                                    &observation.stamp,
                                    file,
                                    &mut self.hash_buffer,
                                )?;
                                let recorded =
                                    self.attributes.observe(opened, observation.stamp.clone())?;
                                let attributes = recorded.attributes.as_bytes().try_into()?;
                                policy.old = Some(attributes);
                                reusable
                                    && attributes == policy.desired
                                    && observation.stamp.mtime == file.mtime
                                    && Some(observation.stamp.mode & 0o7777) == file.permissions
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                let _ = (opened, policy);
                                bail!("SSH file metadata requires Linux")
                            }
                        } else {
                            ensure!(
                                FileType::from_raw_mode(observation.stamp.mode as _).is_symlink(),
                                "Cannot observe destination file attributes at {path:?}"
                            );
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    matches_file(existing.as_mut(), file, &mut self.hash_buffer)?
                };
                let old = existing
                    .map(|mut observation| -> Result<_> {
                        let stamp = observation.stamp;
                        let contents = if matched || reusable {
                            Some(Contents::File(file.hash.clone()))
                        } else if let Some(file) = observation.file.as_mut() {
                            if file.metadata()?.nlink() > 1 {
                                Some(Contents::File(old_digest(
                                    file,
                                    &stamp,
                                    path,
                                    &mut self.hash_buffer,
                                )?))
                            } else {
                                None
                            }
                        } else {
                            return witness(dest, path, stamp, &mut self.hash_buffer);
                        };
                        Ok(Destination { stamp, contents })
                    })
                    .transpose()?;
                (old, matched)
            },
            Entry::Link(planned) => {
                ensure!(links, "The receiver requires --links for a symbolic link session");
                let (old, matched) = link::observe_match(dest, planned)?;
                let old = old
                    .map(|stamp| witness(dest, path, stamp, &mut self.hash_buffer))
                    .transpose()?;
                (old, matched)
            },
        };

        let row = Row {
            ordinal: self.count,
            group,
            entry,
            matched,
            old,
            policy,
        };
        self.count = self.count.checked_add(1).context("Too many declared leaves")?;
        self.matched &= matched;
        self.bytes.clear();
        let inode = row.inode();
        self.bytes.push(u8::from(inode.is_none()));
        let (device, inode) = inode.unwrap_or_default();
        self.bytes.extend_from_slice(&device.to_be_bytes());
        self.bytes.extend_from_slice(&inode.to_be_bytes());
        self.bytes.push(u8::from(!row.matched));
        self.bytes.extend_from_slice(&row.ordinal.to_be_bytes());
        row.encode(&mut self.bytes)?;
        self.dest_order.push(&self.bytes)?;
        Ok(())
    }

    fn finish(self, allow_match_shortcut: bool) -> Result<Plan> {
        let mut records = self.dest_order.finish()?;
        let mut row = Vec::new();
        if self.matched && allow_match_shortcut {
            let start = records.stream_position()?;
            let matched = !self.hard_links
                || matching_partition(&mut records, &self.scratch, self.count, &mut row)?;
            records.seek(SeekFrom::Start(start))?;
            if matched {
                return Ok(Plan {
                    records,
                    buffer: row,
                    count: self.count,
                    start,
                    order: RowOrder::MatchingDestination,
                });
            }
        }
        let mut source_order = Sort::new(&self.scratch);
        let mut bytes = self.bytes;
        let mut ownership = Ownership::default();
        let mut observed: Option<Stamp> = None;
        while read_record(&mut records, &mut row)? {
            let payload = destination_payload(&row)?;
            let current = EncodedRow::read(payload)?;
            let inode = regular_inode(current.old.as_ref());
            if let Some(old) = current.old.as_ref().filter(|_| inode.is_some()) {
                let old = &old.stamp;
                ensure!(
                    observed
                        .as_ref()
                        .is_none_or(|previous| !old.same_inode(previous) || old == previous),
                    "Destination hard-link group changed during preflight at {:?}",
                    current.path
                );
                observed = Some(old.clone());
            }
            let key = group_key(current.group, current.ordinal);
            let rank = if current.matched {
                match (inode, current.kind) {
                    (Some(inode), 0) if self.hard_links => u8::from(!ownership.claim(inode, key)),
                    _ => 0,
                }
            } else if current.policy.is_some() && current.body_reusable() {
                1
            } else if current.old.is_some() {
                2
            } else {
                3
            };
            bytes.clear();
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.push(rank);
            bytes.extend_from_slice(&current.ordinal.to_be_bytes());
            bytes.extend_from_slice(payload);
            source_order.push(&bytes)?;
        }
        drop(records);
        let mut records = source_order.finish()?;
        let start = records.stream_position()?;
        let mut plan = Plan {
            records,
            buffer: row,
            count: self.count,
            start,
            order: RowOrder::Source,
        };
        let mut all_matched = true;
        plan.visit(|_, action, _| {
            all_matched &= action == Action::Keep;
            Ok(())
        })?;
        if all_matched {
            plan.order = RowOrder::MatchingSource;
        }
        plan.rewind()?;
        Ok(plan)
    }
}

fn destination_payload(record: &[u8]) -> Result<&[u8]> {
    record.get(DESTINATION_KEY_LEN..).context("Truncated destination key")
}

struct MatchSpan {
    stamp: Stamp,
    key: u64,
    fields: [u8; FILE_FIELDS_LEN],
    policy: Option<[u8; 32]>,
    count: u32,
}

impl MatchSpan {
    fn record(self, groups: &mut Sort) -> Result<bool> {
        if self.key > u64::from(u32::MAX) {
            return Ok(self.count == 1);
        }
        if self.count < 2 {
            return Ok(false);
        }
        groups.push(&(self.key as u32).to_be_bytes())?;
        Ok(true)
    }
}

fn matching_partition(
    records: &mut Records,
    scratch: &Scratch,
    mut remaining: u32,
    buffer: &mut Vec<u8>,
) -> Result<bool> {
    let mut groups = Sort::new(scratch);
    let mut previous: Option<MatchSpan> = None;
    while read_record(records, buffer)? {
        remaining = remaining.checked_sub(1).context("Extra destination row")?;
        let row = EncodedRow::read(destination_payload(buffer)?)?;
        ensure!(row.matched, "Unexpected unmatched destination row");
        let old = row.old.as_ref().context("Missing verified destination")?;
        if regular_inode(row.old.as_ref()).is_none() {
            ensure!(row.group == 0 && row.kind != 0, "Invalid matched symbolic link");
            continue;
        }
        ensure!(row.kind == 0, "Invalid matched regular file");
        let key = group_key(row.group, row.ordinal);
        if let Some(span) = &mut previous {
            if span.stamp.same_inode(&old.stamp) {
                ensure!(
                    span.stamp == old.stamp,
                    "Destination hard-link group changed during preflight at {:?}",
                    row.path
                );
                if span.key != key {
                    return Ok(false);
                }
                ensure!(
                    span.fields == row.fields
                        && span.policy == row.policy.map(|policy| policy.desired),
                    "Inconsistent declarations for hard-link group {}",
                    row.group
                );
                span.count += 1;
                continue;
            }
        }
        let span = MatchSpan {
            stamp: old.stamp.clone(),
            key,
            fields: row.fields,
            policy: row.policy.map(|policy| policy.desired),
            count: 1,
        };
        if let Some(previous) = previous.replace(span) {
            if !previous.record(&mut groups)? {
                return Ok(false);
            }
        }
    }
    ensure!(remaining == 0, "Missing destination rows");
    if let Some(previous) = previous {
        if !previous.record(&mut groups)? {
            return Ok(false);
        }
    }
    let mut observed = groups.finish()?;
    let mut group = Vec::new();
    let mut previous = None;
    while read_record(&mut observed, &mut group)? {
        let key =
            u32::from_be_bytes(group.as_slice().try_into().context("Invalid source group key")?);
        if previous == Some(key) {
            return Ok(false);
        }
        previous = Some(key);
    }
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowOrder {
    Source,
    MatchingSource,
    MatchingDestination,
}

struct Plan {
    records: Records,
    buffer: Vec<u8>,
    count: u32,
    start: u64,
    order: RowOrder,
}

impl Plan {
    fn all_matched(&self) -> bool {
        self.order != RowOrder::Source
    }

    fn rewind(&mut self) -> Result<()> {
        self.records.seek(SeekFrom::Start(self.start))?;
        Ok(())
    }

    fn verify_destination_matches(&mut self, root: &Dir) -> Result<()> {
        self.rewind()?;
        let mut remaining = self.count;
        let mut previous = None;
        while read_record(&mut self.records, &mut self.buffer)? {
            remaining = remaining.checked_sub(1).context("Extra destination row")?;
            let row = EncodedRow::read(destination_payload(&self.buffer)?)?;
            let inode = regular_inode(row.old.as_ref());
            if let Some((verified, stamp)) = &previous {
                if inode == Some(*verified) {
                    hardlinks::check_path(root, row.path, stamp)?;
                    continue;
                }
            }
            let stamp = refresh(
                root,
                row.path,
                row.old.as_ref(),
                row.policy.as_ref().and_then(|policy| policy.old.as_ref()),
            )?
            .context("Missing verified destination")?;
            previous = inode.map(|key| (key, stamp));
        }
        ensure!(remaining == 0, "Missing destination rows");
        Ok(())
    }

    fn visit(
        &mut self,
        mut visit: impl FnMut(&Row, Action, Option<&Row>) -> Result<()>,
    ) -> Result<()> {
        ensure!(self.order != RowOrder::MatchingDestination, "Expected source-ordered actions");
        let mut leader: Option<(Row, Action, [u8; FILE_FIELDS_LEN])> = None;
        let mut members = 0u32;
        while read_record(&mut self.records, &mut self.buffer)? {
            let rank = *self.buffer.get(8).context("Missing row rank")?;
            let encoded = EncodedRow::read(self.buffer.get(13..).context("Truncated source key")?)?;
            let fields = encoded.fields;
            let row = encoded.decode()?;
            if let Some((pivot, action, desired)) = &leader {
                if pivot.key() == row.key() {
                    ensure!(
                        fields == *desired
                            && row.policy.map(|policy| policy.desired)
                                == pivot.policy.map(|policy| policy.desired),
                        "Inconsistent declarations for hard-link group {}",
                        row.group
                    );
                    members += 1;
                    let keep = *action == Action::Keep
                        && row.matched
                        && row.inode().is_some_and(|inode| pivot.inode() == Some(inode));
                    let action = if keep {
                        Action::Keep
                    } else {
                        Action::Alias(pivot.ordinal)
                    };
                    visit(&row, action, Some(pivot))?;
                    continue;
                }
                ensure!(
                    pivot.group == 0 || members > 1,
                    "Hard-link group {} declares only one name",
                    pivot.group
                );
            }
            let action = match rank {
                0 => Action::Keep,
                1 => Action::Split,
                2 | 3 => Action::Fetch,
                _ => bail!("Unknown source rank"),
            };
            visit(&row, action, None)?;
            leader = Some((row, action, fields));
            members = 1;
        }
        if let Some((pivot, _, _)) = leader {
            ensure!(
                pivot.group == 0 || members > 1,
                "Hard-link group {} declares only one name",
                pivot.group
            );
        }
        Ok(())
    }
}

/// Receive a complete topology preflight and return ordinal actions without applying them.
#[doc(hidden)]
pub fn receive_hard_link_plan(dest: &Path, input: impl Read, output: impl Write) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut output = BufWriter::new(output);
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    ensure!(magic == VERSION, "Unknown hard-link preflight version");
    let dest = dest.canonicalize()?;
    let directory = Dir::open_ambient_dir(&dest, ambient_authority())?;
    let scratch = Scratch::new(std::env::temp_dir(), [dest.as_path()]);
    let options = super::ReceiveOptions {
        links: true,
        hard_links: true,
        file_metadata: false,
        directory_times: false,
        directory_permissions: false,
        delete: false,
        sparse: false,
        delta: false,
    };
    let (mut plan, _) =
        read_manifest(&directory, &scratch, options, false, &mut input, &mut output)?;
    output.write_all(&plan.count.to_be_bytes())?;
    plan.visit(|row, action, _| {
        output.write_all(&row.ordinal.to_be_bytes())?;
        action.write(&mut output)
    })?;
    output.flush()?;
    Ok(())
}

fn read_manifest(
    directory: &Dir,
    scratch: &Scratch,
    options: super::ReceiveOptions,
    allow_match_shortcut: bool,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(Plan, Option<super::directories::Plan>)> {
    let mut builder = Builder::new(scratch, options.hard_links);
    let mut codec = Compact::default();
    let mut remaining = MAX_MANIFEST_BYTES;
    let mut previous_policy = None;
    output.write_all(b"READY\n")?;
    output.flush()?;
    let mut directories = options
        .directory_times
        .then(|| {
            super::directories::PlanBuilder::read(scratch, input, options.directory_permissions)
        })
        .transpose()?;
    loop {
        let mut tag = [0; 1];
        input.read_exact(&mut tag)?;
        if tag == [0] {
            break;
        }
        let repeat_policy = tag[0] & REPEAT_POLICY != 0;
        ensure!(!repeat_policy || options.file_metadata, "Unexpected metadata declaration flag");
        let group = match tag[0] & !REPEAT_POLICY {
            1 => 0,
            2 => {
                let mut group = [0; 4];
                input.read_exact(&mut group)?;
                let group = u32::from_be_bytes(group);
                ensure!(options.hard_links && group != 0, "Invalid hard-link group");
                group
            },
            _ => bail!("Invalid hard-link declaration tag"),
        };
        remaining = remaining
            .checked_sub(if group == 0 { 1 } else { 5 })
            .context("Hard-link manifest exceeds its wire budget")?;
        let entry = codec.read(input, &mut remaining, MAX_STREAM_BYTES, true, true)?;
        let policy = if options.file_metadata && matches!(entry, Entry::File(_)) {
            if repeat_policy {
                Some(previous_policy.context("Missing previous file metadata declaration")?)
            } else {
                let mut digest = [0; 32];
                remaining = remaining
                    .checked_sub(digest.len())
                    .context("Metadata manifest exceeds its wire budget")?;
                input.read_exact(&mut digest)?;
                previous_policy = Some(digest);
                previous_policy
            }
        } else {
            ensure!(!repeat_policy, "Only regular files can repeat metadata declarations");
            None
        };
        if let Some(plan) = &mut directories {
            plan.leaf(&entry)?;
        }
        builder.push(directory, group, entry, options.links, policy)?;
    }
    let directories = directories.map(|plan| plan.finish(directory)).transpose()?;
    Ok((builder.finish(allow_match_shortcut)?, directories))
}

/// Send a hard-link preflight and read the complete election through the manifest index.
#[doc(hidden)]
pub fn send_hard_link_plan(
    source: &Path,
    excludes: &[String],
    requests: impl Write,
    replies: impl Read,
    mut output: impl Write,
) -> Result<()> {
    let mut source = PreparedSession::with_hard_links(source, excludes, true)?;
    let mut requests = BufWriter::new(requests);
    let mut replies = BufReader::new(replies);
    requests.write_all(&VERSION)?;
    requests.flush()?;
    expect_reply(&mut replies, b"READY\n")?;
    let count = write_manifest(&mut source, &mut requests)?;

    let mut packed = [0; 4];
    replies.read_exact(&mut packed)?;
    ensure!(u32::from_be_bytes(packed) == count, "Remote plan declaration count differs");
    for _ in 0..count {
        replies.read_exact(&mut packed)?;
        let ordinal = u32::from_be_bytes(packed);
        let (entry, _, group) = source.grouped_at(ordinal)?;
        let action = Action::read(&mut replies)?;
        let pivot = if let Action::Alias(index) = action {
            let (pivot, _, pivot_group) = source.grouped_at(index)?;
            ensure!(index != ordinal && group != 0 && group == pivot_group, "Invalid plan alias");
            Some(pivot)
        } else {
            None
        };
        action.print(&mut output, entry.path(), pivot.as_ref().map(Entry::path))?;
    }
    Ok(())
}

fn write_manifest(source: &mut PreparedSession, mut requests: impl Write) -> Result<u32> {
    let mut codec = Compact::default();
    let mut previous_policy = None;
    #[cfg(target_os = "linux")]
    let mut attributes = crate::file_metadata::Attributes::default();
    let mut encoded = Vec::new();
    let count = source.grouped_count()?;
    let mut bytes = 0usize;
    for _ in 0..count {
        let (entry, identity, group) =
            source.next_grouped()?.context("Missing source manifest entry")?;
        encoded.clear();
        if group == 0 {
            encoded.push(1);
        } else {
            encoded.push(2);
            encoded.extend_from_slice(&group.to_be_bytes());
        }
        codec.write(&mut encoded, &entry)?;
        #[cfg(target_os = "linux")]
        let policy = if source.file_metadata {
            match &entry {
                Entry::File(file) => {
                    let body = batch::Source::open(source.source(), file, &identity)?;
                    Some(body.attributes(&mut attributes)?)
                },
                Entry::Link(_) => None,
            }
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let policy: Option<[u8; 32]> = {
            let _ = identity;
            ensure!(!source.file_metadata, "SSH file metadata requires Linux");
            None
        };
        if let Some(digest) = policy {
            if previous_policy == Some(digest) {
                encoded[0] |= REPEAT_POLICY;
            } else {
                encoded.extend_from_slice(&digest);
                previous_policy = Some(digest);
            }
        }
        bytes += encoded.len();
        ensure!(bytes <= MAX_MANIFEST_BYTES, "Hard-link manifest exceeds its wire budget");
        requests.write_all(&encoded)?;
    }
    ensure!(source.next_grouped()?.is_none(), "Unexpected trailing source entry");
    requests.write_all(&[0])?;
    requests.flush()?;

    Ok(count)
}

struct Work {
    row: Row,
    action: Action,
    head: bool,
    fetched: Option<Stamp>,
}

struct StagedAnchors<'a> {
    directory: &'a Dir,
    _lease: File,
    paths: Vec<PathBuf>,
    feed: bool,
}

impl<'a> StagedAnchors<'a> {
    fn new(
        directory: &'a Dir,
        work: &[Work],
        select_feed: bool,
        metadata: bool,
        sparse: bool,
    ) -> Result<Self> {
        let lease = lock_incoming(directory)?;
        let feed = select_feed && can_feed(directory, work, metadata, sparse)?;
        Ok(Self {
            directory,
            _lease: lease,
            paths: Vec::new(),
            feed,
        })
    }

    fn mode(&self) -> &[u8; 5] {
        if self.feed {
            FEED
        } else {
            NEGOTIATE
        }
    }
}

impl Drop for StagedAnchors<'_> {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = self.directory.remove_file(path);
        }
    }
}

struct Apply<'a> {
    directories: &'a Directories,
    buffer: Vec<u8>,
    pivot: Option<Pivot>,
    transfer: Transfer,
    hard_links: bool,
    file_metadata: bool,
    directory_permissions: bool,
    sparse: bool,
    delta: bool,
}

impl Apply<'_> {
    fn batch(
        &mut self,
        requests: &mut impl Read,
        replies: &mut impl Write,
        work: &mut [Work],
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let metadata = self.file_metadata;
        let grouped = if self.transfer != Transfer::Eager {
            let planned = work
                .iter()
                .filter(|entry| {
                    entry.action == Action::Fetch || (metadata && entry.action == Action::Split)
                })
                .try_fold((0, 0u64), |(count, bytes), entry| {
                    let Entry::File(file) = &entry.row.entry else {
                        return None;
                    };
                    Some((
                        count + usize::from(entry.action == Action::Fetch),
                        bytes.checked_add(file.size)?,
                    ))
                });
            match planned {
                Some((count, bytes)) if count > 1 && bytes <= MAX_STAGED_BYTES => {
                    bytes <= staging_capacity(&self.directories.2)?
                },
                _ => false,
            }
        } else {
            false
        };
        if grouped {
            for entry in work.iter_mut().filter(|entry| entry.action == Action::Fetch) {
                entry.action = Action::Stage;
            }
        }
        let early = if grouped && self.transfer.inline() {
            Some(StagedAnchors::new(&self.directories.2, work, true, metadata, self.sparse)?)
        } else {
            None
        };
        replies.write_all(&u16::try_from(work.len())?.to_be_bytes())?;
        for entry in work.iter() {
            replies.write_all(&entry.row.ordinal.to_be_bytes())?;
            entry.action.write(replies)?;
        }
        if let Some(staged) = &early {
            replies.write_all(staged.mode())?;
        }
        replies.flush()?;
        expect_reply(requests, b"OK\n")?;

        let through_previous_group = work.iter().position(|entry| entry.head).unwrap_or(work.len());
        let (previous_group, new_groups) = work.split_at_mut(through_previous_group);
        self.local(previous_group, checkpoint)?;
        if grouped {
            let staged = if let Some(staged) = early {
                staged
            } else {
                let staged = StagedAnchors::new(
                    &self.directories.2,
                    new_groups,
                    self.transfer == Transfer::Feed,
                    metadata,
                    self.sparse,
                )?;
                if self.transfer == Transfer::Feed {
                    replies.write_all(staged.mode())?;
                    replies.flush()?;
                }
                staged
            };
            self.stage_anchors(new_groups, requests, replies, checkpoint, staged)?;
        } else {
            for entry in new_groups.iter_mut().filter(|entry| {
                entry.action == Action::Fetch || (metadata && entry.action == Action::Split)
            }) {
                entry.fetched = self.fetch(entry, requests, replies, checkpoint)?;
            }
        }
        self.local(new_groups, checkpoint)?;
        replies.write_all(b"OK\n")?;
        replies.flush()?;
        Ok(())
    }

    fn stage_anchors(
        &mut self,
        work: &mut [Work],
        requests: &mut impl Read,
        replies: &mut impl Write,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
        mut staged: StagedAnchors<'_>,
    ) -> Result<()> {
        remove_other_partials(staged.directory, STAGED_PREFIX, None)?;
        let feed = staged.feed;
        let metadata = self.file_metadata;
        let staged_action = |entry: &&mut Work| {
            entry.action == Action::Stage || (metadata && entry.action == Action::Split)
        };
        for entry in work.iter_mut().filter(staged_action) {
            let Entry::File(file) = &entry.row.entry else {
                bail!("A staged representative requires a regular file");
            };
            if self.sparse || self.delta {
                crate::hash::prepare_buffer(&mut self.buffer, file.size);
            }
            staged
                .paths
                .push(stream_partial_name(STAGED_PREFIX, file, metadata, self.sparse));
            let ready = staged.paths.last().context("Missing staging path")?;
            let reuse = entry.action == Action::Split;
            let old = if reuse {
                let receiver = lock_receiver(self.directories)?;
                entry.row.refresh(&receiver.directory)?
            } else {
                None
            };
            entry.fetched = receive_payload(
                self.directories,
                file,
                old,
                requests,
                replies,
                &mut self.buffer,
                Framing::Topology {
                    ready: Some(ready),
                    feed,
                    attributes: entry.row.policy.as_ref().map(|policy| &policy.desired),
                    reuse,
                    directory_permissions: self.directory_permissions,
                    sparse: self.sparse,
                    delta: self.delta,
                },
            )?;
        }
        if feed {
            replies.write_all(b"STAGED\n")?;
            replies.flush()?;
        }
        expect_reply(requests, b"OK\n")?;
        checkpoint("anchors-staged")?;

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut receiver = lock_receiver(self.directories)?;
        #[cfg(target_os = "linux")]
        receiver.enable_file_metadata(metadata);
        let representatives: Vec<_> = work
            .iter_mut()
            .filter(staged_action)
            .map(|entry| (&entry.row, &mut entry.fetched))
            .collect();
        let paths: Vec<_> = representatives.iter().map(|(row, _)| row.entry.path()).collect();
        for ((row, fetched), stage) in representatives.iter().zip(&staged.paths) {
            row.refresh(&receiver.directory)?;
            fetched
                .as_ref()
                .context("Missing verified stage")?
                .check(&receiver.staging.symlink_metadata(stage)?)?;
        }
        receiver.with_directory_access(self.directory_permissions, |receiver| {
            receiver
                .mark_pending(paths.iter().flat_map(|path| path.ancestors().skip(1)).collect())?;
            let changed = receiver.prepare_directories(paths.iter().copied())?;
            checkpoint("anchors-pending")?;
            for ((row, fetched), stage) in representatives.into_iter().zip(&staged.paths) {
                let old = row.refresh(&receiver.directory)?;
                let sealed = fetched.as_ref().context("Missing verified stage")?;
                *fetched = Some(publish_incoming(
                    receiver,
                    stage,
                    row.entry.path(),
                    old.as_ref(),
                    sealed,
                )?);
                checkpoint("anchor-published")?;
            }
            receiver.sync_publications(changed)?;
            Ok(())
        })?;
        checkpoint("anchors-synced")?;
        receiver.finish_pending()?;
        staged.paths.clear();
        checkpoint("anchor-durable")
    }

    fn fetch(
        &mut self,
        entry: &Work,
        requests: &mut impl Read,
        replies: &mut impl Write,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<Option<Stamp>> {
        let row = &entry.row;
        let old = {
            let receiver = lock_receiver(self.directories)?;
            row.refresh(&receiver.directory)?
        };
        match &row.entry {
            Entry::File(file) => {
                if self.sparse || self.delta {
                    crate::hash::prepare_buffer(&mut self.buffer, file.size);
                }
                let stamp = receive_payload(
                    self.directories,
                    file,
                    old.clone(),
                    requests,
                    replies,
                    &mut self.buffer,
                    Framing::Topology {
                        ready: None,
                        feed: false,
                        attributes: row.policy.as_ref().map(|policy| &policy.desired),
                        reuse: entry.action == Action::Split,
                        directory_permissions: self.directory_permissions,
                        sparse: self.sparse,
                        delta: self.delta,
                    },
                )?
                .context("Missing published representative")?;
                if let Some(old) = &old {
                    ensure!(
                        !stamp.same_inode(old),
                        "Expected an independent hard-link representative"
                    );
                }
                checkpoint("anchor-durable")?;
                Ok(Some(stamp))
            },
            Entry::Link(planned) => {
                link::receive(
                    self.directories,
                    planned,
                    old,
                    requests,
                    replies,
                    self.directory_permissions,
                )?;
                Ok(None)
            },
        }
    }

    fn local(
        &mut self,
        work: &[Work],
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        if work.is_empty() {
            return Ok(());
        }
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut receiver = lock_receiver(self.directories)?;
        #[cfg(target_os = "linux")]
        receiver.enable_file_metadata(self.file_metadata);
        let paths: Vec<_> = work
            .iter()
            .filter(|entry| {
                matches!(entry.action, Action::Alias(_))
                    || (entry.action == Action::Split && !self.file_metadata)
            })
            .map(|entry| entry.row.entry.path())
            .collect();
        let publishes = !paths.is_empty();
        receiver.with_directory_access(publishes && self.directory_permissions, |receiver| {
            let changed = if paths.is_empty() {
                None
            } else {
                receiver.mark_pending(
                    paths.iter().flat_map(|path| path.ancestors().skip(1)).collect(),
                )?;
                Some(receiver.prepare_directories(paths.iter().copied())?)
            };

            for entry in work {
                let path = entry.row.entry.path();
                if entry.head {
                    if let Some(pivot) = self.pivot.as_mut() {
                        pivot.sync(&receiver.directory, &mut self.buffer)?;
                    }
                    self.pivot = None;
                }
                match entry.action {
                    Action::Keep if entry.head => {
                        let old = entry
                            .row
                            .refresh(&receiver.directory)?
                            .context("Missing kept entry")?;
                        if let Entry::File(file) = &entry.row.entry {
                            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                            let mut pivot =
                                open_pivot(&receiver.directory, file, &mut self.buffer)?;
                            #[cfg(target_os = "linux")]
                            if let Some(policy) = &entry.row.policy {
                                pivot.require_policy(policy.desired)?;
                            }
                            old.check(&receiver.directory.symlink_metadata(path)?)?;
                            self.pivot = Some(pivot);
                        }
                    },
                    Action::Keep => {
                        let pivot =
                            self.pivot.as_ref().context("Missing kept hard-link representative")?;
                        hardlinks::check_path(&receiver.directory, path, pivot.stamp())?;
                    },
                    Action::Split if !self.file_metadata => {
                        let Entry::File(file) = &entry.row.entry else {
                            bail!("An independent copy requires a regular file");
                        };
                        let old = entry
                            .row
                            .refresh(&receiver.directory)?
                            .context("Missing split basis")?;
                        let copy = Copy {
                            file,
                            basis: None,
                            expected: Some(Observed::Stamp(&old)),
                            replace: true,
                            #[cfg(target_os = "linux")]
                            source_metadata: None,
                        };
                        let options = SyncOptions {
                            delete_removed: false,
                            preserve_timestamps: true,
                            verify_after_copy: true,
                        };
                        receiver.copy(
                            &receiver.directory,
                            &copy,
                            &options,
                            &Mutex::new(()),
                            &mut self.buffer,
                            || Ok(()),
                        )?;
                        let pivot = open_pivot(&receiver.directory, file, &mut self.buffer)?;
                        ensure!(
                            !pivot.stamp().same_inode(&old),
                            "An independent file was not published"
                        );
                        self.pivot = Some(pivot);
                    },
                    Action::Alias(_) => {
                        let old = entry.row.refresh(&receiver.directory)?;
                        let pivot =
                            self.pivot.as_mut().context("Missing hard-link representative")?;
                        pivot.join(
                            receiver,
                            path,
                            old.as_ref(),
                            &mut self.buffer,
                            &mut |_| checkpoint("alias-staged"),
                            || Ok(()),
                        )?;
                    },
                    Action::Fetch | Action::Stage | Action::Split => {
                        if let Entry::File(file) = &entry.row.entry {
                            let stamp =
                                entry.fetched.as_ref().context("Missing fetched representative")?;
                            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                            let mut pivot = Pivot::verified(
                                &receiver.directory,
                                path,
                                stamp,
                                &file.hash,
                                &mut self.buffer,
                            )?;
                            ensure!(
                                pivot.stamp() == stamp,
                                "Fetched representative changed at {path:?}"
                            );
                            #[cfg(target_os = "linux")]
                            if let Some(policy) = &entry.row.policy {
                                pivot.require_policy(policy.desired)?;
                            }
                            self.pivot = Some(pivot);
                        }
                    },
                }
            }
            if let Some(pivot) = self.pivot.as_mut() {
                pivot.sync(&receiver.directory, &mut self.buffer)?;
            }
            if let Some(changed) = changed {
                receiver.sync_publications(changed)?;
            }
            Ok(())
        })?;
        if publishes {
            receiver.finish_pending()?;
            if work.iter().any(|entry| matches!(entry.action, Action::Alias(_))) {
                checkpoint("alias-durable")?;
            }
        }
        Ok(())
    }

    fn verify(&mut self, plan: &mut Plan, scratch: &Scratch) -> Result<()> {
        let receiver = lock_receiver(self.directories)?;
        if plan.order == RowOrder::MatchingDestination {
            return plan.verify_destination_matches(&receiver.directory);
        }
        let already_matched = plan.all_matched();
        let mut inode_order = (self.hard_links && !already_matched).then(|| Sort::new(scratch));
        let mut representative = None;
        plan.rewind()?;
        plan.visit(|row, _, leader| {
            let path = row.entry.path();
            if leader.is_some() {
                let stamp = representative.as_ref().context("Missing verified hard-link group")?;
                return hardlinks::check_path(&receiver.directory, path, stamp);
            }
            if already_matched {
                representative = Some(
                    row.refresh(&receiver.directory)?.context("Missing verified destination")?,
                );
                return Ok(());
            }
            match &row.entry {
                Entry::File(file) => {
                    let (stamp, matched) = observe_match(&receiver, file, &mut self.buffer, true)?;
                    ensure!(matched, "Published file changed at {path:?}");
                    let stamp = stamp.context("Missing published file")?;
                    let mut inode = [0; 16];
                    inode[..8].copy_from_slice(&stamp.device.to_be_bytes());
                    inode[8..].copy_from_slice(&stamp.inode.to_be_bytes());
                    if let Some(inode_order) = &mut inode_order {
                        inode_order.push(&inode)?;
                    }
                    if let Some(policy) = &row.policy {
                        check_policy(&receiver.directory, path, &stamp, &policy.desired)?;
                    }
                    representative = Some(stamp);
                },
                Entry::Link(planned) => {
                    let (_, matched) = link::observe_match(&receiver.directory, planned)?;
                    ensure!(matched, "Published symbolic link changed at {path:?}");
                    representative = None;
                },
            }
            Ok(())
        })?;
        let Some(inode_order) = inode_order else {
            return Ok(());
        };
        let mut records = inode_order.finish()?;
        let mut row = Vec::new();
        let mut previous = Vec::new();
        while read_record(&mut records, &mut row)? {
            ensure!(row != previous, "Distinct source groups share a destination inode");
            std::mem::swap(&mut row, &mut previous);
        }
        Ok(())
    }
}

fn can_feed(staging: &Dir, work: &[Work], metadata: bool, sparse: bool) -> Result<bool> {
    for entry in staging.entries()? {
        let name = entry?.file_name();
        if name == INCOMING || partial_key(&name, INCOMING_PREFIX).is_some() {
            return Ok(false);
        }
        if partial_key(&name, SESSION_PARTIAL_PREFIX).is_some()
            && work.iter().filter(|entry| entry.action == Action::Stage).any(|entry| {
                matches!(&entry.row.entry, Entry::File(file)
                    if stream_partial_name(SESSION_PARTIAL_PREFIX, file, metadata, sparse).as_os_str() == name)
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn open_pivot(root: &Dir, planned: &FileMeta, buffer: &mut Vec<u8>) -> Result<Pivot> {
    let path = &planned.path;
    let (parent, name) = open_parent(root, path)?;
    let parent = parent.as_ref().unwrap_or(root);
    let stamp = Stamp::read(&parent.symlink_metadata(name)?)?;
    ensure!(
        stamp.size == planned.size
            && stamp.mtime == planned.mtime
            && Some(stamp.mode & 0o7777) == planned.permissions,
        "Hard-link representative metadata differs from the declaration at {path:?}"
    );
    Pivot::verified(root, path, &stamp, &planned.hash, buffer)
}

pub(super) fn receive_hard_link_session(
    dest: &Path,
    input: impl Read,
    output: impl Write,
    options: super::ReceiveOptions,
    transfer: Transfer,
    mut checkpoint: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut output = BufWriter::new(output);
    let mut flags = [0; 1];
    input.read_exact(&mut flags)?;
    let delta = transfer.delta();
    let sparse = transfer.sparse() || (delta && flags[0] & 64 != 0);
    let expanded = transfer.delete() || sparse || delta;
    let deleting = transfer.delete() || ((sparse || delta) && flags[0] & 32 != 0);
    let directory_permissions =
        transfer.directory_permissions() || (expanded && flags[0] & 16 != 0);
    let timestamp_updates = if expanded {
        flags[0] & 8 != 0
    } else {
        transfer.directory_times()
    };
    let directory_times = timestamp_updates || directory_permissions || deleting;
    let allowed = if delta {
        127
    } else if sparse {
        63
    } else if deleting {
        31
    } else if directory_times {
        7
    } else if transfer.metadata() {
        3
    } else {
        1
    };
    ensure!(flags[0] <= allowed, "Invalid SSH session flags");
    if expanded {
        ensure!(!sparse || options.sparse, "The receiver requires --sparse for this session");
        ensure!(!deleting || options.delete, "The receiver requires --delete for this session");
        ensure!(
            !directory_permissions || (cfg!(target_os = "linux") && options.directory_permissions),
            "The receiver requires Linux and --directory-permissions for this session"
        );
        ensure!(
            !timestamp_updates || options.directory_times || options.directory_permissions,
            "The receiver requires --directory-times for this session"
        );
    }
    let send_links = flags[0] & 1 != 0;
    let configurable = expanded || transfer.directory_times() || transfer.metadata();
    let hard_links = !configurable || flags[0] & 2 != 0;
    let file_metadata = transfer.metadata() || (configurable && flags[0] & 4 != 0);
    ensure!(
        !send_links || options.links,
        "The receiver requires --links for a symbolic link session"
    );
    ensure!(
        !hard_links || options.hard_links,
        "The receiver requires --hard-links for this session"
    );
    ensure!(
        !file_metadata || (cfg!(target_os = "linux") && options.file_metadata),
        "The receiver requires Linux and --file-metadata for this session"
    );
    let dest = dest.canonicalize()?;
    let directory = Dir::open_ambient_dir(&dest, ambient_authority())?;
    #[cfg(target_os = "linux")]
    if directory_permissions {
        crate::disk_plan::directory_permissions::check_staging_access(
            &directory,
            crate::io::JAN_TEMP_DIR,
        )?;
    }
    let scratch = Scratch::new(std::env::temp_dir(), [dest.as_path()]);
    let session = super::ReceiveOptions {
        links: send_links,
        hard_links,
        file_metadata,
        directory_times,
        directory_permissions,
        delete: deleting,
        sparse,
        delta,
    };
    let (mut plan, mut directory_plan) =
        read_manifest(&directory, &scratch, session, true, &mut input, &mut output)?;
    if plan.all_matched() {
        output.write_all(&MATCH_ONLY.to_be_bytes())?;
        output.flush()?;
        expect_reply(&mut input, b"OK\n")?;
    }
    let staging = Receiver::open_staging(&directory)?;
    let directories = (dest, directory, staging);
    let mut receiver = Apply {
        directories: &directories,
        buffer: vec![0; COPY_BUFFER_SIZE],
        pivot: None,
        transfer,
        hard_links,
        file_metadata,
        directory_permissions,
        sparse,
        delta,
    };
    if !plan.all_matched() {
        let limit = if transfer.inline() {
            INLINE_WINDOW_SIZE
        } else {
            BATCH_SIZE
        };
        let mut work = Vec::with_capacity(limit);
        let mut body_bytes: Option<u64> = None;
        plan.visit(|row, action, pivot| {
            if transfer.inline() {
                if let (Action::Fetch, Entry::File(file)) = (action, &row.entry) {
                    let bytes = body_bytes.unwrap_or(0).saturating_add(file.size);
                    if body_bytes.is_some() && bytes > MAX_STAGED_BYTES {
                        receiver.batch(&mut input, &mut output, &mut work, &mut checkpoint)?;
                        work.clear();
                        body_bytes = Some(file.size);
                    } else {
                        body_bytes = Some(bytes);
                    }
                }
            }
            work.push(Work {
                row: row.clone(),
                action,
                head: pivot.is_none(),
                fetched: None,
            });
            if work.len() == limit {
                receiver.batch(&mut input, &mut output, &mut work, &mut checkpoint)?;
                work.clear();
                body_bytes = None;
            }
            Ok(())
        })?;
        if !work.is_empty() {
            receiver.batch(&mut input, &mut output, &mut work, &mut checkpoint)?;
        }
    }
    receiver.verify(&mut plan, &scratch)?;
    if !plan.all_matched() {
        output.write_all(&[0; 2])?;
    }
    output.write_all(b"DONE\n")?;
    output.flush()?;
    if let Some(dir_plan) = &mut directory_plan {
        if deleting {
            delete::receive(
                &directories,
                dir_plan,
                &scratch,
                session,
                &mut input,
                &mut output,
                &mut checkpoint,
            )?;
        }
        if timestamp_updates || directory_permissions {
            super::directories::await_proof(&mut input)?;
            let mut locked = lock_receiver(&directories)?;
            dir_plan.apply(&mut locked, &mut checkpoint)?;
            drop(locked);
            super::directories::done(&mut output)?;
        }
    }
    Ok(())
}

/// Send a hard-link session and verify each bounded publication request.
#[doc(hidden)]
pub fn send_hard_link_session(
    source: PreparedSession,
    requests: impl Write,
    replies: impl Read,
) -> Result<(usize, usize, u64)> {
    let (matched, published, payload, _) = send_indexed_session(source, requests, replies)?;
    Ok((matched, published, payload))
}

/// Send an indexed session and return the count of removed entries.
#[doc(hidden)]
pub fn send_indexed_session(
    mut source: PreparedSession,
    requests: impl Write,
    replies: impl Read,
) -> Result<(usize, usize, u64, u64)> {
    let mut requests = BufWriter::new(requests);
    let mut replies = BufReader::new(replies);
    let directory_times = source.directories.is_some();
    let directory_permissions = source.directories.as_ref().is_some_and(|plan| plan.permissions);
    requests.write_all(if source.delta {
        &DELTA_VERSION
    } else if source.sparse {
        &SPARSE_VERSION
    } else if source.deletion.is_some() {
        &DELETE_VERSION
    } else if directory_permissions {
        &PERMISSIONS_VERSION
    } else if directory_times {
        &DIRECTORY_VERSION
    } else if source.file_metadata {
        &METADATA_VERSION
    } else {
        &APPLY_VERSION
    })?;
    let extended = directory_times || source.sparse || source.delta;
    let mut flags = u8::from(source.links)
        | (u8::from((extended || source.file_metadata) && source.hard_links) << 1)
        | (u8::from(extended && source.file_metadata) << 2);
    if source.sparse || source.delta || source.deletion.is_some() {
        let times = source
            .deletion
            .as_ref()
            .map_or(directory_times, |deletion| deletion.directory_times);
        flags |= (u8::from(times && !directory_permissions) << 3)
            | (u8::from(directory_permissions) << 4);
        if (source.sparse || source.delta) && source.deletion.is_some() {
            flags |= 32;
        }
        if source.delta && source.sparse {
            flags |= 64;
        }
    }
    requests.write_all(&[flags])?;
    requests.flush()?;
    expect_reply(&mut replies, b"READY\n")?;
    if let Some((root, plan)) = source.directory_source() {
        plan.declare(root, &mut requests)?;
    }
    let count = usize::try_from(write_manifest(&mut source, &mut requests)?)?;
    let mut seen = vec![0u8; count.div_ceil(8)];
    let mut verified = 0;
    let mut matched = 0;
    let mut published = 0;
    let mut payload = 0u64;
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    let mut entries = Vec::with_capacity(BATCH_SIZE);
    let mut actions = Vec::with_capacity(BATCH_SIZE);
    let mut authorized = HashSet::with_capacity(BATCH_SIZE * 2);
    loop {
        let mut span = [0; 2];
        replies.read_exact(&mut span)?;
        let span = u16::from_be_bytes(span);
        if span == MATCH_ONLY {
            ensure!(verified == 0, "Invalid SSH hard-link match-only reply");
            verify_source_entries(&mut source)?;
            requests.write_all(b"OK\n")?;
            requests.flush()?;
            let deleted = finish_indexed(&mut source, &mut requests, &mut replies)?;
            return Ok((count, 0, 0, deleted));
        }
        let span = usize::from(span);
        if span == 0 {
            ensure!(verified == count, "Remote omitted declared names");
            let deleted = finish_indexed(&mut source, &mut requests, &mut replies)?;
            return Ok((matched, published, payload, deleted));
        }
        ensure!(
            span <= MAX_WINDOW_SIZE && span <= count - verified,
            "Invalid SSH hard-link batch size"
        );
        entries.clear();
        actions.clear();
        authorized.clear();
        for _ in 0..span {
            let mut ordinal = [0; 4];
            replies.read_exact(&mut ordinal)?;
            let ordinal = u32::from_be_bytes(ordinal);
            let bit = ordinal as usize;
            ensure!(
                bit < count && seen[bit / 8] & (1 << (bit % 8)) == 0,
                "Invalid or repeated manifest ordinal"
            );
            seen[bit / 8] |= 1 << (bit % 8);
            let (entry, identity, group) = source.grouped_at(ordinal)?;
            let action = Action::read(&mut replies)?;
            if matches!(action, Action::Split | Action::Stage) {
                ensure!(matches!(entry, Entry::File(_)), "Expected a regular file action");
            }
            if let Action::Alias(pivot) = action {
                let other = pivot as usize;
                ensure!(
                    pivot != ordinal && other < count && seen[other / 8] & (1 << (other % 8)) != 0,
                    "Invalid hard-link representative ordinal"
                );
                let (pivot_entry, pivot_identity, pivot_group) = source.grouped_at(pivot)?;
                ensure!(group != 0 && group == pivot_group, "Inconsistent hard-link group request");
                if authorized.insert(pivot) {
                    entries.push((pivot_entry, pivot_identity));
                }
            }
            authorized.insert(ordinal);
            actions.push((entries.len(), action));
            entries.push((entry, identity));
        }
        let (staged, bytes) = actions
            .iter()
            .filter(|&&(_, action)| action == Action::Stage)
            .try_fold((0, 0u64), |(count, bytes), &(index, _)| {
                let bytes = bytes
                    .checked_add(entries[index].0.size())
                    .context("Staged group size overflow")?;
                Ok::<_, anyhow::Error>((count + 1, bytes))
            })?;
        ensure!(
            staged == 0
                || (staged > 1
                    && bytes <= MAX_STAGED_BYTES
                    && actions.iter().all(|&(_, action)| action != Action::Fetch)),
            "Invalid staged representative group"
        );
        let feed = if staged != 0 {
            let mut decision = [0; FEED.len()];
            replies.read_exact(&mut decision)?;
            ensure!(&decision == FEED || &decision == NEGOTIATE, "Invalid staged body mode");
            &decision == FEED
        } else {
            false
        };
        batch::verify_matches(source.source(), &entries)?;
        requests.write_all(b"OK\n")?;
        requests.flush()?;
        for &(index, action) in &actions {
            if action == Action::Keep {
                matched += 1;
            } else {
                if matches!(action, Action::Fetch | Action::Stage)
                    || (source.file_metadata && action == Action::Split)
                {
                    let (entry, identity) = &entries[index];
                    let sent = match entry {
                        Entry::File(file) => {
                            let mut body = batch::Source::open(source.source(), file, identity)?;
                            if action == Action::Split {
                                body.send_attributes(&mut requests)?;
                                if !feed {
                                    requests.flush()?;
                                }
                                0
                            } else if feed {
                                let sent = body.send_body(0, &mut requests, source.sparse)?;
                                if source.file_metadata {
                                    body.send_attributes(&mut requests)?;
                                }
                                sent
                            } else if action == Action::Stage {
                                batch::send_file(
                                    &mut body,
                                    &mut requests,
                                    &mut replies,
                                    &mut buffer,
                                    b"STAGED\n",
                                    source.file_metadata,
                                    Body {
                                        sparse: source.sparse,
                                        delta: source.delta,
                                    },
                                )?
                            } else {
                                batch::send_file(
                                    &mut body,
                                    &mut requests,
                                    &mut replies,
                                    &mut buffer,
                                    b"OK\n",
                                    source.file_metadata,
                                    Body {
                                        sparse: source.sparse,
                                        delta: source.delta,
                                    },
                                )?
                            }
                        },
                        Entry::Link(link_entry) => link::send(
                            source.source(),
                            link_entry,
                            identity,
                            &mut requests,
                            &mut replies,
                        )?,
                    };
                    payload = payload.checked_add(sent).context("Payload byte count overflow")?;
                }
                published += 1;
            }
        }
        if staged != 0 {
            if feed {
                requests.flush()?;
                expect_reply(&mut replies, b"STAGED\n")?;
            }
            batch::verify_matches(source.source(), &entries)?;
            requests.write_all(b"OK\n")?;
            requests.flush()?;
        }
        expect_reply(&mut replies, b"OK\n")?;
        verified += span;
    }
}

pub(super) fn verify_source_entries(source: &mut PreparedSession) -> Result<()> {
    let count = usize::try_from(source.grouped_count()?)?;
    source.rewind_grouped()?;
    let mut proof = Vec::with_capacity(MATCH_CHECK_FILES);
    let mut remaining = count;
    while let Some((entry, identity, _)) = source.next_grouped()? {
        proof.push((entry, identity));
        remaining = remaining.checked_sub(1).context("Extra source manifest entry")?;
        if proof.len() == MATCH_CHECK_FILES {
            batch::verify_matches(source.source(), &proof)?;
            proof.clear();
        }
    }
    ensure!(remaining == 0, "Source manifest ended early");
    batch::verify_matches(source.source(), &proof)?;
    Ok(())
}

fn finish_indexed(
    source: &mut PreparedSession,
    requests: &mut impl Write,
    replies: &mut impl Read,
) -> Result<u64> {
    expect_reply(replies, b"DONE\n")?;
    let timestamps = source.deletion.as_ref().is_none_or(|deletion| deletion.directory_times);
    let deleted = if source.deletion.is_some() {
        delete::send(source, requests, replies)?
    } else {
        0
    };
    if timestamps {
        if let Some((root, plan)) = source.directory_source() {
            plan.finish(root, requests, replies)?;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::core::FileMeta;
    use crate::hash::hash_bytes;

    fn file(name: &str, payload: &[u8]) -> Entry {
        Entry::File(FileMeta {
            path: name.into(),
            size: payload.len() as u64,
            mtime: UNIX_EPOCH,
            hash: hash_bytes(payload),
            permissions: Some(0o644),
        })
    }

    #[test]
    fn rejects_inconsistent_group_without_returning_actions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut codec = Compact::default();
        let mut input = VERSION.to_vec();
        for (name, payload) in [("early", b"a"), ("late", b"b")] {
            input.extend_from_slice(&[2, 0, 0, 0, 1]);
            codec.write(&mut input, &file(name, payload))?;
        }
        input.push(0);
        let mut output = Vec::new();
        let error = receive_hard_link_plan(directory.path(), input.as_slice(), &mut output)
            .err()
            .context("Accepted conflicting group declarations")?;
        assert!(error.to_string().contains("Inconsistent declarations"));
        assert_eq!(output, b"READY\n");
        assert!(fs::read_dir(directory.path())?.next().is_none());
        Ok(())
    }

    #[test]
    fn rejects_destination_inode_revision_between_members() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dest = Dir::open_ambient_dir(directory.path(), ambient_authority())?;
        dest.write("a", b"old")?;
        fs::hard_link(directory.path().join("a"), directory.path().join("b"))?;
        let scratch = Scratch::new(std::env::temp_dir(), [directory.path()]);
        let mut builder = Builder::new(&scratch, true);
        builder.push(&dest, 1, file("a", b"new"), true, None)?;
        dest.write("b", b"writing to the same inode")?;
        builder.push(&dest, 1, file("b", b"new"), true, None)?;
        let error =
            builder.finish(true).err().context("Accepted inconsistent inode observations")?;
        assert!(error.to_string().contains("Destination hard-link group changed"));
        Ok(())
    }
}
