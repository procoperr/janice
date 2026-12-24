//! Rooted file transfer over a framed stream.

#[path = "stream/batch.rs"]
mod batch;
mod delete;
mod delta;
mod directories;
#[path = "stream/link.rs"]
mod link;
#[path = "stream/manifest.rs"]
mod manifest;
mod sparse;
mod topology;
pub use topology::{
    receive_hard_link_plan, send_hard_link_plan, send_hard_link_session, send_indexed_session,
};

pub use batch::send_session;
pub use manifest::PreparedSession;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use cap_std::fs::{Dir, OpenOptionsExt};

use crate::hash::{hash_bytes, ContentHash, Hasher};
use crate::links::Stamp;

use super::{
    nofollow_options, open_lock, open_parent, open_regular, sync_directory, validate_path, Copy,
    FileMeta, Observed, Receiver, StagedFile, COPY_BUFFER_SIZE,
};

const WHOLE_FILE: [u8; 4] = *b"JSP1";
const RESUME: [u8; 4] = *b"JSP2";
const PARTIAL_PREFIX: &str = "stream-partial-";
const END: [u8; 4] = *b"JEND";
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SESSION: [u8; 4] = *b"JSM1";
const RESUME_SESSION: [u8; 4] = *b"JSM2";
const SESSION_PARTIAL_PREFIX: &str = "stream-session-partial-";
const MAX_LEGACY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_LEGACY_PREFIX: u64 = 8 * 1024 * 1024;
const MAX_STREAM_BYTES: u64 = i64::MAX as u64;
const CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FREE_SPACE_RESERVE: u64 = 64 * 1024 * 1024;
const FILE_FIELDS_LEN: usize = 56;
const MAX_PATH_BYTES: usize = 4096;
const INCOMING: &str = "stream-incoming";
const INCOMING_PREFIX: &str = "stream-incoming-";
const INCOMING_LOCK: &str = "stream-incoming.lock";
const STAGED_PREFIX: &str = "stream-staged-";

type Directories = (PathBuf, Dir, Dir);

const CONTENT_OFFSET: usize = 24;
const MAX_LITERAL_BYTES: usize = FILE_FIELDS_LEN - CONTENT_OFFSET - 1;

#[derive(Clone, Debug)]
enum Entry {
    File(FileMeta),
    Link(LinkDeclaration),
}

#[derive(Clone, Debug)]
struct LinkDeclaration {
    path: PathBuf,
    mtime: SystemTime,
    target: LinkTarget,
}

#[derive(Clone, Debug)]
enum LinkTarget {
    Digest { size: u64, hash: ContentHash },
    Literal(LiteralTarget),
}

impl LinkDeclaration {
    fn size(&self) -> u64 {
        match &self.target {
            LinkTarget::Digest { size, .. } => *size,
            LinkTarget::Literal(target) => u64::from(target.length),
        }
    }

    fn matches_target(&self, bytes: &[u8]) -> bool {
        match &self.target {
            LinkTarget::Digest { hash, .. } => hash_bytes(bytes) == *hash,
            LinkTarget::Literal(target) => bytes == target.as_bytes(),
        }
    }
}

#[derive(Clone, Debug)]
struct LiteralTarget {
    bytes: [u8; MAX_LITERAL_BYTES],
    length: u8,
}

impl LiteralTarget {
    fn new(target: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            (1..=MAX_LITERAL_BYTES).contains(&target.len()) && !target.contains(&0),
            "Invalid literal symbolic link target"
        );
        let mut bytes = [0; MAX_LITERAL_BYTES];
        bytes[..target.len()].copy_from_slice(target);
        Ok(Self { bytes, length: target.len() as u8 })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}

impl Entry {
    fn path(&self) -> &Path {
        match self {
            Self::File(file) => &file.path,
            Self::Link(link) => &link.path,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Self::File(file) => file.size,
            Self::Link(link) => link.size(),
        }
    }

    fn literal(&self) -> Option<&[u8]> {
        match self {
            Self::Link(LinkDeclaration { target: LinkTarget::Literal(target), .. }) => {
                Some(target.as_bytes())
            },
            _ => None,
        }
    }

    fn fields(&self) -> Result<[u8; FILE_FIELDS_LEN]> {
        match self {
            Self::File(file) => session_fields(
                &file.path,
                file.size,
                file.mtime,
                file.permissions.context("Missing source permissions")? & 0o777,
                file.hash.as_bytes(),
                false,
            ),
            Self::Link(link) => {
                let content = match &link.target {
                    LinkTarget::Digest { hash, .. } => hash.as_bytes(),
                    LinkTarget::Literal(target) => target.as_bytes(),
                };
                session_fields(&link.path, link.size(), link.mtime, 0, content, true)
            },
        }
    }

    fn from_fields(
        path: PathBuf,
        fields: [u8; FILE_FIELDS_LEN],
        maximum: u64,
        is_link: bool,
        literal: bool,
    ) -> Result<Self> {
        let (size, mtime, mode) = parse_fields(&fields, maximum, is_link)?;
        if literal {
            let length = literal_length(&fields)?;
            let target = LiteralTarget::new(&fields[CONTENT_OFFSET..CONTENT_OFFSET + length])?;
            return Ok(Self::Link(LinkDeclaration {
                path,
                mtime,
                target: LinkTarget::Literal(target),
            }));
        }
        let hash = ContentHash::Blake3(fields[CONTENT_OFFSET..].try_into()?);
        if is_link {
            Ok(Self::Link(LinkDeclaration {
                path,
                mtime,
                target: LinkTarget::Digest { size, hash },
            }))
        } else {
            Ok(Self::File(FileMeta {
                path,
                size,
                mtime,
                hash,
                permissions: Some(mode),
            }))
        }
    }
}

fn literal_length(fields: &[u8; FILE_FIELDS_LEN]) -> Result<usize> {
    let length = u64::from_be_bytes(fields[..8].try_into()?);
    anyhow::ensure!(
        (1..=MAX_LITERAL_BYTES as u64).contains(&length),
        "Invalid literal symbolic link length"
    );
    Ok(length as usize)
}

/// Read a declared file into a preselected relative destination and send a final receipt.
pub fn receive(
    root: &Path,
    relative: &Path,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    validate_path(relative)?;
    let (spec, resume) = read_header(relative, &mut input)?;
    let receiver = Receiver::open(root)?;
    let observed = receiver.scan(&[])?.files.into_iter().find(|file| file.path == relative);
    let unchanged = observed.as_ref().is_some_and(|entry| {
        entry.size == spec.size
            && entry.hash == spec.hash
            && entry.mtime == spec.mtime
            && entry.permissions.map(|mode| mode & 0o7777) == spec.permissions
    });

    if unchanged {
        output.write_all(b"HAVE\n")?;
        output.flush()?;
        read_end(&mut input)?;
        if resume {
            remove_other_partials(&receiver.staging, PARTIAL_PREFIX, None)?;
        }
    } else {
        write_payload(&receiver, &spec, observed.as_ref(), resume, &mut input, &mut output)?;
    }

    output.write_all(b"OK\n")?;
    output.flush()?;
    Ok(())
}

/// Stage a finite whole-file stream without holding the destination writer lock.
pub fn receive_unlocked(
    root: &Path,
    relative: &Path,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    validate_path(relative)?;
    let (planned, resume) = read_header(relative, &mut input)?;
    if resume {
        bail!("Unlocked receive requires a whole-file frame");
    }

    let directories = Receiver::open_directories(root)?;
    receive_file(
        &directories,
        &planned,
        &mut input,
        &mut output,
        &mut vec![0; COPY_BUFFER_SIZE],
        Framing::Finite,
    )
}

/// Receive sequential files in one versioned stream under the configured root.
pub fn receive_session(
    root: &Path,
    input: impl Read,
    output: impl Write,
    links: bool,
) -> Result<()> {
    receive_session_with_hard_links(root, input, output, links, false, |_| Ok(()))
}

/// Receive a versioned stream with the operator-selected link options.
#[doc(hidden)]
pub fn receive_session_with_hard_links(
    root: &Path,
    input: impl Read,
    output: impl Write,
    links: bool,
    hard_links: bool,
    checkpoint: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    receive_session_with_options(
        root,
        input,
        output,
        ReceiveOptions {
            links,
            hard_links,
            file_metadata: false,
            directory_times: false,
            directory_permissions: false,
            delete: false,
            sparse: false,
            delta: false,
        },
        checkpoint,
    )
}

/// Sender selections or receiver authorizations for SSH stream features.
#[doc(hidden)]
#[derive(Clone, Copy, Default)]
pub struct ReceiveOptions {
    /// Accept symbolic link declarations.
    pub links: bool,
    /// Accept a stream that requests strict hard-link groups.
    pub hard_links: bool,
    /// Accept Linux regular-file access ACLs and user attributes.
    pub file_metadata: bool,
    /// Accept directory modification times and empty directories.
    pub directory_times: bool,
    /// Accept Linux directory modes, access ACLs and default ACLs.
    pub directory_permissions: bool,
    /// Allow removal of scoped destination-only entries.
    pub delete: bool,
    /// Allow streaming file bodies with sparse extents.
    pub sparse: bool,
    /// Allow reusing verified blocks from the destination file.
    pub delta: bool,
}

/// Receive a versioned stream within the operator-selected root.
#[doc(hidden)]
pub fn receive_session_with_options(
    root: &Path,
    mut input: impl Read,
    output: impl Write,
    options: ReceiveOptions,
    checkpoint: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut output = output;
    let mut version = [0; SESSION.len()];
    input.read_exact(&mut version).context("Cannot read the session version")?;
    if let Some(transfer) = topology::Transfer::from_version(version) {
        if transfer.delta() {
            anyhow::ensure!(options.delta, "The receiver requires --delta for this session");
        } else if transfer.sparse() {
            anyhow::ensure!(options.sparse, "The receiver requires --sparse for this session");
        } else if transfer.delete() {
            anyhow::ensure!(options.delete, "The receiver requires --delete for this session");
        } else if transfer.directory_permissions() {
            anyhow::ensure!(
                cfg!(target_os = "linux") && options.directory_permissions,
                "The receiver requires Linux and --directory-permissions for this session"
            );
        } else if transfer.directory_times() {
            anyhow::ensure!(
                options.directory_times || options.directory_permissions,
                "The receiver requires --directory-times for this session"
            );
        } else if transfer.metadata() {
            anyhow::ensure!(
                cfg!(target_os = "linux") && options.file_metadata,
                "The receiver requires Linux and --file-metadata for this session"
            );
        } else {
            anyhow::ensure!(
                options.hard_links,
                "The receiver requires --hard-links for this session"
            );
        }
        return topology::receive_hard_link_session(
            root, input, output, options, transfer, checkpoint,
        );
    }
    let links = options.links;
    if let Some(format) = batch::Format::from_version(version) {
        if format.allows_links() && !links {
            bail!("The receiver requires --links for a symbolic link session");
        }
        return batch::receive_session(root, input, output, format);
    }
    let (framing, maximum) = match version {
        SESSION => (Framing::Session, MAX_FILE_BYTES),
        RESUME_SESSION => (Framing::ResumeSession, MAX_LEGACY_BYTES),
        _ => bail!("Unknown receive session version"),
    };
    let directories = Receiver::open_directories(root)?;
    output.write_all(b"READY\n")?;
    output.flush()?;

    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    while let Some(path) = read_relative_path(&mut input, framing)? {
        let planned = read_file_fields(&path, &mut input, maximum)?;
        receive_file(&directories, &planned, &mut input, &mut output, &mut buffer, framing)?;
    }
    if framing == Framing::ResumeSession {
        output.write_all(b"DONE\n")?;
        output.flush()?;
    }
    Ok(())
}

fn read_relative_path(input: &mut impl Read, framing: Framing) -> Result<Option<PathBuf>> {
    let mut length = [0; 2];
    match input.read_exact(&mut length[..1]) {
        Ok(()) => (),
        Err(error)
            if error.kind() == io::ErrorKind::UnexpectedEof && framing == Framing::Session =>
        {
            return Ok(None);
        },
        Err(error) => return Err(error.into()),
    }
    input.read_exact(&mut length[1..]).context("Cannot read path length")?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 && framing == Framing::ResumeSession {
        return Ok(None);
    }
    if !(1..=MAX_PATH_BYTES).contains(&length) {
        bail!("Invalid path length");
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).context("Cannot read file path")?;
    let path = PathBuf::from(OsString::from_vec(bytes));
    validate_path(&path)?;
    Ok(Some(path))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing<'a> {
    Finite,
    Session,
    ResumeSession,
    StorageSession,
    CheckpointSession,
    LinkSession,
    Topology {
        ready: Option<&'a Path>,
        feed: bool,
        attributes: Option<&'a [u8; 32]>,
        reuse: bool,
        directory_permissions: bool,
        sparse: bool,
        delta: bool,
    },
}

fn lock_receiver((root, directory, staging): &Directories) -> Result<Receiver> {
    Receiver::lock(root.clone(), directory.try_clone()?, staging.try_clone()?)
}

fn observe_match(
    receiver: &Receiver,
    planned: &FileMeta,
    buffer: &mut [u8],
    allow_links: bool,
) -> Result<(Option<Stamp>, bool)> {
    let mut initial = observe(&receiver.directory, &planned.path, allow_links)?;
    let unchanged = matches_file(initial.as_mut(), planned, buffer)?;
    Ok((initial.map(|entry| entry.stamp), unchanged))
}

fn receive_file(
    directories: &Directories,
    planned: &FileMeta,
    input: &mut impl Read,
    output: &mut impl Write,
    buffer: &mut [u8],
    framing: Framing,
) -> Result<()> {
    let (initial, unchanged) = {
        let receiver = lock_receiver(directories)?;
        observe_match(&receiver, planned, buffer, false)?
    };
    if !unchanged {
        return receive_payload(directories, planned, initial, input, output, buffer, framing)
            .map(|_| ());
    }
    output.write_all(b"HAVE\n")?;
    output.flush()?;
    if framing == Framing::Finite {
        read_end(input)?;
        let receiver = lock_receiver(directories)?;
        let current = observe(&receiver.directory, &planned.path, false)?;
        if current.as_ref().map(|entry| &entry.stamp) != initial.as_ref() {
            bail!("Destination changed while receiving {:?}", planned.path);
        }
        output.write_all(b"OK\n")?;
        output.flush()?;
    }
    Ok(())
}

fn staging_capacity(staging: &Dir) -> Result<u64> {
    let storage = rustix::fs::fstatvfs(staging).context("Cannot check staging capacity")?;
    let available = storage.f_bavail.saturating_mul(storage.f_frsize);
    let reserve =
        (storage.f_blocks.saturating_mul(storage.f_frsize) / 20).min(MAX_FREE_SPACE_RESERVE);
    Ok(available.saturating_sub(reserve))
}

fn lock_incoming(staging: &Dir) -> Result<fs::File> {
    let slot = open_lock(staging, INCOMING_LOCK)?;
    if !fs4::fs_std::FileExt::try_lock_exclusive(&slot)? {
        bail!("Another Janice process is using the incoming slot");
    }
    Ok(slot)
}

fn receive_payload(
    directories: &Directories,
    planned: &FileMeta,
    initial: Option<Stamp>,
    input: &mut impl Read,
    output: &mut impl Write,
    buffer: &mut [u8],
    framing: Framing,
) -> Result<Option<Stamp>> {
    let (_, directory, staging) = directories;
    let relative = &planned.path;
    let (ready, feed, attributes, reuse, directory_permissions, sparse, delta) = match framing {
        Framing::Topology {
            ready,
            feed,
            attributes,
            reuse,
            directory_permissions,
            sparse,
            delta,
        } => (ready, feed, attributes, reuse, directory_permissions, sparse, delta),
        _ => (None, false, None, false, false, false, false),
    };
    let topology = matches!(framing, Framing::Topology { .. });
    let network = !feed && !reuse;
    let _slot = ready.is_none().then(|| lock_incoming(staging)).transpose()?;
    if network {
        remove_incoming(staging, Path::new(INCOMING))?;
    }
    let retention = match framing {
        Framing::ResumeSession => Some(MAX_LEGACY_PREFIX),
        Framing::StorageSession
        | Framing::CheckpointSession
        | Framing::LinkSession
        | Framing::Topology { .. } => Some(MAX_STREAM_BYTES),
        Framing::Finite | Framing::Session => None,
    };
    let partial = retention.map(|_| {
        stream_partial_name(SESSION_PARTIAL_PREFIX, planned, attributes.is_some(), sparse)
    });
    let checkpoints =
        topology || matches!(framing, Framing::CheckpointSession | Framing::LinkSession);
    let storage = framing == Framing::StorageSession || checkpoints;
    let incoming;
    let stage_name = if storage {
        incoming = stream_partial_name(INCOMING_PREFIX, planned, attributes.is_some(), sparse);
        if network {
            retire_incoming(staging, &incoming, ready.is_none())?;
        }
        incoming.as_path()
    } else {
        Path::new(INCOMING)
    };
    if reuse {
        remove_incoming(staging, stage_name)?;
    }
    let (file, saved) = if !network {
        (create_incoming(staging, stage_name)?, 0)
    } else {
        open_incoming(staging, stage_name, partial.as_deref().zip(retention), planned.size)?
    };
    let mut keep_partial = saved != 0;
    let mut checkpointed = false;
    let mut keep_incoming = false;
    let result = (|| {
        let mut stage = if reuse {
            let old = initial.as_ref().context("Missing verified local basis")?;
            let (mut basis, metadata) = open_regular(directory, relative)?;
            anyhow::ensure!(
                Stamp::from_metadata(&metadata)? == *old,
                "Local basis changed at {relative:?}"
            );
            #[cfg(target_os = "linux")]
            let (file, cloned) = {
                let mut file = file;
                let cloned = Receiver::clone_verified(&mut file, &basis, planned, buffer)?;
                (file, cloned)
            };
            #[cfg(not(target_os = "linux"))]
            let cloned = false;
            let mut stage = StagedFile::new(file, !cloned);
            if !cloned {
                stage.copy_file(&mut basis, &metadata, buffer)?;
            }
            anyhow::ensure!(
                Stamp::from_metadata(&basis.metadata()?)? == *old,
                "Local basis changed at {relative:?}"
            );
            stage
        } else {
            let (mut stage, offset) = if network && partial.is_some() {
                negotiate_prefix(file, saved, input, output, buffer, checkpoints)?
            } else {
                (StagedFile::new(file, true), 0)
            };
            let remaining = planned.size - offset;
            if storage && !sparse {
                let usable = staging_capacity(staging)?;
                if remaining > usable {
                    bail!(
                        "Insufficient staging space for {:?}: need {remaining} bytes, {usable} available",
                        relative
                    );
                }
            }
            let basis = if network {
                output.write_all(b"SEND\n")?;
                if retention.is_some() {
                    output.write_all(&offset.to_be_bytes())?;
                }
                let basis = if delta {
                    let old = if sparse && remaining > staging_capacity(staging)? {
                        None
                    } else {
                        initial.as_ref()
                    };
                    delta::offer(directory, relative, old, offset, planned.size, output)?
                } else {
                    None
                };
                output.flush()?;
                basis
            } else {
                None
            };
            keep_partial = false;
            keep_incoming = storage && offset != 0;
            let mut durable = |stage: &mut StagedFile| -> Result<()> {
                stage.checkpoint(planned.size)?;
                if !checkpointed {
                    sync_directory(staging, Path::new("."))?;
                    sync_directory(directory, Path::new("."))?;
                    checkpointed = true;
                }
                keep_incoming = true;
                Ok(())
            };
            let copied = match basis {
                Some(basis) => {
                    // A matching basis block may have different hole boundaries.
                    delta::receive(basis, &mut stage, input, output, buffer, !sparse, &mut durable)?
                },
                None => None,
            };
            let extent_bytes = if sparse && copied.is_none() {
                let extent_bytes = sparse::read_header(input, planned.size, offset)?;
                let material = extent_bytes.unwrap_or(remaining);
                let usable = staging_capacity(staging)?;
                if material > usable {
                    bail!(
                        "Insufficient staging space for {:?}: need {material} bytes, {usable} available",
                        relative
                    );
                }
                extent_bytes
            } else {
                None
            };
            let received = if let Some(copied) = copied {
                copied
            } else if let Some(material) = extent_bytes {
                sparse::receive(&mut stage, input, buffer, offset, planned.size, material, durable)?
            } else {
                let mut received = offset;
                while received < planned.size {
                    let remaining = planned.size - received;
                    let count = if checkpoints {
                        remaining.min(CHECKPOINT_BYTES - received % CHECKPOINT_BYTES)
                    } else {
                        remaining
                    };
                    let copied = stage.copy_from(&mut (&mut *input).take(count), buffer)?;
                    received += copied;
                    if copied != count {
                        break;
                    }
                    if checkpoints && received < planned.size {
                        durable(&mut stage)?;
                    }
                }
                received
            };
            if received != planned.size {
                if let Some(maximum) = retention.filter(|_| received != 0) {
                    stage.checkpoint(maximum)?;
                    keep_partial = true;
                }
                bail!("File payload ended early");
            }
            stage
        };
        if matches!(framing, Framing::Finite) {
            read_end(input)?;
        }
        if let Some(expected) = attributes {
            #[cfg(target_os = "linux")]
            {
                // Only an incomplete trailer leaves a private, writable payload to retain.
                keep_incoming = false;
                let mode = planned.permissions.context("Missing regular file mode")?;
                stage.seal_final(
                    Some(&planned.hash),
                    Some(planned.mtime),
                    None,
                    relative,
                    |file| {
                        let result = crate::file_metadata::Attributes::default()
                            .receive(file, mode, expected, input);
                        if !reuse
                            && planned.size > 1
                            && result.as_ref().is_err_and(|error| {
                                error.downcast_ref::<io::Error>().is_some_and(|error| {
                                    error.kind() == io::ErrorKind::UnexpectedEof
                                })
                            })
                        {
                            file.sync_data()?;
                            sync_directory(staging, Path::new(".")).map_err(io::Error::other)?;
                            sync_directory(directory, Path::new(".")).map_err(io::Error::other)?;
                            keep_incoming = true;
                        }
                        result.map_err(io::Error::other)
                    },
                )?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = expected;
                bail!("SSH file metadata requires Linux");
            }
        } else {
            stage.seal_with_attributes(
                Some(&planned.hash),
                Some(planned.mtime),
                planned.permissions.map(fs::Permissions::from_mode),
                relative,
            )?;
        }
        if delta && network {
            expect_reply(input, b"OK\n")?;
        }
        drop(stage);
        if let Some(ready) = ready {
            let staged = Stamp::read(&staging.symlink_metadata(stage_name)?)?;
            staging.rename(stage_name, staging, ready)?;
            let sealed = Stamp::read(&staging.symlink_metadata(ready)?)?;
            anyhow::ensure!(
                sealed.matches_except_ctime(&staged),
                "Staged file changed at {relative:?}"
            );
            return Ok(Some(sealed));
        }

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut receiver = lock_receiver(directories)?;
        #[cfg(target_os = "linux")]
        receiver.enable_file_metadata(attributes.is_some());
        let mut current =
            observe(&receiver.directory, relative, topology || framing == Framing::LinkSession)?;
        if !topology && matches_file(current.as_mut(), planned, buffer)? {
            return Ok(None);
        }
        if current.as_ref().map(|entry| &entry.stamp) != initial.as_ref() {
            bail!("Destination changed while receiving {:?}", relative);
        }
        let published = receiver.with_directory_access(directory_permissions, |receiver| {
            receiver.mark_pending(relative.ancestors().skip(1).collect())?;
            let changed = receiver.prepare_directories(std::iter::once(relative.as_path()))?;
            let published = if topology {
                let staged = Stamp::read(&staging.symlink_metadata(stage_name)?)?;
                Some(publish_incoming(receiver, stage_name, relative, initial.as_ref(), &staged)?)
            } else {
                receiver.publish_stage(
                    stage_name,
                    relative,
                    initial.is_some(),
                    initial.as_ref().map(Observed::Stamp),
                )?;
                None
            };
            receiver.sync_publications(changed)?;
            Ok(published)
        })?;
        receiver.finish_pending()?;
        Ok(published)
    })();
    match partial.as_deref().zip(retention).filter(|_| keep_partial) {
        Some((partial, maximum)) => {
            retain_incoming(staging, stage_name, partial, maximum)?;
            if storage && !checkpointed {
                sync_directory(directory, Path::new("."))?;
            }
        },
        None if keep_incoming && result.is_err() => (),
        None => remove_incoming(staging, stage_name)?,
    }
    let published = result?;
    if network {
        output.write_all(if ready.is_some() {
            b"STAGED\n"
        } else {
            b"OK\n"
        })?;
        output.flush()?;
    }
    Ok(published)
}

fn publish_incoming(
    receiver: &Receiver,
    stage: &Path,
    path: &Path,
    old: Option<&Stamp>,
    sealed: &Stamp,
) -> Result<Stamp> {
    sealed.check(&receiver.staging.symlink_metadata(stage)?)?;
    if let Some(old) = old {
        anyhow::ensure!(!sealed.same_inode(old), "Expected an independent representative");
        receiver.publish_stage(stage, path, true, Some(Observed::Stamp(old)))?;
    } else {
        receiver.publish_new_stage(stage, path)?;
    }
    let (parent, name) = open_parent(&receiver.directory, path)?;
    let parent = parent.as_ref().unwrap_or(&receiver.directory);
    let current = Stamp::read(&parent.symlink_metadata(name)?)?;
    anyhow::ensure!(
        current.matches_except_ctime(sealed),
        "Destination changed while publishing {path:?}"
    );
    Ok(current)
}

type SourceIdentity = [u8; 32];

impl Stamp {
    fn source_identity(&self) -> SourceIdentity {
        let mut bytes = [0; size_of::<SourceIdentity>()];
        bytes[..8].copy_from_slice(&self.device.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.inode.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.changed.0.to_be_bytes());
        bytes[24..].copy_from_slice(&self.changed.1.to_be_bytes());
        bytes
    }
}

struct Observation {
    file: Option<fs::File>,
    stamp: Stamp,
}

fn observe(root: &Dir, path: &Path, allow_links: bool) -> Result<Option<Observation>> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
        use rustix::io::Errno;

        match openat2(
            root,
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(opened) => {
                let file = fs::File::from(opened);
                let metadata =
                    file.metadata().with_context(|| format!("Cannot observe {path:?}"))?;
                anyhow::ensure!(metadata.is_file(), "Expected a regular file at {path:?}");
                return Ok(Some(Observation {
                    stamp: Stamp::from_metadata(&metadata)?,
                    file: Some(file),
                }));
            },
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => (),
        }
    }
    let observed = open_parent(root, path).and_then(|(parent, name)| {
        let parent = parent.as_ref().unwrap_or(root);
        match open_regular(parent, Path::new(name)) {
            Ok((file, metadata)) => Ok(Observation {
                file: Some(file),
                stamp: Stamp::from_metadata(&metadata)?,
            }),
            Err(error) if allow_links && error.kind() != io::ErrorKind::NotFound => {
                match parent.symlink_metadata(name) {
                    Ok(metadata) if metadata.is_symlink() => Ok(Observation {
                        file: None,
                        stamp: Stamp::read(&metadata)?,
                    }),
                    _ => Err(error),
                }
            },
            Err(error) => Err(error),
        }
    });
    match observed {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Cannot observe {:?}", path)),
    }
}

fn empty_hash() -> &'static ContentHash {
    static EMPTY: OnceLock<ContentHash> = OnceLock::new();
    EMPTY.get_or_init(|| hash_bytes(&[]))
}

fn matches_file(
    existing: Option<&mut Observation>,
    desired: &FileMeta,
    buffer: &mut [u8],
) -> Result<bool> {
    let Some(Observation { file: Some(file), stamp }) = existing else {
        return Ok(false);
    };
    if stamp.size != desired.size
        || stamp.mtime != desired.mtime
        || Some(stamp.mode & 0o7777) != desired.permissions
    {
        return Ok(false);
    }
    matches_body(file, stamp, desired, buffer)
}

fn matches_body(
    file: &mut fs::File,
    stamp: &Stamp,
    desired: &FileMeta,
    buffer: &mut [u8],
) -> Result<bool> {
    if stamp.size != desired.size {
        return Ok(false);
    }
    if desired.size == 0 {
        return Ok(&desired.hash == empty_hash());
    }
    let mut hasher = Hasher::new();
    let mut body = (&mut *file).take(desired.size);
    hasher.hash_reader(&mut body, buffer)?;
    if body.limit() != 0 || Stamp::from_metadata(&file.metadata()?)? != *stamp {
        bail!("Destination changed while checking {:?}", desired.path);
    }
    Ok(hasher.finalize() == desired.hash)
}

fn remove_incoming(staging: &Dir, name: &Path) -> io::Result<()> {
    match staging.remove_file(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn open_incoming(
    staging: &Dir,
    incoming: &Path,
    partial: Option<(&Path, u64)>,
    size: u64,
) -> Result<(fs::File, u64)> {
    let recover = incoming != Path::new(INCOMING);
    let active = recover.then_some((incoming, MAX_STREAM_BYTES));
    let mut options = nofollow_options();
    options.read(true).write(true);
    for (name, maximum) in active.into_iter().chain(partial) {
        let file = match staging.open_with(name, &options) {
            Ok(file) => file.into_std(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if recover && error.kind() == io::ErrorKind::PermissionDenied => {
                // Publication may have stopped after applying read-only permissions.
                match staging.open_with(name, nofollow_options().read(true)) {
                    Ok(file) => {
                        let file = file.into_std();
                        private_partial_size(&file)?;
                        file.set_permissions(fs::Permissions::from_mode(0o600))?;
                        staging.open_with(name, &options)?.into_std()
                    },
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        staging.remove_file(name)?;
                        continue;
                    },
                    Err(error) => return Err(error).context("Cannot open saved session prefix"),
                }
            },
            Err(error) => return Err(error).context("Cannot open saved session prefix"),
        };
        let saved = private_partial_size(&file)?;
        if saved > 0 && saved <= size && saved <= maximum && (recover || saved < size) {
            // Existing senders require a body after a prefix offer.
            let prefix = saved.min(size - 1);
            if prefix != saved {
                file.set_len(prefix)?;
            }
            if name != incoming {
                staging.rename(name, staging, incoming)?;
            }
            return Ok((file, prefix));
        }
        staging.remove_file(name)?;
    }
    Ok((create_incoming(staging, incoming)?, 0))
}

fn create_incoming(staging: &Dir, incoming: &Path) -> Result<fs::File> {
    Ok(staging
        .open_with(
            incoming,
            nofollow_options().create_new(true).read(true).write(true).mode(0o600),
        )?
        .into_std())
}

fn retire_incoming(staging: &Dir, incoming: &Path, discard_staged: bool) -> Result<()> {
    for entry in staging.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        if discard_staged
            && partial_key(&name, STAGED_PREFIX).is_some()
            && entry.file_type()?.is_file()
        {
            entry.remove_file()?;
            continue;
        }
        let Some(key) = partial_key(&name, INCOMING_PREFIX) else {
            continue;
        };
        let name = Path::new(&name);
        if name != incoming && entry.file_type()?.is_file() {
            if entry.metadata()?.len() == 0 {
                entry.remove_file()?;
                continue;
            }
            let partial = PathBuf::from(format!("{SESSION_PARTIAL_PREFIX}{key}"));
            remove_other_partials(staging, SESSION_PARTIAL_PREFIX, Some(&partial))?;
            staging.rename(name, staging, partial)?;
            sync_directory(staging, Path::new("."))?;
        }
    }
    Ok(())
}

fn retain_incoming(staging: &Dir, incoming: &Path, partial: &Path, maximum: u64) -> Result<()> {
    let file = staging.open_with(incoming, nofollow_options().read(true))?.into_std();
    let size = private_partial_size(&file)?;
    if size == 0 {
        return Ok(remove_incoming(staging, incoming)?);
    }
    if size > maximum {
        bail!("Saved prefix exceeds the retention limit");
    }
    drop(file);
    remove_other_partials(staging, SESSION_PARTIAL_PREFIX, Some(partial))?;
    staging.rename(incoming, staging, partial)?;
    sync_directory(staging, Path::new("."))?;
    Ok(())
}

fn read_header(relative: &Path, input: &mut impl Read) -> Result<(FileMeta, bool)> {
    let mut magic = [0; WHOLE_FILE.len()];
    input.read_exact(&mut magic).context("Cannot read the file header")?;
    if magic != WHOLE_FILE && magic != RESUME {
        bail!("Invalid file header");
    }
    Ok((read_file_fields(relative, input, MAX_FILE_BYTES)?, magic == RESUME))
}

fn read_file_fields(relative: &Path, input: &mut impl Read, maximum: u64) -> Result<FileMeta> {
    let mut fields = [0; FILE_FIELDS_LEN];
    input.read_exact(&mut fields).context("Cannot read the file header")?;
    let Entry::File(file) =
        Entry::from_fields(relative.to_path_buf(), fields, maximum, false, false)?
    else {
        bail!("Expected a regular file declaration");
    };
    Ok(file)
}

fn parse_fields(
    fields: &[u8; FILE_FIELDS_LEN],
    maximum: u64,
    is_link: bool,
) -> Result<(u64, SystemTime, u32)> {
    let (size, fields) = fields.split_first_chunk::<8>().context("Missing size")?;
    let (secs, fields) = fields.split_first_chunk::<8>().context("Missing timestamp seconds")?;
    let (nanos, fields) = fields.split_first_chunk::<4>().context("Missing timestamp nanos")?;
    let (mode, _) = fields.split_first_chunk::<4>().context("Missing permissions")?;
    let size = u64::from_be_bytes(*size);
    let seconds = *secs;
    let nanos = u32::from_be_bytes(*nanos);
    let mode = u32::from_be_bytes(*mode);
    if size > maximum || nanos >= 1_000_000_000 || mode & !0o777 != 0 {
        bail!("Invalid file header");
    }
    let mtime = if is_link && i64::from_be_bytes(seconds) < 0 {
        let seconds = i64::from_be_bytes(seconds).unsigned_abs();
        let delta = if nanos == 0 {
            Duration::from_secs(seconds)
        } else {
            Duration::new(seconds - 1, 1_000_000_000 - nanos)
        };
        UNIX_EPOCH.checked_sub(delta)
    } else {
        UNIX_EPOCH.checked_add(Duration::new(u64::from_be_bytes(seconds), nanos))
    }
    .context("Invalid timestamp")?;
    if is_link && (size == 0 || size > link::MAX_TARGET_BYTES as u64 || mode != 0) {
        bail!("Invalid symbolic link declaration");
    }
    Ok((size, mtime, mode))
}

fn write_payload(
    receiver: &Receiver,
    planned: &FileMeta,
    observed: Option<&FileMeta>,
    resume: bool,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<()> {
    let copy = Copy {
        file: planned,
        basis: None,
        expected: observed.map(Observed::File),
        replace: observed.is_some(),
        #[cfg(target_os = "linux")]
        source_metadata: None,
    };
    receiver.mark_pending(planned.path.ancestors().skip(1).collect())?;
    let changed = receiver.prepare_directories(std::iter::once(copy.file.path.as_path()))?;
    let (stage_name, file, saved) = if resume {
        open_partial(receiver, planned)?
    } else {
        let (name, file) = receiver.create_stage(false)?;
        (name, file, 0)
    };
    let mut keep_partial = saved != 0;
    let result = (|| {
        let mut buffer = vec![0; COPY_BUFFER_SIZE];
        let (mut stage, offset) = if resume {
            let (stage, offset) = negotiate_prefix(file, saved, input, output, &mut buffer, false)?;
            output.write_all(b"SEND\n")?;
            output.write_all(&offset.to_be_bytes())?;
            output.flush()?;
            (stage, offset)
        } else {
            output.write_all(b"SEND\n")?;
            output.flush()?;
            (StagedFile::new(file, true), 0)
        };
        keep_partial = false;
        let remaining = planned.size - offset;
        let count = stage.copy_from(&mut (&mut *input).take(remaining), &mut buffer)?;
        if count != remaining {
            if resume && offset + count > 0 {
                stage.checkpoint(planned.size)?;
                sync_directory(&receiver.staging, Path::new("."))?;
                keep_partial = true;
            }
            bail!("File payload ended early");
        }
        read_end(input)?;
        stage.seal_with_attributes(
            Some(&planned.hash),
            Some(planned.mtime),
            planned.permissions.map(fs::Permissions::from_mode),
            &planned.path,
        )?;
        drop(stage);
        receiver.publish_stage(&stage_name, &planned.path, copy.replace, copy.expected)
    })();

    if result.is_err() && !keep_partial {
        let _ = receiver.staging.remove_file(&stage_name);
    }
    result?;
    receiver.sync_publications(changed)?;
    receiver.finish_pending()
}

fn partial_name(prefix: &str, planned: &FileMeta) -> PathBuf {
    stream_partial_name(prefix, planned, false, false)
}

fn stream_partial_name(prefix: &str, planned: &FileMeta, metadata: bool, sparse: bool) -> PathBuf {
    let mut key = Hasher::new();
    if metadata {
        key.update(&topology::METADATA_VERSION);
    }
    if sparse {
        key.update(&topology::SPARSE_VERSION);
    }
    key.update(&planned.size.to_be_bytes());
    key.update(planned.hash.as_bytes());
    key.update(planned.path.as_os_str().as_encoded_bytes());
    PathBuf::from(format!("{prefix}{}", key.finalize()))
}

fn open_partial(receiver: &Receiver, planned: &FileMeta) -> Result<(PathBuf, fs::File, u64)> {
    let name = partial_name(PARTIAL_PREFIX, planned);
    remove_other_partials(&receiver.staging, PARTIAL_PREFIX, Some(&name))?;

    let mut options = nofollow_options();
    options.read(true).write(true).create(true).mode(0o600);
    let file = receiver
        .staging
        .open_with(&name, &options)
        .context("Cannot open private partial file")?
        .into_std();
    let mut size = private_partial_size(&file)?;
    if size > planned.size {
        file.set_len(0)?;
        size = 0;
    }
    Ok((name, file, size))
}

fn private_partial_size(file: &fs::File) -> Result<u64> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != rustix::process::geteuid().as_raw() {
        bail!("Invalid private partial file");
    }
    Ok(meta.len())
}

fn partial_key<'a>(name: &'a OsStr, prefix: &str) -> Option<&'a str> {
    name.to_str()?
        .strip_prefix(prefix)
        .filter(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn remove_other_partials(staging: &Dir, prefix: &str, keep: Option<&Path>) -> Result<()> {
    let mut removed = false;
    for entry in staging.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        if partial_key(&name, prefix).is_some()
            && Some(Path::new(&name)) != keep
            && entry.file_type()?.is_file()
        {
            entry.remove_file()?;
            removed = true;
        }
    }
    if removed {
        sync_directory(staging, Path::new("."))?;
    }
    Ok(())
}

fn previous_checkpoint(size: u64) -> u64 {
    // At most one interval can follow a completed checkpoint.
    size.saturating_sub(1) / CHECKPOINT_BYTES * CHECKPOINT_BYTES
}

fn hash_segment(
    hasher: &mut Hasher,
    file: &mut fs::File,
    count: u64,
    buffer: &mut [u8],
) -> io::Result<()> {
    let mut segment = file.take(count);
    hasher.hash_reader(&mut segment, buffer)?;
    if segment.limit() != 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

fn negotiate_prefix(
    mut file: fs::File,
    saved: u64,
    input: &mut impl Read,
    output: &mut impl Write,
    buffer: &mut [u8],
    checkpoints: bool,
) -> Result<(StagedFile, u64)> {
    if saved == 0 {
        return Ok((StagedFile::new(file, true), 0));
    }
    file.rewind()?;
    let fallback = if checkpoints {
        previous_checkpoint(saved)
    } else {
        0
    };
    let mut hasher = Hasher::new();
    let earlier = if fallback != 0 {
        hash_segment(&mut hasher, &mut file, fallback, buffer)
            .context("Cannot read saved checkpoint prefix")?;
        Some((fallback, hasher.snapshot()))
    } else {
        None
    };
    let full = match hash_segment(&mut hasher, &mut file, saved - fallback, buffer) {
        Ok(()) => Some((saved, hasher)),
        Err(error)
            if earlier.is_some()
                && error.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) =>
        {
            None
        },
        Err(error) => return Err(error).context("Cannot read saved session prefix"),
    };
    if file.metadata()?.len() != saved {
        bail!("Partial file changed while checking the saved prefix");
    }

    for (offered, hasher) in full.into_iter().chain(earlier) {
        let length = offered.to_be_bytes();
        let digest = hasher.prefix_hash();
        output.write_all(b"OFFER\n")?;
        output.write_all(&length)?;
        output.write_all(digest.as_bytes())?;
        output.flush()?;

        let mut proof = [0; 40];
        input.read_exact(&mut proof).context("Cannot read the sender's prefix proof")?;
        if proof[..8] == length && proof[8..] == *digest.as_bytes() {
            if offered != saved {
                file.set_len(offered)?;
                file.seek(io::SeekFrom::Start(offered))?;
            }
            return Ok((StagedFile::with_hasher(file, Some(hasher)), offered));
        }
    }
    file.set_len(0)?;
    file.rewind()?;
    Ok((StagedFile::new(file, true), 0))
}

fn read_end(input: &mut impl Read) -> Result<()> {
    let mut end = [0; 4];
    input.read_exact(&mut end).context("Cannot read the file end marker")?;
    if end != END || io::copy(&mut input.take(1), &mut io::sink())? != 0 {
        bail!("Invalid end of file transfer");
    }
    Ok(())
}

fn send_offset(
    source: &mut fs::File,
    stamp: &Stamp,
    file: &FileMeta,
    requests: &mut impl Write,
    replies: &mut impl Read,
    buffer: &mut [u8],
) -> Result<u64> {
    let mut verified = 0;
    let mut upper = file.size;
    let mut checkpoint = None;
    for attempts in 0..=2 {
        let mut decision = [0; 5];
        replies.read_exact(&mut decision).context("Cannot read the file decision")?;
        if &decision == b"SEND\n" {
            let mut offset = [0; 8];
            replies.read_exact(&mut offset)?;
            let offset = u64::from_be_bytes(offset);
            if offset != verified {
                bail!("Receiver selected an unverified resume offset");
            }
            return Ok(offset);
        }
        if &decision != b"OFFER" || verified != 0 || attempts == 2 {
            bail!("Unexpected receiver file decision");
        }
        expect_reply(replies, b"\n")?;
        let mut length = [0; 8];
        let mut expected = [0; 32];
        replies.read_exact(&mut length)?;
        replies.read_exact(&mut expected)?;
        let saved = u64::from_be_bytes(length);
        if saved == 0 || saved >= upper {
            bail!("Invalid offered prefix length");
        }
        upper = saved;

        let cached = checkpoint.take().filter(|(size, _)| *size == saved);
        let digest = if let Some((_, digest)) = cached {
            digest
        } else {
            source.rewind()?;
            let mut hasher = Hasher::new();
            let boundary = if attempts == 0 {
                previous_checkpoint(saved)
            } else {
                0
            };
            if boundary != 0 {
                hash_segment(&mut hasher, source, boundary, buffer)
                    .context("Cannot read source checkpoint prefix")?;
                checkpoint = Some((boundary, hasher.prefix_hash()));
            }
            hash_segment(&mut hasher, source, saved - boundary, buffer)
                .context("Cannot read source resume prefix")?;
            hasher.finalize()
        };
        check_source_stamp(source, stamp, &file.path)?;
        if digest.as_bytes() == expected {
            verified = saved;
        }
        requests.write_all(&length)?;
        requests.write_all(digest.as_bytes())?;
        requests.flush()?;
    }
    bail!("Missing receiver file decision")
}

fn check_source_stamp(source: &fs::File, stamp: &Stamp, path: &Path) -> Result<()> {
    if Stamp::from_metadata(&source.metadata()?)? != *stamp {
        bail!("Source changed while sending {}", path.display());
    }
    Ok(())
}

fn session_fields(
    path: &Path,
    size: u64,
    mtime: SystemTime,
    mode: u32,
    content: &[u8],
    is_link: bool,
) -> Result<[u8; FILE_FIELDS_LEN]> {
    let len = path.as_os_str().as_bytes().len();
    if !(1..=MAX_PATH_BYTES).contains(&len) || size > MAX_STREAM_BYTES {
        bail!("File exceeds receiver limits: {}", path.display());
    }
    let (seconds, nanos) = match mtime.duration_since(UNIX_EPOCH) {
        Ok(timestamp) => {
            if is_link {
                i64::try_from(timestamp.as_secs())
                    .context("Unsupported symbolic link timestamp")?;
            }
            (timestamp.as_secs().to_be_bytes(), timestamp.subsec_nanos())
        },
        Err(error) if is_link => {
            let before = i128::try_from(error.duration().as_nanos())?;
            let seconds = i64::try_from((-before).div_euclid(1_000_000_000))?;
            (seconds.to_be_bytes(), (-before).rem_euclid(1_000_000_000) as u32)
        },
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Unsupported timestamp for {}", path.display()));
        },
    };
    let mut fields = [0; FILE_FIELDS_LEN];
    fields[..8].copy_from_slice(&size.to_be_bytes());
    fields[8..16].copy_from_slice(&seconds);
    fields[16..20].copy_from_slice(&nanos.to_be_bytes());
    fields[20..24].copy_from_slice(&mode.to_be_bytes());
    fields[CONTENT_OFFSET..CONTENT_OFFSET + content.len()].copy_from_slice(content);
    Ok(fields)
}

fn check_source(metadata: &fs::Metadata, file: &FileMeta) -> Result<()> {
    if metadata.len() != file.size
        || metadata.modified()? != file.mtime
        || Some(metadata.mode() & 0o777) != file.permissions.map(|mode| mode & 0o777)
    {
        bail!("Source changed since scanning: {}", file.path.display());
    }
    Ok(())
}

fn expect_reply<const N: usize>(input: &mut impl Read, expected: &[u8; N]) -> Result<()> {
    let mut observed = [0; N];
    input.read_exact(&mut observed).context("Cannot read the receiver receipt")?;
    if &observed != expected {
        bail!("Unexpected receiver receipt");
    }
    Ok(())
}
