//! Apply a local synchronization plan within an open destination directory.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use ahash::HashMap;
use anyhow::{anyhow, bail, Context, Result};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, DirBuilder, OpenOptions};
use rayon::prelude::*;

use crate::core::{
    scan_quick_with_dir, scan_with_dir, DiffResult, FileMeta, ScanResult, SyncOptions,
};
use crate::io::{
    cleanup_staging, generate_temp_path, is_reserved, StagedFile, COPY_BUFFER_SIZE, JAN_TEMP_DIR,
};
#[cfg(unix)]
use crate::links::{Contents, Desired, Destination, Link, LinkChange, Stamp};

#[cfg(all(unix, feature = "blake3"))]
#[doc(hidden)]
pub mod stream;

#[cfg(target_os = "linux")]
mod directory_access;

#[cfg(unix)]
mod hardlinks;

const LOCK_NAME: &str = "write.lock";
const PENDING: &str = "pending";
#[cfg(target_os = "linux")]
const LARGE_FILE_CLONE_MIN_SIZE: u64 = 32 * 1024 * 1024;

/// Payload work performed while applying the plan.
#[derive(Debug, Default)]
pub struct ApplyStats {
    /// Bytes streamed from the source during apply.
    pub copied_bytes: u64,
    /// Bytes published from a verified destination copy-on-write clone.
    pub reused_bytes: u64,
    /// Bytes published from a verified copy-on-write clone of the source.
    pub cloned_bytes: u64,
    /// Destination entries removed after publication.
    pub deleted_files: u64,
    /// Removal candidates kept because a source entry still exists.
    pub protected_files: u64,
    /// Selected paths split or joined to preserve hard-link groups.
    pub hard_link_repairs: usize,
}

#[derive(Clone, Copy)]
enum Observed<'a> {
    File(&'a FileMeta),
    #[cfg(unix)]
    Stamp(&'a Stamp),
    #[cfg(unix)]
    HardLink(&'a FileMeta, &'a crate::disk_plan::hardlinks::CopyStamps),
    #[cfg(target_os = "linux")]
    FileMetadata(&'a FileMeta, &'a crate::paired::FileWitness),
    #[cfg(unix)]
    Destination(&'a Destination),
}

impl Observed<'_> {
    fn check(self, parent: &Dir, name: &OsStr, metadata: &cap_std::fs::Metadata) -> Result<()> {
        #[cfg(not(unix))]
        let _ = (parent, name);

        match self {
            Self::File(file) => check_observed(metadata, file),
            #[cfg(unix)]
            Self::Stamp(stamp) => stamp.check(metadata),
            #[cfg(target_os = "linux")]
            Self::FileMetadata(file, witness) => {
                let current = Stamp::read(metadata)?;
                if current != witness.stamp {
                    let mut buffer = vec![
                        0;
                        current.size.clamp(1, crate::hash::HASH_BUFFER_SIZE as u64)
                            as usize
                    ];
                    let (opened, observed) = hardlinks::verified_destination(
                        parent,
                        Path::new(name),
                        &witness.stamp,
                        &file.hash,
                        &mut buffer,
                    )?;
                    crate::file_metadata::Attributes::default().verify(
                        &opened,
                        &observed,
                        &witness.attributes,
                    )?;
                    observed.check(&parent.symlink_metadata(name)?)?;
                }
                Ok(())
            },
            #[cfg(unix)]
            Self::HardLink(..) => bail!("Missing verified hard link precondition"),
            #[cfg(unix)]
            Self::Destination(observed) => {
                let current = Stamp::read(metadata)?;
                if current == observed.stamp {
                    return Ok(());
                }
                match &observed.contents {
                    Some(Contents::File(hash)) => {
                        let capacity = current.size.clamp(1, crate::hash::HASH_BUFFER_SIZE as u64);
                        let mut buffer = vec![0; capacity as usize];
                        let (_, current) = hardlinks::verified_destination(
                            parent,
                            Path::new(name),
                            &observed.stamp,
                            hash,
                            &mut buffer,
                        )?;
                        current.check(&parent.symlink_metadata(name)?)
                    },
                    Some(Contents::Link(target)) => {
                        anyhow::ensure!(
                            current.matches_except_ctime(&observed.stamp),
                            "Destination changed since it was scanned"
                        );
                        let link = Link::read_after_stat(parent, name, current)?;
                        anyhow::ensure!(
                            link.target.as_os_str() == target.as_os_str(),
                            "Destination symbolic link target changed at {name:?}"
                        );
                        Ok(())
                    },
                    None => bail!("Destination changed since it was scanned"),
                }
            },
        }
    }
}

#[cfg(target_os = "linux")]
struct SourceMetadata<'a> {
    stamp: &'a Stamp,
    attributes: Option<&'a crate::hash::ContentHash>,
}

#[cfg(target_os = "linux")]
impl<'a> From<&'a crate::paired::FileWitness> for SourceMetadata<'a> {
    fn from(witness: &'a crate::paired::FileWitness) -> Self {
        Self {
            stamp: &witness.stamp,
            attributes: Some(&witness.attributes),
        }
    }
}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct BatchMetadata<'a> {
    pub(crate) hard_links: Option<&'a HashMap<PathBuf, crate::disk_plan::hardlinks::CopyStamps>>,
    #[cfg(target_os = "linux")]
    pub(crate) files: Option<&'a [HashMap<PathBuf, crate::paired::FileWitness>; 2]>,
}

#[cfg(unix)]
impl BatchMetadata<'_> {
    #[cfg(target_os = "linux")]
    fn witness(&self, side: usize, path: &Path) -> Option<&crate::paired::FileWitness> {
        self.files.and_then(|files| files.get(side)).and_then(|files| files.get(path))
    }

    fn destination<'a>(&'a self, file: &'a FileMeta) -> Observed<'a> {
        #[cfg(target_os = "linux")]
        if let Some(witness) = self.witness(1, &file.path) {
            return Observed::FileMetadata(file, witness);
        }
        Observed::File(file)
    }
}

struct Copy<'a> {
    file: &'a FileMeta,
    basis: Option<&'a FileMeta>,
    expected: Option<Observed<'a>>,
    replace: bool,
    #[cfg(target_os = "linux")]
    source_metadata: Option<SourceMetadata<'a>>,
}

enum Removal {
    Deleted,
    Missing,
    SourcePresent,
}

/// A local destination with an exclusive advisory lock for Janice writers.
pub struct Receiver {
    root: PathBuf,
    directory: Dir,
    staging: Dir,
    _lock: File,
    #[cfg(target_os = "linux")]
    directory_access: directory_access::DirectoryAccess,
    #[cfg(target_os = "linux")]
    file_metadata: bool,
}

impl Receiver {
    /// Open a destination and acquire its write lock without waiting.
    pub fn open(root: &Path) -> Result<Self> {
        Self::open_for_plan(root, false)
    }

    pub(crate) fn open_for_plan(root: &Path, directory_permissions: bool) -> Result<Self> {
        let (root, directory) = Self::resolve_root(root)?;
        #[cfg(target_os = "linux")]
        if directory_permissions {
            crate::disk_plan::directory_permissions::check_staging_access(
                &directory,
                JAN_TEMP_DIR,
            )?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = directory_permissions;
        let staging = Self::open_staging(&directory)?;
        Self::lock(root, directory, staging)
    }

    #[cfg(all(unix, feature = "blake3"))]
    fn open_directories(root: &Path) -> Result<(PathBuf, Dir, Dir)> {
        let (root, directory) = Self::resolve_root(root)?;
        let staging = Self::open_staging(&directory)?;
        Ok((root, directory, staging))
    }

    fn resolve_root(root: &Path) -> Result<(PathBuf, Dir)> {
        let root = root
            .canonicalize()
            .with_context(|| format!("Cannot resolve {}", root.display()))?;
        let directory = Dir::open_ambient_dir(&root, ambient_authority())
            .with_context(|| format!("Cannot open {}", root.display()))?;
        Ok((root, directory))
    }

    fn open_staging(directory: &Dir) -> Result<Dir> {
        let builder = DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use cap_std::fs::DirBuilderExt;

            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        match directory.create_dir_with(JAN_TEMP_DIR, &builder) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(err).context("Cannot create the staging directory"),
        }

        let staging = directory
            .open_dir_nofollow(JAN_TEMP_DIR)
            .context("Cannot open the staging directory")?;
        #[cfg(unix)]
        {
            use cap_std::fs::{MetadataExt, Permissions, PermissionsExt};

            let metadata = staging.dir_metadata()?;
            let mode = metadata.mode();
            if metadata.uid() != rustix::process::geteuid().as_raw() || mode & 0o022 != 0 {
                bail!("The staging directory must be owned by this user and writable only by its owner");
            }
            if mode & 0o077 != 0 {
                staging
                    .open(".")?
                    .set_permissions(Permissions::from_mode(mode & 0o700))
                    .context("Cannot restrict staging directory permissions")?;
            }
        }

        Ok(staging)
    }

    fn lock(root: PathBuf, directory: Dir, staging: Dir) -> Result<Self> {
        let lock = open_lock(&staging, LOCK_NAME)?;
        if !fs4::fs_std::FileExt::try_lock_exclusive(&lock)? {
            bail!("Another Janice process is using {}", root.display());
        }

        let receiver = Self {
            root,
            directory,
            staging,
            _lock: lock,
            #[cfg(target_os = "linux")]
            directory_access: directory_access::DirectoryAccess::default(),
            #[cfg(target_os = "linux")]
            file_metadata: false,
        };
        #[cfg(target_os = "linux")]
        receiver
            .directory_access
            .restore(&receiver.directory, &receiver.staging)
            .context("Cannot restore destination directory access")?;
        receiver.recover().context("Cannot recover the destination")?;
        Ok(receiver)
    }

    #[cfg(unix)]
    pub(crate) fn directory(&self) -> &Dir {
        &self.directory
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn enable_directory_access(&mut self, enabled: bool) {
        self.directory_access.enabled = enabled;
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn enable_file_metadata(&mut self, enabled: bool) {
        self.file_metadata = enabled;
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn finish_directory_access(&mut self) -> Result<()> {
        if self.directory_access.enabled {
            self.directory_access.restore(&self.directory, &self.staging)?;
            self.directory_access.enabled = false;
        }
        Ok(())
    }

    #[cfg(all(unix, feature = "blake3"))]
    fn with_directory_access<T>(
        &mut self,
        enabled: bool,
        action: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        #[cfg(not(target_os = "linux"))]
        let _ = enabled;
        #[cfg(target_os = "linux")]
        self.enable_directory_access(enabled);
        let result = action(self);
        #[cfg(target_os = "linux")]
        if let Err(restore) = self.finish_directory_access() {
            return match result {
                Ok(_) => Err(restore.context("Cannot restore destination directory access")),
                Err(error) => Err(error
                    .context(format!("Cannot restore destination directory access ({restore:#})"))),
            };
        }
        result
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn grant_directory_write(&self, parent: &Dir, leaf: &Path) -> Result<()> {
        if self.directory_access.enabled {
            let path = leaf.parent().context("Missing parent for a destination entry")?;
            self.directory_access.write_access(parent, path, &self.staging)?;
        }
        Ok(())
    }

    /// Scan the destination while retaining the write lock.
    pub fn scan(&self, excludes: &[String]) -> Result<ScanResult> {
        scan_with_dir(&self.root, &self.directory, excludes)
    }

    /// Compare the trees by content and metadata while retaining the write lock.
    #[doc(hidden)]
    pub fn scan_pair(
        &self,
        source: &Path,
        excludes: &[String],
    ) -> Result<crate::paired::PairedScan> {
        crate::paired::scan_with_dest(source, &self.root, &self.directory, excludes)
    }

    /// Scan only paths that fail the opt-in metadata comparison.
    pub fn scan_quick(
        &self,
        source: &Path,
        excludes: &[String],
    ) -> Result<(ScanResult, ScanResult)> {
        scan_quick_with_dir(source, &self.root, &self.directory, excludes)
    }

    /// Apply a plan against the destination scan and report payload copies and reuse.
    pub fn apply(
        &mut self,
        source_root: &Path,
        observed: &ScanResult,
        diff: &DiffResult,
        options: &SyncOptions,
    ) -> Result<ApplyStats> {
        if observed.root != self.root {
            bail!("The destination scan belongs to a different root");
        }
        self.apply_diff(source_root, Some(observed), diff, options)
    }

    pub(crate) fn apply_diff(
        &mut self,
        source_root: &Path,
        observed: Option<&ScanResult>,
        diff: &DiffResult,
        options: &SyncOptions,
    ) -> Result<ApplyStats> {
        let source_root = source_root.canonicalize()?;
        check_roots(&source_root, &self.root)?;
        let source = Dir::open_ambient_dir(&source_root, ambient_authority())?;
        self.apply_opened(&source, observed.map(|scan| scan.files.as_slice()), diff, options)
    }

    pub(crate) fn apply_opened(
        &mut self,
        source: &Dir,
        observed: Option<&[FileMeta]>,
        diff: &DiffResult,
        options: &SyncOptions,
    ) -> Result<ApplyStats> {
        self.apply_batch(
            source,
            observed,
            diff,
            #[cfg(unix)]
            &[],
            #[cfg(unix)]
            BatchMetadata::default(),
            options,
        )
    }

    pub(crate) fn apply_batch(
        &mut self,
        source: &Dir,
        observed: Option<&[FileMeta]>,
        diff: &DiffResult,
        #[cfg(unix)] link_changes: &[LinkChange],
        #[cfg(unix)] metadata: BatchMetadata<'_>,
        options: &SyncOptions,
    ) -> Result<ApplyStats> {
        let observed_by_path: HashMap<_, _> = observed
            .into_iter()
            .filter(|_| !diff.modified.is_empty())
            .flatten()
            .map(|file| (file.path.as_path(), file))
            .collect();

        let mut copies = Vec::new();
        copies.extend(diff.added.iter().map(|file| Copy {
            file,
            basis: None,
            expected: None,
            replace: false,
            #[cfg(target_os = "linux")]
            source_metadata: metadata.witness(0, &file.path).map(SourceMetadata::from),
        }));

        for file in &diff.modified {
            let expected = observed_by_path.get(file.path.as_path()).copied();
            if observed.is_some() && expected.is_none() {
                bail!("Missing destination precondition for {}", file.path.display());
            }
            copies.push(Copy {
                file,
                basis: expected.filter(|old| old.hash == file.hash),
                expected: expected.map(|old| {
                    #[cfg(target_os = "linux")]
                    if metadata.witness(1, &old.path).is_some() {
                        return metadata.destination(old);
                    }
                    #[cfg(unix)]
                    if let Some(stamps) =
                        metadata.hard_links.and_then(|links| links.get(&file.path))
                    {
                        return Observed::HardLink(old, stamps);
                    }
                    #[cfg(unix)]
                    return metadata.destination(old);
                    #[cfg(not(unix))]
                    Observed::File(old)
                }),
                replace: true,
                #[cfg(target_os = "linux")]
                source_metadata: metadata.witness(0, &file.path).map(SourceMetadata::from),
            });
        }

        copies.extend(diff.renamed.iter().map(|(basis, file)| Copy {
            file,
            basis: Some(basis),
            expected: None,
            replace: false,
            #[cfg(target_os = "linux")]
            source_metadata: metadata.witness(0, &file.path).map(SourceMetadata::from),
        }));
        let mut stats = ApplyStats::default();
        let mut removals = Vec::new();
        #[cfg(unix)]
        let mut links = Vec::new();

        if options.delete_removed {
            for file in diff.removed.iter().chain(diff.renamed.iter().map(|(old, _)| old)) {
                let path = file.path.as_path();
                validate_path(path)?;
                if source_has_path(source, path)? {
                    stats.protected_files += 1;
                } else {
                    #[cfg(unix)]
                    let observed = metadata.destination(file);
                    #[cfg(not(unix))]
                    let observed = Observed::File(file);
                    removals.push((path, observed));
                }
            }
        }
        #[cfg(unix)]
        for change in link_changes {
            let path = change.path.as_path();
            validate_path(path)?;
            let expected = change.observed.as_ref().map(Observed::Destination);
            match &change.desired {
                Some(Desired::File(record)) => copies.push(Copy {
                    file: &record.file,
                    basis: None,
                    expected,
                    replace: expected.is_some(),
                    #[cfg(target_os = "linux")]
                    source_metadata: record.witness.as_ref().map(SourceMetadata::from),
                }),
                Some(Desired::Link(link)) => links.push((path, link, expected)),
                None if options.delete_removed => {
                    let expected = expected.context("Missing symbolic link precondition")?;
                    if source_has_path(source, path)? {
                        stats.protected_files += 1;
                    } else {
                        removals.push((path, expected));
                    }
                },
                None => (),
            }
        }

        let paths = copies.iter().map(|copy| copy.file.path.as_path());
        #[cfg(unix)]
        let paths = paths.chain(links.iter().map(|(path, _, _)| *path));
        let paths: Vec<_> = paths.collect();
        for path in &paths {
            validate_path(path)?;
        }
        if paths.is_empty() && removals.is_empty() {
            return Ok(stats);
        }

        if self.staging.try_exists(PENDING)? {
            self.recover()?;
        }
        let mut pending: HashSet<_> =
            paths.iter().flat_map(|path| path.ancestors().skip(1)).collect();
        pending.extend(removals.iter().filter_map(|(path, _)| path.parent()));
        self.mark_pending(pending)?;

        let changed_dirs = self.prepare_directories(paths.iter().copied())?;
        let publish = Mutex::new(());
        let payload = copies
            .par_iter()
            .map_init(
                || vec![0u8; COPY_BUFFER_SIZE],
                |buffer, copy| {
                    self.copy(source, copy, options, &publish, buffer, || Ok(()))
                        .with_context(|| format!("Cannot publish {:?}", copy.file.path))
                },
            )
            .try_reduce(ApplyStats::default, |total, stats| {
                Ok(ApplyStats {
                    copied_bytes: total.copied_bytes + stats.copied_bytes,
                    reused_bytes: total.reused_bytes + stats.reused_bytes,
                    cloned_bytes: total.cloned_bytes + stats.cloned_bytes,
                    ..ApplyStats::default()
                })
            })?;

        stats.copied_bytes = payload.copied_bytes;
        stats.reused_bytes = payload.reused_bytes;
        stats.cloned_bytes = payload.cloned_bytes;

        #[cfg(unix)]
        for (path, link, expected) in links {
            self.copy_link(source, path, link, expected, options)
                .with_context(|| format!("Cannot publish symbolic link {path:?}"))?;
        }
        if !paths.is_empty() {
            self.sync_publications(changed_dirs)?;
        }

        if !removals.is_empty() {
            let mut written = HashSet::new();

            for (path, expected) in removals {
                match self
                    .remove(source, path, expected)
                    .with_context(|| format!("Cannot delete {path:?}"))?
                {
                    Removal::Deleted => {
                        written.insert(path.parent().unwrap_or_else(|| Path::new("")));
                        stats.deleted_files += 1;
                    },
                    Removal::SourcePresent => stats.protected_files += 1,
                    Removal::Missing => (),
                }
            }

            self.sync_directories(written)?;
        }

        self.finish_pending()?;
        Ok(stats)
    }

    fn copy(
        &self,
        source: &Dir,
        copy: &Copy<'_>,
        options: &SyncOptions,
        publish: &Mutex<()>,
        buffer: &mut Vec<u8>,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<ApplyStats> {
        let planned = copy.file;
        #[cfg(unix)]
        let source_root = source;
        let (mut source, metadata) = open_regular(source, &planned.path)?;
        if metadata.len() != planned.size || metadata.modified()? != planned.mtime {
            bail!("Source changed since it was scanned");
        }

        #[cfg(target_os = "linux")]
        let source_metadata = if self.file_metadata {
            let witness = copy
                .source_metadata
                .as_ref()
                .context("Missing source file metadata observation")?;
            anyhow::ensure!(
                rustix::process::geteuid().as_raw() == 0 || witness.stamp.mode & 0o400 != 0,
                "Preserved file permissions must retain owner read access at {:?}",
                planned.path
            );
            anyhow::ensure!(
                Stamp::from_metadata(&metadata)? == *witness.stamp,
                "Source file attributes changed at {:?}",
                planned.path
            );
            Some(witness)
        } else {
            None
        };
        crate::hash::prepare_buffer(buffer, planned.size);
        #[cfg(target_os = "linux")]
        let try_source_clone = planned.size >= LARGE_FILE_CLONE_MIN_SIZE;
        #[cfg(not(target_os = "linux"))]
        let try_source_clone = false;
        let (stage_name, stage) = self
            .create_stage(copy.basis.is_some() || options.verify_after_copy || try_source_clone)?;
        #[cfg(target_os = "linux")]
        let mut stage = stage;

        let result = (|| {
            #[cfg(target_os = "linux")]
            let reused = match copy.basis {
                Some(basis) => self.try_reuse(&mut stage, basis, planned, buffer)?,
                None => false,
            };
            #[cfg(not(target_os = "linux"))]
            let reused = false;

            #[cfg(target_os = "linux")]
            let cloned = !reused
                && try_source_clone
                && Self::clone_verified(&mut stage, &source, planned, buffer)?;
            #[cfg(not(target_os = "linux"))]
            let cloned = false;

            let verified = reused || cloned;
            let mut staged = StagedFile::new(stage, !verified && !options.verify_after_copy);
            let stats = if reused {
                ApplyStats {
                    reused_bytes: planned.size,
                    ..ApplyStats::default()
                }
            } else if cloned {
                ApplyStats {
                    cloned_bytes: planned.size,
                    ..ApplyStats::default()
                }
            } else {
                ApplyStats {
                    copied_bytes: staged.copy_file(&mut source, &metadata, buffer)?,
                    ..ApplyStats::default()
                }
            };
            let current = source.metadata()?;
            if current.len() != planned.size || current.modified()? != planned.mtime {
                bail!("Source changed while it was being copied");
            }
            #[cfg(unix)]
            if let Some(Observed::HardLink(_, stamps)) = copy.expected {
                anyhow::ensure!(
                    Stamp::from_metadata(&current)? == stamps.source,
                    "Source hard link changed while it was being copied"
                );
            }
            if options.verify_after_copy && !verified {
                staged.verify_readback(&planned.hash, &planned.path, buffer)?;
            }
            staged.seal_with_metadata(
                Some(&planned.hash),
                Some(&current),
                options.preserve_timestamps,
                &planned.path,
                #[cfg(target_os = "linux")]
                source_metadata.map(|witness| {
                    |stage: &File| {
                        crate::file_metadata::Attributes::default()
                            .install(&source, stage, witness.stamp, witness.attributes)
                            .map_err(io::Error::other)
                    }
                }),
                #[cfg(not(target_os = "linux"))]
                None::<fn(&File) -> io::Result<()>>,
            )?;
            drop(staged);

            let _publishing =
                publish.lock().map_err(|_| anyhow!("Cannot acquire publication lock"))?;
            before_publish()?;
            #[cfg(target_os = "linux")]
            if let Some(witness) = source_metadata {
                hardlinks::check_path(source_root, &planned.path, witness.stamp)?;
            }
            let expected = copy.expected;
            #[cfg(unix)]
            let checked = if let Some(Observed::HardLink(old, stamps)) = expected {
                let (_, stamp) = hardlinks::verified_destination(
                    &self.directory,
                    &planned.path,
                    &stamps.dest,
                    &old.hash,
                    buffer,
                )?;
                hardlinks::check_path(source_root, &planned.path, &stamps.source)?;
                Some(stamp)
            } else {
                None
            };
            #[cfg(unix)]
            let expected = checked.as_ref().map(Observed::Stamp).or(expected);
            self.publish_stage(&stage_name, &planned.path, copy.replace, expected)?;
            Ok(stats)
        })();

        if result.is_err() {
            let _ = self.staging.remove_file(&stage_name);
        }
        result
    }

    #[cfg(unix)]
    fn copy_link(
        &self,
        source: &Dir,
        path: &Path,
        link: &Link,
        expected: Option<Observed<'_>>,
        options: &SyncOptions,
    ) -> Result<()> {
        self.publish_link(
            path,
            &link.target,
            options.preserve_timestamps.then_some(link.stamp.mtime),
            expected,
            options.verify_after_copy,
            || {
                let current = Link::read(source, path)?;
                anyhow::ensure!(
                    current.stamp == link.stamp
                        && current.target.as_os_str() == link.target.as_os_str(),
                    "Source symbolic link changed since it was scanned"
                );
                Ok(())
            },
        )
    }

    #[cfg(unix)]
    fn publish_link(
        &self,
        path: &Path,
        target: &Path,
        mtime: Option<std::time::SystemTime>,
        expected: Option<Observed<'_>>,
        verify: bool,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let stage_name = generate_temp_path(Path::new(""));
        self.staging.symlink_contents(target, &stage_name)?;
        let result = (|| {
            if let Some(mtime) = mtime {
                use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, UTIME_OMIT};

                let nanoseconds = match mtime.duration_since(std::time::UNIX_EPOCH) {
                    Ok(after) => i128::try_from(after.as_nanos())?,
                    Err(before) => -i128::try_from(before.duration().as_nanos())?,
                };
                let timestamps = Timestamps {
                    last_access: Timespec { tv_sec: 0, tv_nsec: UTIME_OMIT },
                    last_modification: Timespec {
                        tv_sec: nanoseconds.div_euclid(1_000_000_000).try_into()?,
                        tv_nsec: nanoseconds.rem_euclid(1_000_000_000).try_into()?,
                    },
                };
                utimensat(&self.staging, &stage_name, &timestamps, AtFlags::SYMLINK_NOFOLLOW)?;
            }
            if verify {
                let staged = Link::read(&self.staging, &stage_name)?;
                anyhow::ensure!(
                    staged.target.as_os_str() == target.as_os_str()
                        && mtime.is_none_or(|mtime| staged.stamp.mtime == mtime),
                    "Staged symbolic link verification failed"
                );
            }
            before_publish()?;
            if expected.is_some() {
                self.publish_stage(&stage_name, path, true, expected)?;
            } else {
                self.publish_new_stage(&stage_name, path)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.staging.remove_file(&stage_name);
        }
        result
    }

    #[cfg(unix)]
    fn publish_new_stage(&self, stage: &Path, path: &Path) -> Result<()> {
        let (parent, name) = open_parent(&self.directory, path)?;
        let parent = parent.as_ref().unwrap_or(&self.directory);
        #[cfg(target_os = "linux")]
        self.grant_directory_write(parent, path)?;
        rustix::fs::linkat(&self.staging, stage, parent, name, rustix::fs::AtFlags::empty())?;
        self.staging.remove_file(stage)?;
        Ok(())
    }

    fn publish_stage(
        &self,
        stage_name: &Path,
        path: &Path,
        replace: bool,
        expected: Option<Observed<'_>>,
    ) -> Result<()> {
        let (parent, name) = open_parent(&self.directory, path)?;
        let parent = parent.as_ref().unwrap_or(&self.directory);
        match parent.symlink_metadata(name) {
            Ok(metadata) if replace && (expected.is_some() || metadata.is_file()) => {
                if let Some(expected) = expected {
                    expected.check(parent, name, &metadata)?;
                }
                #[cfg(target_os = "linux")]
                if self.file_metadata
                    && metadata.is_file()
                    && self.staging.symlink_metadata(stage_name)?.is_file()
                {
                    let (live, observed) = open_regular(parent, Path::new(name))?;
                    let (stage, _) = open_regular(&self.staging, stage_name)?;
                    let stamp = Stamp::read(&metadata)?;
                    anyhow::ensure!(
                        Stamp::from_metadata(&observed)? == stamp,
                        "Destination changed before file metadata publication"
                    );
                    crate::file_metadata::Attributes::default().protect_unmanaged(&live, &stage)?;
                    stamp.check(&parent.symlink_metadata(name)?)?;
                }
            },
            Ok(_) => bail!("A destination entry already occupies this path"),
            Err(error) if error.kind() == io::ErrorKind::NotFound && !replace => (),
            Err(error) => return Err(error.into()),
        }
        #[cfg(target_os = "linux")]
        self.grant_directory_write(parent, path)?;
        self.staging.rename(stage_name, parent, name)?;
        Ok(())
    }

    fn sync_publications(&self, changed_dirs: HashSet<&Path>) -> Result<()> {
        self.sync_directories(changed_dirs)?;
        sync_directory(&self.staging, Path::new(".")).context("Cannot sync the staging directory")
    }

    pub(crate) fn finish_pending(&self) -> Result<()> {
        self.staging.remove_file(PENDING)?;
        sync_directory(&self.staging, Path::new(".")).context("Cannot sync the staging directory")
    }

    #[cfg(target_os = "linux")]
    fn try_reuse(
        &self,
        stage: &mut File,
        basis: &FileMeta,
        expected: &FileMeta,
        buffer: &mut [u8],
    ) -> Result<bool> {
        let (file, metadata) = match open_regular(&self.directory, &basis.path) {
            Ok(basis) => basis,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) =>
            {
                return Ok(false);
            },
            Err(error) => return Err(error.into()),
        };
        if metadata.len() != expected.size || metadata.modified()? != basis.mtime {
            return Ok(false);
        }

        Self::clone_verified(stage, &file, expected, buffer)
    }

    #[cfg(target_os = "linux")]
    fn clone_verified(
        stage: &mut File,
        file: &File,
        expected: &FileMeta,
        buffer: &mut [u8],
    ) -> Result<bool> {
        use std::io::Seek;

        use rustix::io::Errno;

        match rustix::fs::ioctl_ficlone(&*stage, file) {
            Ok(()) => (),
            Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::INVAL | Errno::NOTTY | Errno::NOSYS) => {
                return Ok(false);
            },
            Err(error) => return Err(io::Error::from(error).into()),
        }

        if stage.metadata()?.len() == expected.size {
            let mut hasher = crate::hash::Hasher::new();
            hasher.hash_reader(&mut *stage, buffer)?;
            if hasher.finalize() == expected.hash {
                return Ok(true);
            }
        }

        stage.set_len(0)?;
        stage.rewind()?;
        Ok(false)
    }

    fn remove(&self, source: &Dir, path: &Path, expected: Observed<'_>) -> Result<Removal> {
        if source_has_path(source, path)? {
            return Ok(Removal::SourcePresent);
        }
        let (parent, name) = match open_parent(&self.directory, path) {
            Ok(parent) => parent,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Removal::Missing),
            Err(error) => return Err(error.into()),
        };
        let parent = parent.as_ref().unwrap_or(&self.directory);
        let metadata = match parent.symlink_metadata(name) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Removal::Missing),
            Err(error) => return Err(error.into()),
        };
        expected.check(parent, name, &metadata)?;
        #[cfg(target_os = "linux")]
        self.grant_directory_write(parent, path)?;
        parent.remove_file(name)?;
        Ok(Removal::Deleted)
    }

    fn prepare_directories<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a Path>,
    ) -> Result<HashSet<&'a Path>> {
        let mut changed: HashSet<_> = paths.into_iter().filter_map(Path::parent).collect();
        let ancestors: HashSet<_> = changed.iter().flat_map(|path| path.ancestors()).collect();
        let mut ancestors: Vec<_> = ancestors.into_iter().collect();
        ancestors.sort_unstable_by_key(|path| path.components().count());

        for path in ancestors.into_iter().filter(|path| !path.as_os_str().is_empty()) {
            let (parent, name) = open_parent(&self.directory, path)?;
            let parent = parent.as_ref().unwrap_or(&self.directory);
            #[cfg(target_os = "linux")]
            if self.directory_access.enabled {
                match parent.open_dir_nofollow(name) {
                    Ok(_) => continue,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        use cap_std::fs::DirBuilderExt;

                        crate::disk_plan::directory_permissions::check_inheritance(parent, 0o5)?;
                        self.grant_directory_write(parent, path)?;
                        let mut builder = DirBuilder::new();
                        builder.mode(0o700);
                        parent.create_dir_with(name, &builder).with_context(|| {
                            format!("Cannot create the destination directory {}", path.display())
                        })?;
                        if let Some(parent) = path.parent() {
                            changed.insert(parent);
                        }
                        continue;
                    },
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Cannot open the destination directory {}", path.display())
                        })
                    },
                }
            }
            match parent.create_dir(name) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        changed.insert(parent);
                    }
                },
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    parent.open_dir_nofollow(name).with_context(|| {
                        format!("Cannot open the destination directory {}", path.display())
                    })?;
                },
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Cannot create destination directory {}", path.display())
                    })
                },
            }
        }
        Ok(changed)
    }

    pub(crate) fn sync_directories(&self, paths: HashSet<&Path>) -> Result<()> {
        let mut paths: Vec<_> = paths.into_iter().collect();
        paths.sort_unstable_by_key(|path| Reverse(path.components().count()));
        for path in paths {
            let directory = if path.as_os_str().is_empty() {
                Path::new(".")
            } else {
                path
            };
            sync_directory(&self.directory, directory).with_context(|| {
                format!("Cannot sync directory {}", self.root.join(path).display())
            })?;
        }
        Ok(())
    }

    fn create_stage(&self, readable: bool) -> io::Result<(PathBuf, File)> {
        let name = generate_temp_path(Path::new(""));
        let mut options = OpenOptions::new();
        options.read(readable).write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;

            options.mode(0o600);
        }
        let file = self.staging.open_with(&name, &options)?.into_std();
        Ok((name, file))
    }

    pub(crate) fn mark_pending(&self, directories: HashSet<&Path>) -> Result<()> {
        let mut directories: Vec<_> = directories.into_iter().collect();
        directories.sort_unstable();
        let (name, file) = self.create_stage(false)?;
        crate::recovery::write(&file, &directories)?;
        file.sync_all()?;
        drop(file);
        self.staging.rename(&name, &self.staging, PENDING)?;
        sync_directory(&self.staging, Path::new("."))
            .context("Cannot sync the staging directory")?;
        sync_directory(&self.directory, Path::new("."))
            .context("Cannot sync the destination root")?;
        Ok(())
    }

    fn recover(&self) -> Result<()> {
        let pending = match open_regular(&self.staging, Path::new(PENDING)) {
            Ok((file, _)) => Some(crate::recovery::read(file)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        cleanup_staging(&self.staging)?;

        if let Some(mut pending) = pending {
            pending.sort_unstable_by_key(|path| Reverse(path.components().count()));
            for directory in pending {
                match sync_directory(&self.directory, &directory) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Cannot sync recovered directory {directory:?}")
                        })
                    },
                }
            }
            self.finish_pending()?;
        }
        Ok(())
    }
}

/// Reject nested roots so a mirror cannot enumerate or modify its own output.
pub fn check_roots(source: &Path, dest: &Path) -> Result<()> {
    if source.starts_with(dest) || dest.starts_with(source) {
        bail!("Source and destination directories must not overlap");
    }
    Ok(())
}

pub(crate) fn open_regular(root: &Dir, path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = root.open_with(path, nofollow_options().read(true))?.into_std();
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Expected a regular file"));
    }
    Ok((file, metadata))
}

fn source_has_path(source: &Dir, path: &Path) -> io::Result<bool> {
    match open_parent(source, path) {
        Ok((parent, name)) => match parent.as_ref().unwrap_or(source).symlink_metadata(name) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => Ok(true),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            Ok(true)
        },
        Err(error) => Err(error),
    }
}

pub(crate) fn open_parent<'a>(root: &Dir, path: &'a Path) -> io::Result<(Option<Dir>, &'a OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Expected a file name"))?;
    let parent = path.parent();
    #[cfg(target_os = "linux")]
    if let Some(parent) = parent {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};

        let mut components = parent.components();
        if matches!(components.next(), Some(Component::Normal(_)))
            && matches!(components.next(), Some(Component::Normal(_)))
            && components.all(|part| matches!(part, Component::Normal(_)))
        {
            if let Ok(directory) = openat2(
                root,
                parent,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
            ) {
                return Ok((Some(Dir::from_std_file(File::from(directory))), name));
            }
        }
    }
    let mut directory = None;
    for component in parent.into_iter().flat_map(Path::components) {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Expected a relative path"));
        };
        directory = Some(directory.as_ref().unwrap_or(root).open_dir_nofollow(name)?);
    }
    Ok((directory, name))
}

fn check_observed(metadata: &cap_std::fs::Metadata, expected: &FileMeta) -> Result<()> {
    #[cfg(unix)]
    let mode_matches = {
        use cap_std::fs::MetadataExt;

        expected.permissions.is_none_or(|mode| mode == metadata.mode())
    };
    #[cfg(not(unix))]
    let mode_matches = true;

    if !metadata.is_file()
        || metadata.len() != expected.size
        || metadata.modified()?.into_std() != expected.mtime
        || !mode_matches
    {
        bail!("Destination changed since it was scanned");
    }
    Ok(())
}

fn open_lock(staging: &Dir, name: &str) -> Result<File> {
    let mut options = nofollow_options();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let lock = staging.open_with(name, &options)?.into_std();
    let lock_metadata = lock.metadata()?;
    if !lock_metadata.is_file() {
        bail!("The staging lock must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if lock_metadata.uid() != rustix::process::geteuid().as_raw() || lock_metadata.nlink() != 1
        {
            bail!("The staging lock must belong exclusively to this staging directory");
        }
    }
    Ok(lock)
}

fn nofollow_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;

        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    options
}

fn validate_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || !path.components().all(|component| {
            let Component::Normal(name) = component else {
                return false;
            };
            !is_reserved(name) && !name.as_encoded_bytes().contains(&0)
        })
    {
        return Err(anyhow!("Invalid synchronization path {}", path.display()));
    }
    Ok(())
}

fn sync_directory(root: &Dir, path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let file = if path == Path::new(".") {
            root.open(".")?
        } else {
            let (parent, name) = open_parent(root, path)?;
            parent.as_ref().unwrap_or(root).open_dir_nofollow(name)?.open(".")?
        };
        sync_directory_file(&file.into_std())?;
    }
    #[cfg(not(unix))]
    let _ = (root, path);
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn can_set_group_id(gid: u32) -> io::Result<bool> {
    use rustix::process::{getegid, geteuid, getgroups};

    Ok(geteuid().as_raw() == 0
        || getegid().as_raw() == gid
        || getgroups()?.iter().any(|group| group.as_raw() == gid))
}

#[cfg(unix)]
pub(crate) fn sync_directory_file(file: &File) -> io::Result<()> {
    let result = file.sync_all();
    #[cfg(target_vendor = "apple")]
    let result = result.or_else(|error| {
        use rustix::io::Errno;

        let errno = error.raw_os_error().map(Errno::from_raw_os_error);
        if error.kind() == io::ErrorKind::Unsupported
            || matches!(errno, Some(Errno::INVAL | Errno::NOTTY | Errno::ISDIR))
        {
            rustix::io::retry_on_intr(|| rustix::fs::fsync(file)).map_err(io::Error::from)
        } else {
            Err(error)
        }
    });
    result
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn rooted_parents_support_paths_beyond_one_kernel_lookup() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        let mut current = root.try_clone()?;
        let mut path = PathBuf::new();
        let component = "d".repeat(250);
        for depth in 1..=18 {
            current.create_dir(&component)?;
            current = current.open_dir_nofollow(&component)?;
            path.push(&component);
            if depth == 2 || depth == 18 {
                let leaf = path.join("marker");
                let (parent, name) = open_parent(&root, &leaf)?;
                assert_eq!(name, OsStr::new("marker"));
                assert!(parent.is_some());
                current.write("marker", b"parent")?;
                assert_eq!(parent.as_ref().unwrap_or(&root).read(name)?, b"parent");
            }
        }
        Ok(())
    }
}
