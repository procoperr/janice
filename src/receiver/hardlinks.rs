use std::collections::HashSet;
use std::fs::File;
use std::io::Seek;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{ensure, Context, Result};
use cap_std::fs::Dir;
use rustix::fs::{linkat, AtFlags};

use super::{
    generate_temp_path, open_parent, open_regular, ApplyStats, Copy, Observed, Receiver, Stamp,
    SyncOptions, COPY_BUFFER_SIZE,
};
use crate::core::{hash_opened, FileMeta};
use crate::disk_plan::hardlinks::{Observation, Prepared, Repair};
use crate::hash::ContentHash;

const BATCH_SIZE: usize = 512;

impl Receiver {
    pub(crate) fn apply_hard_links(
        &self,
        source: &Dir,
        plan: Prepared,
        options: &SyncOptions,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<ApplyStats> {
        let mut repairs = Repairs {
            receiver: self,
            source,
            options,
            pending: Vec::with_capacity(BATCH_SIZE),
            pivot: None,
            buffer: vec![0; COPY_BUFFER_SIZE],
            stats: ApplyStats::default(),
        };
        plan.refresh(&self.directory, |repair| repairs.enqueue(repair, checkpoint))?;
        repairs.flush(checkpoint)?;
        Ok(repairs.stats)
    }
}

enum Work {
    Isolate(Observation),
    Join {
        member: Observation,
        pivot: Arc<Observation>,
    },
}

impl Work {
    fn path(&self) -> &Path {
        match self {
            Self::Isolate(member) | Self::Join { member, .. } => &member.path,
        }
    }
}

pub(super) struct Pivot {
    path: PathBuf,
    file: File,
    stamp: Stamp,
    hash: ContentHash,
    dirty: bool,
    #[cfg(target_os = "linux")]
    attributes: Option<ContentHash>,
}

impl Pivot {
    pub(super) fn verified(
        root: &Dir,
        path: &Path,
        expected: &Stamp,
        hash: &ContentHash,
        buffer: &mut Vec<u8>,
    ) -> Result<Self> {
        let (file, stamp) = verified_destination(root, path, expected, hash, buffer)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            stamp,
            hash: hash.clone(),
            dirty: false,
            #[cfg(target_os = "linux")]
            attributes: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn verify_policy(&self, stamp: &Stamp) -> Result<()> {
        if let Some(expected) = &self.attributes {
            crate::file_metadata::Attributes::default().verify(&self.file, stamp, expected)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn pin_policy(&mut self, root: &Dir, observation: &Observation) -> Result<()> {
        let (source, _) = open_leaf(root, &observation.path)?;
        let witness = crate::file_metadata::Attributes::default()
            .observe(&source, observation.source.clone())?;
        self.attributes = Some(witness.attributes);
        self.verify_policy(&self.stamp)
    }

    #[cfg(all(target_os = "linux", feature = "blake3"))]
    pub(super) fn require_policy(&mut self, digest: [u8; 32]) -> Result<()> {
        self.attributes = Some(ContentHash::Blake3(digest));
        self.verify_policy(&self.stamp)
    }

    pub(super) fn stamp(&self) -> &Stamp {
        &self.stamp
    }

    pub(super) fn sync(&mut self, root: &Dir, buffer: &mut Vec<u8>) -> Result<()> {
        if self.dirty {
            let metadata = self.file.metadata()?;
            ensure!(
                Stamp::from_metadata(&metadata)? == self.stamp,
                "Hard link representative changed"
            );
            check_payload(&self.file, metadata, &self.path, &self.hash, buffer)?;
            self.file.sync_all().context("Cannot sync the hard link inode")?;
            check_path(root, &self.path, &self.stamp)?;
            self.dirty = false;
        }
        Ok(())
    }

    pub(super) fn join(
        &mut self,
        receiver: &Receiver,
        member: &Path,
        expected: Option<&Stamp>,
        buffer: &mut Vec<u8>,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(
            expected.is_none_or(|stamp| !stamp.same_inode(&self.stamp)),
            "Destination already shares the representative"
        );
        check_path(&receiver.directory, &self.path, &self.stamp)?;
        let before = self.file.metadata()?;
        ensure!(Stamp::from_metadata(&before)? == self.stamp, "Hard link representative changed");

        let (parent, name) = open_parent(&receiver.directory, &self.path)?;
        let parent = parent.as_ref().unwrap_or(&receiver.directory);
        let stage = generate_temp_path(Path::new(""));
        linkat(parent, name, &receiver.staging, &stage, AtFlags::empty())
            .context("Cannot stage hard link on the destination filesystem")?;
        let result = (|| {
            let after = self.file.metadata()?;
            let linked = Stamp::from_metadata(&after)?;
            ensure!(
                linked.matches_except_ctime(&self.stamp)
                    && before.nlink().checked_add(1) == Some(after.nlink()),
                "Hard link representative changed while staging"
            );
            #[cfg(target_os = "linux")]
            self.verify_policy(&linked)?;
            let linked_count = after.nlink();
            checkpoint("hard-link-stage")?;
            check_path(&receiver.staging, &stage, &linked)?;
            check_payload(&self.file, after, &self.path, &self.hash, buffer)?;
            check_path(&receiver.directory, &self.path, &linked)?;
            before_publish()?;
            if let Some(expected) = expected {
                receiver.publish_stage(&stage, member, true, Some(Observed::Stamp(expected)))?;
            } else {
                receiver
                    .publish_new_stage(&stage, member)
                    .context("Cannot publish new hard link without replacing an entry")?;
            }
            let metadata = self.file.metadata()?;
            let current = Stamp::from_metadata(&metadata)?;
            ensure!(
                current.matches_except_ctime(&linked) && metadata.nlink() == linked_count,
                "Hard link representative changed during publication"
            );
            #[cfg(target_os = "linux")]
            self.verify_policy(&current)?;
            check_path(&receiver.directory, member, &current)?;
            self.stamp = current;
            self.dirty = true;
            Ok(())
        })();
        if result.is_err() {
            let _ = receiver.staging.remove_file(&stage);
        }
        result
    }
}

struct Repairs<'a> {
    receiver: &'a Receiver,
    source: &'a Dir,
    options: &'a SyncOptions,
    pending: Vec<Work>,
    pivot: Option<Pivot>,
    buffer: Vec<u8>,
    stats: ApplyStats,
}

impl Repairs<'_> {
    fn enqueue(
        &mut self,
        repair: Repair<'_>,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let work = match repair {
            Repair::Isolate(member) => Work::Isolate(member.clone()),
            Repair::Join { member, pivot } => {
                let pivot = match self.pending.last() {
                    Some(Work::Join { pivot: previous, .. }) if previous.path == pivot.path => {
                        previous.clone()
                    },
                    _ => Arc::new(pivot.clone()),
                };
                Work::Join { member: member.clone(), pivot }
            },
        };
        self.pending.push(work);
        if self.pending.len() == BATCH_SIZE {
            self.flush(checkpoint)?;
        }
        Ok(())
    }

    fn flush(&mut self, checkpoint: &mut impl FnMut(&str) -> Result<()>) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut pending = std::mem::take(&mut self.pending);
        self.receiver.mark_pending(
            pending.iter().flat_map(|work| work.path().ancestors().skip(1)).collect(),
        )?;
        let mut changed: HashSet<_> =
            pending.iter().filter_map(|work| work.path().parent()).collect();
        let missing = pending.iter().filter_map(|action| match action {
            Work::Join { member, .. } if member.dest.is_none() => Some(member.path.as_path()),
            _ => None,
        });
        changed.extend(self.receiver.prepare_directories(missing)?);
        for action in &pending {
            let result = match action {
                Work::Isolate(member) => self.isolate(member),
                Work::Join { member, pivot } => self.join(member, pivot, checkpoint),
            };
            result.with_context(|| format!("Cannot repair hard link {:?}", action.path()))?;
            self.stats.hard_link_repairs += 1;
        }
        if let Some(pivot) = &mut self.pivot {
            pivot.sync(&self.receiver.directory, &mut self.buffer)?;
        }
        self.receiver.sync_publications(changed)?;
        self.receiver.finish_pending()?;
        checkpoint("hard-link-batch")?;
        pending.clear();
        self.pending = pending;
        Ok(())
    }

    fn isolate(&mut self, member: &Observation) -> Result<()> {
        if let Some(pivot) = &mut self.pivot {
            pivot.sync(&self.receiver.directory, &mut self.buffer)?;
        }
        let planned = source_file(self.source, member, &mut self.buffer)?;
        let expected =
            verify_member(&self.receiver.directory, member, &planned.hash, &mut self.buffer)?
                .context("Missing hard link destination precondition")?;
        let copy = Copy {
            file: &planned,
            basis: None,
            expected: Some(Observed::Stamp(&expected)),
            replace: true,
            #[cfg(target_os = "linux")]
            source_metadata: Some(super::SourceMetadata {
                stamp: &member.source,
                attributes: None,
            }),
        };
        let stats = self.receiver.copy(
            self.source,
            &copy,
            self.options,
            &Mutex::new(()),
            &mut self.buffer,
            || check_path(self.source, &member.path, &member.source),
        )?;
        self.stats.copied_bytes += stats.copied_bytes;
        self.stats.reused_bytes += stats.reused_bytes;
        self.stats.cloned_bytes += stats.cloned_bytes;
        let (file, metadata) = open_leaf(&self.receiver.directory, &member.path)?;
        let stamp = Stamp::from_metadata(&metadata)?;
        ensure!(
            !stamp.same_inode(&expected)
                && stamp.size == planned.size
                && stamp.mode & 0o7777 == member.source.mode & 0o777
                && (!self.options.preserve_timestamps || stamp.mtime == planned.mtime),
            "An independent file was not published"
        );
        check_payload(&file, metadata, &member.path, &planned.hash, &mut self.buffer)?;
        check_path(&self.receiver.directory, &member.path, &stamp)?;
        let pivot = Pivot {
            path: member.path.clone(),
            file,
            stamp,
            hash: planned.hash,
            dirty: false,
            #[cfg(target_os = "linux")]
            attributes: None,
        };
        #[cfg(target_os = "linux")]
        let pivot = {
            let mut pivot = pivot;
            if self.receiver.file_metadata {
                pivot.pin_policy(self.source, member)?;
            }
            pivot
        };
        self.pivot = Some(pivot);
        Ok(())
    }

    fn join(
        &mut self,
        member: &Observation,
        representative: &Observation,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        if self.pivot.as_ref().is_none_or(|pivot| pivot.path != representative.path) {
            if let Some(pivot) = &mut self.pivot {
                pivot.sync(&self.receiver.directory, &mut self.buffer)?;
            }
            let planned = source_file(self.source, representative, &mut self.buffer)?;
            let pivot = Pivot::verified(
                &self.receiver.directory,
                &representative.path,
                representative
                    .dest
                    .as_ref()
                    .context("Missing hard link representative precondition")?,
                &planned.hash,
                &mut self.buffer,
            )?;
            #[cfg(target_os = "linux")]
            let pivot = {
                let mut pivot = pivot;
                if self.receiver.file_metadata {
                    pivot.pin_policy(self.source, representative)?;
                }
                pivot
            };
            self.pivot = Some(pivot);
        }
        let pivot = self.pivot.as_mut().context("Missing verified hard link representative")?;
        ensure!(
            pivot.stamp().mode & 0o7777 == representative.source.mode & 0o777
                && (!self.options.preserve_timestamps
                    || pivot.stamp().mtime == representative.source.mtime),
            "Hard link representative metadata differs from the source"
        );
        let expected = verify_member(
            &self.receiver.directory,
            member,
            member.old_hash.as_ref().unwrap_or(&pivot.hash),
            &mut self.buffer,
        )?;
        check_path(self.source, &member.path, &member.source)?;
        check_path(self.source, &representative.path, &representative.source)?;
        pivot.join(
            self.receiver,
            &member.path,
            expected.as_ref(),
            &mut self.buffer,
            checkpoint,
            || {
                check_path(self.source, &representative.path, &representative.source)?;
                check_path(self.source, &member.path, &member.source)
            },
        )
    }
}

fn verify_member(
    root: &Dir,
    member: &Observation,
    expected: &ContentHash,
    buffer: &mut Vec<u8>,
) -> Result<Option<Stamp>> {
    let Some(old) = &member.dest else {
        return Ok(None);
    };
    let (file, stamp) = verified_destination(root, &member.path, old, expected, buffer)?;
    #[cfg(target_os = "linux")]
    if let Some(attributes) = &member.destination_attributes {
        crate::file_metadata::Attributes::default().verify(&file, &stamp, attributes)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    Ok(Some(stamp))
}

fn open_leaf(root: &Dir, path: &Path) -> Result<(File, std::fs::Metadata)> {
    let (parent, name) = open_parent(root, path)?;
    Ok(open_regular(parent.as_ref().unwrap_or(root), Path::new(name))?)
}

pub(super) fn check_path(root: &Dir, path: &Path, expected: &Stamp) -> Result<()> {
    let (parent, name) = open_parent(root, path)?;
    let found = parent.as_ref().unwrap_or(root).symlink_metadata(name)?;
    ensure!(
        found.is_file() && Stamp::read(&found)? == *expected,
        "Hard link precondition changed at {path:?}"
    );
    Ok(())
}

fn source_file(source: &Dir, observation: &Observation, buffer: &mut Vec<u8>) -> Result<FileMeta> {
    let (file, metadata) = open_leaf(source, &observation.path)?;
    ensure!(
        Stamp::from_metadata(&metadata)? == observation.source,
        "Source hard link changed at {:?}",
        observation.path
    );
    let file = hash_opened(file, metadata, observation.path.clone(), buffer)?;
    check_path(source, &observation.path, &observation.source)?;
    Ok(file)
}

pub(super) fn verified_destination(
    dest: &Dir,
    path: &Path,
    expected: &Stamp,
    expected_hash: &ContentHash,
    buffer: &mut Vec<u8>,
) -> Result<(File, Stamp)> {
    let (file, metadata) = open_leaf(dest, path)?;
    let stamp = Stamp::from_metadata(&metadata)?;
    ensure!(
        stamp.matches_except_ctime(expected),
        "Destination hard link changed at {path:?}"
    );
    check_payload(&file, metadata, path, expected_hash, buffer)?;
    check_path(dest, path, &stamp)?;
    Ok((file, stamp))
}

fn check_payload(
    file: &File,
    metadata: std::fs::Metadata,
    path: &Path,
    expected: &ContentHash,
    buffer: &mut Vec<u8>,
) -> Result<()> {
    let mut opened = file.try_clone()?;
    opened.rewind()?;
    let checked = hash_opened(opened, metadata, path.to_path_buf(), buffer)?;
    ensure!(checked.hash == *expected, "Hard link content changed at {path:?}");
    Ok(())
}
