use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;

use anyhow::{ensure, Context, Result};
use cap_std::fs::{Dir, MetadataExt};

use super::{Candidate, Kind};
use crate::disk_plan::take;
use crate::links::Stamp;
use crate::receiver::{open_parent, validate_path, Receiver};
use crate::tape::{read_record, Scratch, Sort};

const BATCH: usize = 512;

pub(super) fn apply(
    receiver: &mut Receiver,
    scratch: &Scratch,
    mut next: impl FnMut() -> Result<Option<Candidate>>,
    permissions: bool,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<usize> {
    let mut order = Sort::new(scratch);
    let mut buffer = Vec::new();
    while let Some(entry) = next()? {
        validate_path(&entry.path)?;
        buffer.clear();
        if let Some(depth) = directory_depth(&entry) {
            buffer.push(2);
            buffer.extend_from_slice(&(u16::MAX - u16::try_from(depth)?).to_be_bytes());
        } else {
            let root = receiver.directory();
            let (parent, name) = checked_parent(root, &entry)?;
            let (current, links) = observe(parent.as_ref().unwrap_or(root), name, &entry)?;
            ensure!(current == entry.stamp, "Destination changed before ordering {:?}", entry.path);
            if links == 1 {
                buffer.push(0);
            } else {
                buffer.push(1);
                buffer.extend_from_slice(&entry.stamp.device.to_le_bytes());
                buffer.extend_from_slice(&entry.stamp.inode.to_le_bytes());
            }
        }
        entry.encode(&mut buffer)?;
        order.push(&buffer)?;
    }
    let mut records = order.finish()?;
    let mut read = || -> Result<Option<Candidate>> {
        if !read_record(&mut records, &mut buffer)? {
            return Ok(None);
        }
        let mut bytes = buffer.as_slice();
        match take::<1>(&mut bytes)?[0] {
            0 => (),
            1 => {
                take::<16>(&mut bytes)?;
            },
            2 => {
                take::<2>(&mut bytes)?;
            },
            _ => anyhow::bail!("Invalid removal order"),
        }
        Ok(Some(Candidate::decode(bytes)?))
    };

    let mut head = read()?;
    let mut batch = Vec::with_capacity(BATCH);
    let mut fresh = None;
    let mut removed = 0;
    while let Some(entry) = head.take() {
        let depth = directory_depth(&entry);
        batch.push(entry);
        head = read()?;
        while batch.len() < BATCH
            && head.as_ref().is_some_and(|entry| directory_depth(entry) == depth)
        {
            batch.push(head.take().context("Missing destination removal")?);
            head = read()?;
        }

        // Restrict directory batches to one depth so every journaled parent survives.
        let parents = batch
            .iter()
            .map(|entry| entry.path.parent().context("Missing destination removal parent"))
            .collect::<Result<HashSet<_>>>()?;
        receiver.mark_pending(parents)?;
        checkpoint("removals-pending")?;
        removed += receiver.with_directory_access(permissions, |receiver| {
            let mut sync = HashSet::new();
            let mut count = 0;
            for (index, entry) in batch.iter().enumerate() {
                let next = batch.get(index + 1).or(head.as_ref());
                if remove(receiver, entry, next, &mut fresh, permissions)? {
                    count += 1;
                    sync.insert(entry.path.parent().context("Missing destination removal parent")?);
                }
            }
            if count != 0 {
                checkpoint("removals-unlinked")?;
                receiver.sync_directories(sync)?;
            }
            Ok(count)
        })?;
        checkpoint("removals-synced")?;
        receiver.finish_pending()?;
        batch.clear();
    }
    Ok(removed)
}

fn directory_depth(entry: &Candidate) -> Option<usize> {
    (entry.kind == Kind::Directory).then(|| entry.path.components().count())
}

fn remove(
    receiver: &Receiver,
    entry: &Candidate,
    next: Option<&Candidate>,
    fresh: &mut Option<Stamp>,
    permissions: bool,
) -> Result<bool> {
    let root = receiver.directory();
    let (parent, name) = checked_parent(root, entry)?;
    let parent = parent.as_ref().unwrap_or(root);
    let carried = fresh.take();
    let expected = carried.as_ref().unwrap_or(&entry.stamp);
    let (before, links) = observe(parent, name, entry)?;
    let directory = entry.kind == Kind::Directory;
    ensure!(
        if directory {
            before.same_inode(expected) && before.mode == expected.mode
        } else {
            &before == expected
        },
        "Destination entry changed before removal at {:?}",
        entry.path
    );

    let next = next.filter(|next| {
        !directory && next.kind == entry.kind && entry.stamp.same_inode(&next.stamp)
    });
    let alias = if let Some(next) = next {
        ensure!(
            entry.stamp == next.stamp,
            "Destination hard-link group changed before removal at {:?}",
            next.path
        );
        let (next_parent, next_name) = checked_parent(root, next)?;
        let (alias, count) = observe(next_parent.as_ref().unwrap_or(root), next_name, next)?;
        ensure!(
            alias == before && count == links,
            "Destination hard-link group changed before removal at {:?}",
            next.path
        );
        Some((next_parent, next_name, next))
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    if permissions {
        receiver.grant_directory_write(parent, &entry.path)?;
    }
    if permissions || alias.is_some() {
        let (current, count) = observe(parent, name, entry)?;
        ensure!(
            current == before && count == links,
            "Destination entry changed before removal at {:?}",
            entry.path
        );
    }

    if directory {
        match parent.remove_dir(name) {
            Ok(()) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
                ) =>
            {
                return Ok(false);
            },
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Cannot remove destination directory {:?}", entry.path)
                })
            },
        }
    } else {
        parent
            .remove_file(name)
            .with_context(|| format!("Cannot remove destination entry {:?}", entry.path))?;
    }

    if let Some((parent, name, alias)) = alias {
        let (after, count) = observe(parent.as_ref().unwrap_or(root), name, alias)?;
        ensure!(
            after.matches_except_ctime(&before) && links.checked_sub(1) == Some(count),
            "Destination hard-link group changed during removal at {:?}",
            alias.path
        );
        *fresh = Some(after);
    }
    Ok(true)
}

fn checked_parent<'a>(root: &Dir, entry: &'a Candidate) -> Result<(Option<Dir>, &'a OsStr)> {
    let (parent, name) = open_parent(root, &entry.path)?;
    let current = parent.as_ref().unwrap_or(root);
    ensure!(
        entry.parent.same_inode(&Stamp::read(&current.dir_metadata()?)?),
        "Destination parent changed before removal at {:?}",
        entry.path
    );
    Ok((parent, name))
}

fn observe(parent: &Dir, name: &OsStr, entry: &Candidate) -> Result<(Stamp, u64)> {
    let metadata = parent
        .symlink_metadata(name)
        .with_context(|| format!("Cannot verify destination entry {:?}", entry.path))?;
    ensure!(
        entry.kind.matches(&metadata),
        "Destination type changed before removal at {:?}",
        entry.path
    );
    Ok((Stamp::read(&metadata)?, metadata.nlink()))
}
