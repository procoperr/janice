use std::collections::{HashMap, HashSet};
use std::fs::FileTimes;
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, ensure, Context, Result};
use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, DirBuilder, DirBuilderExt, FileType};
use rayon::prelude::*;
use rayon::{ThreadPool, ThreadPoolBuilder};

use super::{open_directory, Kind, Plan, Row, MAX_PLAN_BYTES};
#[cfg(target_os = "linux")]
use crate::disk_plan::directory_permissions::{check_inheritance, Policy};
use crate::disk_plan::{path_key, read_path, read_stamp, stamp, take};
use crate::links::Stamp;
use crate::receiver::{open_parent, sync_directory_file, Receiver};
use crate::tape::{read_record, Records, Sort};

const BATCH: usize = 128;
const SYNC_WIDTH: usize = 4;
const WITNESS: u8 = 4;

pub(super) fn apply(
    receiver: &mut Receiver,
    plan: &mut Plan,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let Some(mut scan) = Scan::collect(receiver.directory(), plan)? else {
        return Ok(());
    };
    if create(receiver, plan, &mut scan, checkpoint)? {
        drop(scan);
        scan = Scan::collect(receiver.directory(), plan)?
            .context("Missing destination directory scan")?;
    } else {
        scan.rewind()?;
    }
    plan.rewind()?;

    let root = receiver.directory();
    let mut prefix: Vec<Directory> = Vec::new();
    let mut ready = Vec::with_capacity(BATCH);
    let mut sync_pool = None;
    let mut declared = plan.next()?;
    loop {
        let next = if declared
            .as_ref()
            .is_some_and(|row| scan.head.as_ref().is_none_or(|(path, _)| &row.path <= path))
        {
            let Row { path, kind } = declared.take().context("Missing directory declaration")?;
            declared = plan.next()?;
            Some((path, Some(kind)))
        } else {
            scan.head.as_ref().map(|(path, _)| (path.clone(), None))
        };

        while prefix.last().is_some_and(|parent| {
            next.as_ref().is_none_or(|(path, _)| !path.starts_with(&parent.path))
        }) {
            let frame = prefix.pop().context("Missing directory plan parent")?;
            if !frame.selected || frame.opaque {
                if let Some(parent) = prefix.last_mut() {
                    parent.opaque = true;
                }
            } else {
                let dir = open_directory(root, &frame.path)?;
                ensure!(
                    Stamp::read(&dir.dir_metadata()?)? == frame.observed,
                    "Destination namespace changed at {:?}",
                    frame.path
                );
                #[cfg(target_os = "linux")]
                let policy = if let Some(bytes) = frame.policy {
                    let desired = Policy::decode(&bytes)?;
                    let file = dir.open(".")?.into_std();
                    let previous = Policy::read(&file)?;
                    if desired == previous {
                        None
                    } else {
                        desired.check_owner_access(&file).with_context(|| {
                            format!("Cannot preserve directory permissions at {:?}", frame.path)
                        })?;
                        Some((desired, previous))
                    }
                } else {
                    None
                };
                #[cfg(target_os = "linux")]
                let permissions_changed = policy.is_some();
                #[cfg(not(target_os = "linux"))]
                let permissions_changed = false;
                if frame.observed.mtime != frame.mtime || permissions_changed {
                    let parent = prefix.last().map_or(&scan.root, |parent| &parent.observed);
                    ready.push(Update {
                        path: frame.path,
                        mtime: frame.mtime,
                        observed: frame.observed,
                        parent: parent.clone(),
                        #[cfg(target_os = "linux")]
                        policy,
                    });
                    if ready.len() == BATCH {
                        set_metadata(receiver, &mut ready, &mut sync_pool, checkpoint)?;
                    }
                }
            }
        }

        let Some((path, kind)) = next else {
            return set_metadata(receiver, &mut ready, &mut sync_pool, checkpoint);
        };
        let observed = scan.take_at(&path)?;
        let matches = match kind {
            Some(Kind::Directory { .. }) => observed.kind == Some(Entry::Directory),
            Some(Kind::File) => observed.kind == Some(Entry::File),
            Some(Kind::Link) => observed.kind == Some(Entry::Link),
            None => false,
        };
        if !matches {
            if let Some(parent) = prefix.last_mut() {
                parent.opaque = true;
            }
        }
        if let Some(Kind::Directory { mtime, opaque, policy }) = kind {
            #[cfg(not(target_os = "linux"))]
            let _ = policy;
            let selected = matches && prefix.last().is_none_or(|parent| parent.selected);
            let observed = observed
                .witness
                .with_context(|| format!("Cannot verify destination directory {path:?}"))?;
            prefix.push(Directory {
                path,
                mtime,
                observed,
                opaque,
                selected,
                #[cfg(target_os = "linux")]
                policy,
            });
        }
    }
}

fn create(
    receiver: &mut Receiver,
    plan: &mut Plan,
    scan: &mut Scan,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<bool> {
    plan.rewind()?;
    let permissions = plan.permissions;
    let mut builder = DirBuilder::new();
    if permissions {
        builder.mode(0o700);
    }
    let mut batch = Vec::with_capacity(BATCH);
    let mut changed = false;
    loop {
        while batch.len() < BATCH {
            let Some(row) = plan.next()? else {
                break;
            };
            if !matches!(row.kind, Kind::Directory { .. }) {
                continue;
            }
            while scan.head.as_ref().is_some_and(|(path, _)| path < &row.path) {
                scan.advance()?;
            }
            let observed = scan.take_at(&row.path)?;
            if observed.kind == Some(Entry::Directory) && observed.witness.is_some() {
                continue;
            }
            ensure!(
                observed.kind.is_none() && observed.witness.is_none(),
                "Cannot verify the exact destination directory name at {:?}",
                row.path
            );
            let root = receiver.directory();
            let parent = match open_parent(root, &row.path) {
                Ok((parent, _)) => {
                    let parent = parent.as_ref().unwrap_or(root);
                    Some(Stamp::read(&parent.dir_metadata()?)?)
                },
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            batch.push((row.path, parent));
        }
        if batch.is_empty() {
            return Ok(changed);
        }

        let paths: HashSet<_> = batch
            .iter()
            .flat_map(|(path, _)| std::iter::once(path.as_path()).chain(path.parent()))
            .collect();
        receiver.mark_pending(paths.clone())?;
        checkpoint("directories-pending")?;
        let make = |receiver: &Receiver| -> Result<()> {
            let root = receiver.directory();
            let mut created = HashMap::with_capacity(batch.len());
            for (path, expected) in &batch {
                let (parent, name) = open_parent(root, path)?;
                let parent = parent.as_ref().unwrap_or(root);
                let parent_path = path.parent().context("Missing directory plan parent")?;
                let expected = expected
                    .as_ref()
                    .or_else(|| created.get(parent_path))
                    .context("Missing destination parent observation")?;
                ensure!(
                    expected.same_inode(&Stamp::read(&parent.dir_metadata()?)?),
                    "Destination parent changed at {path:?}"
                );
                #[cfg(target_os = "linux")]
                if permissions {
                    check_inheritance(parent, 0o5)
                        .with_context(|| format!("Cannot safely create directory {path:?}"))?;
                    receiver.grant_directory_write(parent, path)?;
                }
                parent
                    .create_dir_with(name, &builder)
                    .with_context(|| format!("Cannot create destination directory {path:?}"))?;
                let dir = parent.open_dir_nofollow(name)?;
                created.insert(path.as_path(), Stamp::read(&dir.dir_metadata()?)?);
            }
            receiver.sync_directories(paths)
        };
        #[cfg(target_os = "linux")]
        receiver.with_directory_access(permissions, make)?;
        #[cfg(not(target_os = "linux"))]
        make(receiver)?;
        checkpoint("directories-synced")?;
        receiver.finish_pending()?;
        changed = true;
        batch.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    Directory = 0,
    File = 1,
    Link = 2,
    Other = 3,
}

impl From<FileType> for Entry {
    fn from(kind: FileType) -> Self {
        if kind.is_dir() {
            Self::Directory
        } else if kind.is_file() {
            Self::File
        } else if kind.is_symlink() {
            Self::Link
        } else {
            Self::Other
        }
    }
}

enum Observation {
    Entry(Entry),
    Witness(Stamp),
}

struct ScanBuilder {
    order: Sort,
    bytes: Vec<u8>,
    used: usize,
}

impl ScanBuilder {
    fn directory(&mut self, dir: &Dir, path: &Path) -> Result<Stamp> {
        let before = Stamp::read(&dir.dir_metadata()?)?;
        let mut child = path.to_path_buf();
        for entry in dir.entries()? {
            let entry = entry?;
            child.push(entry.file_name());
            self.push(&child, Observation::Entry(entry.file_type()?.into()))?;
            child.pop();
        }
        ensure!(
            Stamp::read(&dir.dir_metadata()?)? == before,
            "Destination namespace changed while scanning {path:?}"
        );
        Ok(before)
    }

    fn push(&mut self, path: &Path, observed: Observation) -> Result<()> {
        self.bytes.clear();
        path_key(&mut self.bytes, path)?;
        match observed {
            Observation::Entry(kind) => self.bytes.push(kind as u8),
            Observation::Witness(witness) => {
                self.bytes.push(WITNESS);
                stamp(&mut self.bytes, &witness);
            },
        }
        self.used += self.bytes.len() + 4;
        ensure!(self.used <= MAX_PLAN_BYTES, "Destination namespace exceeds the scan budget");
        self.order.push(&self.bytes)?;
        Ok(())
    }
}

struct Scan {
    root: Stamp,
    records: Records,
    start: u64,
    bytes: Vec<u8>,
    head: Option<(PathBuf, Observation)>,
}

#[derive(Default)]
struct Observed {
    kind: Option<Entry>,
    witness: Option<Stamp>,
}

impl Scan {
    fn collect(root: &Dir, plan: &mut Plan) -> Result<Option<Self>> {
        plan.rewind()?;
        let mut builder = ScanBuilder {
            order: Sort::new(&plan.scratch),
            bytes: Vec::new(),
            used: 0,
        };
        let mut root_stamp = None;
        while let Some(row) = plan.next()? {
            if !matches!(row.kind, Kind::Directory { .. }) {
                continue;
            }
            if root_stamp.is_none() {
                root_stamp = Some(builder.directory(root, Path::new(""))?);
            }
            let dir = match open_directory(root, &row.path) {
                Ok(dir) => dir,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let witness = builder.directory(&dir, &row.path)?;
            builder.push(&row.path, Observation::Witness(witness))?;
        }

        let Some(root) = root_stamp else {
            return Ok(None);
        };
        let mut records = builder.order.finish()?;
        let start = records.stream_position()?;
        let mut scan = Self {
            root,
            records,
            start,
            bytes: builder.bytes,
            head: None,
        };
        scan.advance()?;
        Ok(Some(scan))
    }

    fn rewind(&mut self) -> Result<()> {
        self.records.seek(SeekFrom::Start(self.start))?;
        self.advance()?;
        Ok(())
    }

    fn take_at(&mut self, path: &Path) -> Result<Observed> {
        let mut observed = Observed::default();
        while self.head.as_ref().is_some_and(|(name, _)| name == path) {
            match self.head.take().context("Missing destination observation")?.1 {
                Observation::Entry(kind) => observed.kind = Some(kind),
                Observation::Witness(witness) => observed.witness = Some(witness),
            }
            self.advance()?;
        }
        Ok(observed)
    }

    fn advance(&mut self) -> Result<()> {
        self.head = if read_record(&mut self.records, &mut self.bytes)? {
            let mut record = self.bytes.as_slice();
            let path = read_path(&mut record)?;
            let observed = match take::<1>(&mut record)?[0] {
                0 => Observation::Entry(Entry::Directory),
                1 => Observation::Entry(Entry::File),
                2 => Observation::Entry(Entry::Link),
                3 => Observation::Entry(Entry::Other),
                WITNESS => Observation::Witness(read_stamp(&mut record)?),
                _ => bail!("Unknown destination observation type"),
            };
            ensure!(record.is_empty(), "Trailing destination observation");
            Some((path, observed))
        } else {
            None
        };
        Ok(())
    }
}

struct Directory {
    path: PathBuf,
    mtime: SystemTime,
    observed: Stamp,
    opaque: bool,
    selected: bool,
    #[cfg(target_os = "linux")]
    policy: Option<Vec<u8>>,
}

struct Update {
    path: PathBuf,
    mtime: SystemTime,
    observed: Stamp,
    parent: Stamp,
    #[cfg(target_os = "linux")]
    policy: Option<(Policy, Policy)>,
}

fn set_metadata(
    receiver: &Receiver,
    ready: &mut Vec<Update>,
    sync_pool: &mut Option<ThreadPool>,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    if ready.is_empty() {
        return Ok(());
    }

    if ready.len() >= SYNC_WIDTH && sync_pool.is_none() {
        *sync_pool = Some(ThreadPoolBuilder::new().num_threads(SYNC_WIDTH).build()?);
    }

    receiver.mark_pending(ready.iter().map(|directory| directory.path.as_path()).collect())?;
    checkpoint("directory-times-pending")?;
    let mut pending = ready.drain(..);
    let mut opened = Vec::with_capacity(SYNC_WIDTH);
    while pending.len() != 0 {
        // Apply metadata in child-first order before dispatching independent syncs.
        for directory in pending.by_ref().take(SYNC_WIDTH) {
            let root = receiver.directory();
            let (parent, name) = open_parent(root, &directory.path)?;
            let parent = parent.as_ref().unwrap_or(root);
            ensure!(
                Stamp::read(&parent.dir_metadata()?)? == directory.parent,
                "Destination parent changed before metadata update at {:?}",
                directory.path
            );
            let file = parent.open_dir_nofollow(name)?.open(".")?.into_std();
            ensure!(
                Stamp::from_metadata(&file.metadata()?)? == directory.observed,
                "Destination directory changed before metadata update at {:?}",
                directory.path
            );
            #[cfg(target_os = "linux")]
            if let Some((desired, previous)) = directory.policy {
                ensure!(
                    Policy::read(&file)? == previous,
                    "Destination permissions changed at {:?}",
                    directory.path
                );
                desired.apply(&file, &previous).with_context(|| {
                    format!("Cannot set directory permissions at {:?}", directory.path)
                })?;
            }
            if directory.observed.mtime != directory.mtime {
                file.set_times(FileTimes::new().set_modified(directory.mtime)).with_context(
                    || format!("Cannot set directory timestamp at {:?}", directory.path),
                )?;
            }
            ensure!(
                file.metadata()?.modified()? == directory.mtime,
                "Unsupported timestamp precision at {:?}",
                directory.path
            );
            opened.push(file);
        }
        if let Some(pool) = sync_pool.as_ref() {
            pool.install(|| opened.par_iter().try_for_each(sync_directory_file))?;
        } else {
            for file in &opened {
                sync_directory_file(file)?;
            }
        }
        opened.clear();
    }
    checkpoint("directory-times-synced")?;
    receiver.finish_pending()
}
