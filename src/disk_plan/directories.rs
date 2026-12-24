use std::fs::FileTimes;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use rayon::prelude::*;

#[cfg(target_os = "linux")]
use super::directory_permissions::{check_inheritance, Policy};
use super::{path_key, read_path, read_stamp, stamp, take, DirectoryMetadata};
use crate::links::Stamp;
use crate::paired::{Compared, Trees};
use crate::receiver::{open_parent, sync_directory_file, Receiver};
use crate::tape::{read_record, Records, Scratch, Sort};
use crate::walk::Task;

const BATCH: usize = 128;

pub(super) struct Plan {
    order: Sort,
    scratch: Scratch,
    creates_directories: bool,
}

impl Plan {
    pub(super) fn new(scratch: &Scratch) -> Self {
        Self {
            order: Sort::new(scratch),
            scratch: scratch.clone(),
            creates_directories: false,
        }
    }

    pub(super) fn push(&mut self, row: &Directory, out: &mut Vec<u8>) -> Result<()> {
        self.creates_directories |= row.dest.is_none() && !row.excluded;
        row.write(out, &mut self.order)
    }

    pub(super) fn prepare(
        self,
        source: &Dir,
        receiver: &Receiver,
        metadata: DirectoryMetadata,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<(Records, usize)> {
        let records = self.order.finish()?;
        if self.creates_directories {
            create(records, &self.scratch, source, receiver, metadata, checkpoint)
        } else {
            Ok((records, 0))
        }
    }
}

pub(crate) struct Directory {
    path: PathBuf,
    source: Stamp,
    dest: Option<Stamp>,
    opaque: bool,
    excluded: bool,
    permissions_changed: bool,
}

impl Directory {
    pub(crate) fn observe(
        trees: Trees<'_>,
        source: Option<&Task>,
        dest: Option<&Task>,
    ) -> Result<Option<Self>> {
        let Some(source) = source.filter(|task| !task.path.as_os_str().is_empty()) else {
            return Ok(None);
        };
        let path = &source.path;
        let observed = match open_directory(trees.dest, path) {
            Ok(dir) => Some(Stamp::read(&dir.dir_metadata()?)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound && dest.is_none() => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Cannot open destination directory {path:?}"))
            },
        };
        let excluded = dest.is_none() && observed.is_some();
        let source = Stamp::read(&open_directory(trees.source, path)?.dir_metadata()?)?;
        Ok(Some(Self {
            path: path.clone(),
            source,
            dest: observed,
            opaque: false,
            excluded,
            permissions_changed: false,
        }))
    }

    pub(crate) fn emit(
        mut self,
        trees: Trees<'_>,
        opaque: bool,
        visit: &crate::paired::BatchSink<'_>,
    ) -> Result<()> {
        self.source_dir(trees.source)?;
        self.opaque = opaque;
        #[cfg(target_os = "linux")]
        if trees.directory_metadata == DirectoryMetadata::Permissions
            && !self.opaque
            && !self.excluded
            && self.dest.as_ref().is_some_and(|dest| dest.mtime == self.source.mtime)
        {
            self.permissions_changed = self.permissions_differ(trees.source, trees.dest)?;
        }
        visit(Compared {
            directory: Some(self),
            ..Compared::default()
        })
    }

    pub(super) fn changed(&self) -> bool {
        !self.excluded
            && self.dest.as_ref().is_none_or(|dest| {
                !self.opaque && (dest.mtime != self.source.mtime || self.permissions_changed)
            })
    }

    fn write(&self, out: &mut Vec<u8>, sort: &mut Sort) -> Result<()> {
        out.clear();
        path_key(out, &self.path)?;
        out.extend_from_slice(&[
            u8::from(self.opaque),
            u8::from(self.excluded),
            u8::from(self.permissions_changed),
        ]);
        stamp(out, &self.source);
        if let Some(dest) = &self.dest {
            stamp(out, dest);
        }
        Ok(sort.push(out)?)
    }

    fn read(mut record: &[u8]) -> Result<Self> {
        let path = read_path(&mut record)?;
        let [opaque, excluded, permissions_changed] = take(&mut record)?;
        let source = read_stamp(&mut record)?;
        let dest = (!record.is_empty()).then(|| read_stamp(&mut record)).transpose()?;
        ensure!(record.is_empty(), "Trailing directory plan data");
        Ok(Self {
            path,
            source,
            dest,
            opaque: opaque != 0,
            excluded: excluded != 0,
            permissions_changed: permissions_changed != 0,
        })
    }

    fn source_dir(&self, root: &Dir) -> Result<Dir> {
        let dir = open_directory(root, &self.path)?;
        ensure!(
            Stamp::read(&dir.dir_metadata()?)? == self.source,
            "Source directory changed at {:?}",
            self.path
        );
        Ok(dir)
    }

    fn dest_dir(&self, root: &Dir) -> Result<(Dir, Stamp)> {
        let dir = open_directory(root, &self.path)?;
        let current = Stamp::read(&dir.dir_metadata()?)?;
        ensure!(
            self.dest.as_ref().is_some_and(|dest| dest.same_inode(&current)),
            "Destination directory changed at {:?}",
            self.path
        );
        Ok((dir, current))
    }

    #[cfg(target_os = "linux")]
    fn permissions_differ(&self, source: &Dir, dest: &Dir) -> Result<bool> {
        let source = self.source_dir(source)?.open(".")?.into_std();
        let (dest, observed) = self.dest_dir(dest)?;
        let dest = dest.open(".")?.into_std();
        let differs = Policy::read(&source)? != Policy::read(&dest)?;
        ensure!(
            Stamp::from_metadata(&source.metadata()?)? == self.source
                && Stamp::from_metadata(&dest.metadata()?)? == observed,
            "Directory permissions changed at {:?}",
            self.path
        );
        Ok(differs)
    }

    fn in_scope(&mut self, source: &Dir, dest: &Dir) -> Result<bool> {
        if self.excluded || self.opaque {
            return Ok(false);
        }
        let source = self.source_dir(source)?;
        let (dest, current) = self.dest_dir(dest)?;
        let mut count = 0usize;
        for entry in source.entries()? {
            entry?;
            count += 1;
        }
        for entry in dest.entries()? {
            let entry = entry?;
            let Some(remaining) = count.checked_sub(1) else {
                return Ok(false);
            };
            count = remaining;
            let source_type = match source.symlink_metadata(entry.file_name()) {
                Ok(metadata) => metadata.file_type(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            if source_type != entry.file_type()? {
                return Ok(false);
            }
        }
        ensure!(
            Stamp::read(&source.dir_metadata()?)? == self.source
                && Stamp::read(&dest.dir_metadata()?)? == current,
            "Directory namespace changed at {:?}",
            self.path
        );
        self.dest = Some(current);
        Ok(count == 0)
    }
}

fn open_directory(root: &Dir, path: &Path) -> io::Result<Dir> {
    let (parent, name) = open_parent(root, path)?;
    parent.as_ref().unwrap_or(root).open_dir_nofollow(name)
}

fn create(
    mut records: Records,
    scratch: &Scratch,
    source: &Dir,
    receiver: &Receiver,
    metadata_policy: DirectoryMetadata,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<(Records, usize)> {
    let mut buffer = Vec::new();
    let mut ordered = Sort::new(scratch);
    let mut hidden: Option<PathBuf> = None;
    let mut batch = Vec::with_capacity(BATCH);
    let mut parents: Vec<(PathBuf, Stamp)> = Vec::new();
    let mut count = 0;
    loop {
        while batch.len() < BATCH && read_record(&mut records, &mut buffer)? {
            let mut row = Directory::read(&buffer)?;
            if hidden.as_ref().is_some_and(|path| !row.path.starts_with(path)) {
                hidden = None;
            }
            row.excluded |= hidden.is_some();
            if row.excluded && hidden.is_none() {
                hidden = Some(row.path.clone());
            }
            batch.push(row);
        }
        if batch.is_empty() {
            return Ok((ordered.finish()?, count));
        }

        let paths = batch
            .iter()
            .filter(|row| row.dest.is_none() && !row.excluded)
            .flat_map(|row| std::iter::once(row.path.as_path()).chain(row.path.parent()))
            .map(Path::to_path_buf)
            .collect::<std::collections::HashSet<_>>();
        let pending = !paths.is_empty();
        if pending {
            receiver.mark_pending(paths.iter().map(PathBuf::as_path).collect())?;
            checkpoint("directories-pending")?;
        }
        for row in &mut batch {
            while parents.last().is_some_and(|(path, _)| !row.path.starts_with(path)) {
                parents.pop();
            }
            if !row.excluded {
                row.source_dir(source)?;
                if let Some(expected) = &row.dest {
                    let (_, observed) = row.dest_dir(receiver.directory())?;
                    ensure!(
                        *expected == observed,
                        "Destination directory changed at {:?}",
                        row.path
                    );
                } else {
                    let root = receiver.directory();
                    let (parent, name) = open_parent(root, &row.path)?;
                    if let Some(parent) = &parent {
                        let (path, expected) =
                            parents.last().context("Missing parent observation")?;
                        ensure!(
                            row.path.parent() == Some(path.as_path())
                                && expected.same_inode(&Stamp::read(&parent.dir_metadata()?)?),
                            "Destination parent changed at {:?}",
                            row.path
                        );
                    }
                    let parent = parent.as_ref().unwrap_or(root);
                    #[cfg(target_os = "linux")]
                    if metadata_policy == DirectoryMetadata::Permissions {
                        check_inheritance(parent, 0o5).with_context(|| {
                            format!("Cannot safely create directory {:?}", row.path)
                        })?;
                        receiver.grant_directory_write(parent, &row.path)?;
                    }
                    let mut builder = cap_std::fs::DirBuilder::new();
                    if metadata_policy == DirectoryMetadata::Permissions {
                        use cap_std::fs::DirBuilderExt;
                        builder.mode(0o700);
                    }
                    parent.create_dir_with(name, &builder).with_context(|| {
                        format!("Cannot create destination directory {:?}", row.path)
                    })?;
                    let dir = parent.open_dir_nofollow(name)?;
                    row.dest = Some(Stamp::read(&dir.dir_metadata()?)?);
                    count += 1;
                }
                let observed = row.dest.as_ref().context("Missing destination directory")?;
                parents.push((row.path.clone(), observed.clone()));
            }
            row.write(&mut buffer, &mut ordered)?;
        }
        if pending {
            receiver.sync_directories(paths.iter().map(PathBuf::as_path).collect())?;
            checkpoint("directories-synced")?;
            receiver.finish_pending()?;
        }
        batch.clear();
    }
}

pub(super) fn finish(
    mut records: Records,
    source: &Dir,
    receiver: &Receiver,
    metadata_policy: DirectoryMetadata,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<(usize, usize)> {
    let mut bytes = Vec::new();
    let mut prefix: Vec<Directory> = Vec::new();
    let mut ready = Vec::with_capacity(BATCH);
    let mut updated = (0, 0);
    loop {
        let next = read_record(&mut records, &mut bytes)?
            .then(|| Directory::read(&bytes))
            .transpose()?;
        while prefix.last().is_some_and(|parent| {
            next.as_ref().is_none_or(|row| !row.path.starts_with(&parent.path))
        }) {
            let mut row = prefix.pop().context("Missing directory plan parent")?;
            if row.in_scope(source, receiver.directory())? {
                #[cfg(target_os = "linux")]
                if metadata_policy == DirectoryMetadata::Permissions {
                    row.permissions_changed =
                        row.permissions_differ(source, receiver.directory())?;
                }
                if row.changed() {
                    ready.push(row);
                    if ready.len() == BATCH {
                        set_metadata(
                            &mut ready,
                            source,
                            receiver,
                            metadata_policy,
                            checkpoint,
                            &mut updated,
                        )?;
                    }
                }
            } else if let Some(parent) = prefix.last_mut() {
                parent.opaque = true;
            }
        }
        if let Some(row) = next {
            prefix.push(row);
        } else {
            set_metadata(&mut ready, source, receiver, metadata_policy, checkpoint, &mut updated)?;
            return Ok(updated);
        }
    }
}

fn set_metadata(
    batch: &mut Vec<Directory>,
    source: &Dir,
    receiver: &Receiver,
    metadata_policy: DirectoryMetadata,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
    updated: &mut (usize, usize),
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    let _ = metadata_policy;
    if batch.is_empty() {
        return Ok(());
    }

    receiver.mark_pending(batch.iter().map(|row| row.path.as_path()).collect())?;
    checkpoint("directory-times-pending")?;
    let width = if cfg!(target_os = "linux") {
        rayon::current_num_threads().min(4)
    } else {
        1
    };
    let mut pending = batch.drain(..);
    let mut opened = Vec::with_capacity(width);
    while pending.len() != 0 {
        for row in pending.by_ref().take(width) {
            let source_dir = row.source_dir(source)?;
            #[cfg(not(target_os = "linux"))]
            let _ = &source_dir;
            let (dir, observed) = row.dest_dir(receiver.directory())?;
            let file = dir.open(".")?.into_std();
            ensure!(
                row.dest.as_ref() == Some(&observed)
                    && Stamp::from_metadata(&file.metadata()?)? == observed,
                "Destination directory changed before metadata update at {:?}",
                row.path
            );
            #[cfg(target_os = "linux")]
            if metadata_policy == DirectoryMetadata::Permissions && row.permissions_changed {
                let source_file = source_dir.open(".")?.into_std();
                let desired = Policy::read(&source_file)?;
                let previous = Policy::read(&file)?;
                ensure!(
                    Stamp::from_metadata(&source_file.metadata()?)? == row.source
                        && Stamp::from_metadata(&file.metadata()?)? == observed,
                    "Directory permissions changed at {:?}",
                    row.path
                );
                desired.check_owner_access(&file)?;
                desired.apply(&file, &previous).with_context(|| {
                    format!("Cannot set directory permissions at {:?}", row.path)
                })?;
                updated.1 += 1;
            }
            if observed.mtime != row.source.mtime {
                file.set_times(FileTimes::new().set_modified(row.source.mtime))
                    .with_context(|| format!("Cannot set directory timestamp at {:?}", row.path))?;
                ensure!(
                    file.metadata()?.modified()? == row.source.mtime,
                    "Unsupported timestamp precision at {:?}",
                    row.path
                );
                updated.0 += 1;
            }
            opened.push(file);
        }
        if opened.len() == 1 {
            sync_directory_file(&opened[0])?;
        } else {
            opened.par_iter().try_for_each(sync_directory_file)?;
        }
        opened.clear();
    }
    checkpoint("directory-times-synced")?;
    receiver.finish_pending()
}
