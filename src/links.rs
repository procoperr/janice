use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::{Dir, Metadata, MetadataExt};
use ignore::overrides::Override;

use crate::core::hash_opened;
use crate::hash::ContentHash;
use crate::paired::{Compared, FileRecord, FileWitness, Trees};
use crate::receiver::{open_parent, open_regular};
use crate::walk::{self, Leaf, Task};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) mtime: SystemTime,
    pub(crate) changed: (i64, i64),
}

impl Stamp {
    pub(crate) fn read(metadata: &Metadata) -> io::Result<Self> {
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            mode: metadata.mode(),
            mtime: metadata.modified()?.into_std(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    pub(crate) fn from_metadata(metadata: &std::fs::Metadata) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;

        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            mode: metadata.mode(),
            mtime: metadata.modified()?,
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    pub(crate) fn same_inode(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode
    }

    pub(crate) fn matches_except_ctime(&self, other: &Self) -> bool {
        self.same_inode(other)
            && self.size == other.size
            && self.mode == other.mode
            && self.mtime == other.mtime
    }

    pub(crate) fn check(&self, metadata: &Metadata) -> Result<()> {
        ensure!(*self == Self::read(metadata)?, "Destination changed since it was scanned");
        Ok(())
    }
}

pub(crate) struct Link {
    pub(crate) target: PathBuf,
    pub(crate) stamp: Stamp,
}

impl Link {
    pub(crate) fn read(root: &Dir, path: &Path) -> Result<Self> {
        let (parent, name) = open_parent(root, path)?;
        let parent = parent.as_ref().unwrap_or(root);
        let before = parent.symlink_metadata(name)?;
        ensure!(before.is_symlink(), "Expected a symbolic link");
        Self::read_after_stat(parent, name, Stamp::read(&before)?)
    }

    pub(crate) fn read_after_stat(dir: &Dir, name: &std::ffi::OsStr, stamp: Stamp) -> Result<Self> {
        let target = dir.read_link_contents(name)?;
        ensure!(
            stamp == Stamp::read(&dir.symlink_metadata(name)?)?,
            "Symbolic link changed while it was read"
        );
        Ok(Self { target, stamp })
    }
}

pub(crate) enum Desired {
    File(FileRecord),
    Link(Link),
}

pub(crate) struct LinkChange {
    pub(crate) path: PathBuf,
    pub(crate) desired: Option<Desired>,
    pub(crate) observed: Option<Destination>,
}

#[derive(Clone)]
pub(crate) struct Destination {
    pub(crate) stamp: Stamp,
    pub(crate) contents: Option<Contents>,
}

#[derive(Clone)]
pub(crate) enum Contents {
    File(ContentHash),
    Link(PathBuf),
}

fn metadata_at(root: &Dir, path: &Path) -> io::Result<Option<Metadata>> {
    let value = open_parent(root, path)
        .and_then(|(parent, name)| parent.as_ref().unwrap_or(root).symlink_metadata(name));
    match value {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn protected_ancestor(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotADirectory
        || error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

fn observe_regular(
    trees: Trees<'_>,
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> Result<Option<FileWitness>> {
    #[cfg(target_os = "linux")]
    if trees.file_metadata {
        return Ok(Some(
            crate::file_metadata::Attributes::default()
                .observe(file, Stamp::from_metadata(metadata)?)?,
        ));
    }
    let _ = (trees, file, metadata);
    Ok(None)
}

pub(crate) fn compare(
    trees: Trees<'_>,
    left: Option<Leaf>,
    right: Option<Leaf>,
    buffer: &mut Vec<u8>,
    compared: &mut Compared,
    [source_parent, dest_parent]: [Option<&Task>; 2],
    overrides: &Override,
) -> Result<Option<LinkChange>> {
    let path = left
        .as_ref()
        .or(right.as_ref())
        .context("Missing symbolic link path")?
        .path
        .clone();
    let result = (|| {
        let desired = match left {
            Some(leaf) if leaf.is_link => Some(Desired::Link(Link::read(trees.source, &path)?)),
            Some(leaf) => {
                let (file, metadata) = open_regular(trees.source, &path)?;
                if trees.options.hard_links {
                    compared.observe_hard_link(
                        &path,
                        &metadata,
                        None,
                        right.as_ref().is_some_and(|leaf| leaf.is_link),
                    )?;
                }
                let witness = observe_regular(trees, &file, &metadata)?;
                let checked = hash_opened(file, metadata, leaf.path, buffer)?;
                if let Some(expected) = &witness {
                    expected.stamp.check(
                        &metadata_at(trees.source, &path)?.context("Source file disappeared")?,
                    )?;
                }
                Some(Desired::File(FileRecord { file: checked, witness }))
            },
            None => match metadata_at(trees.source, &path) {
                Ok(Some(metadata)) => {
                    if metadata.is_dir()
                        && walk::keeps_entry(trees.source, source_parent, overrides, &path, true)?
                    {
                        bail!("Directory conflicts with a destination symbolic link");
                    }
                    return Ok(None);
                },
                Ok(None) => None,
                Err(error) if protected_ancestor(&error) => return Ok(None),
                Err(error) => return Err(error.into()),
            },
        };

        if let Some(desired) = &desired {
            let bytes = match desired {
                Desired::File(record) => record.file.size,
                Desired::Link(link) => link.stamp.size,
            };
            compared.totals[0].0 += 1;
            compared.totals[0].1 = compared.totals[0].1.saturating_add(bytes);
        }

        let observed = match right {
            Some(leaf) if leaf.is_link => {
                let (parent, name) = open_parent(trees.dest, &path)?;
                let parent = parent.as_ref().unwrap_or(trees.dest);
                let metadata = parent.symlink_metadata(name)?;
                ensure!(metadata.is_symlink(), "Expected a symbolic link");
                let link = Link::read_after_stat(parent, name, Stamp::read(&metadata)?)?;
                compared.totals[1].0 += 1;
                compared.totals[1].1 = compared.totals[1].1.saturating_add(link.stamp.size);
                if matches!(&desired, Some(Desired::Link(new)) if link.target.as_os_str() == new.target.as_os_str()
                    && link.stamp.mtime == new.stamp.mtime)
                {
                    return Ok(None);
                }
                let contents = (trees.for_apply && metadata.nlink() > 1)
                    .then_some(Contents::Link(link.target));
                Some(Destination { stamp: link.stamp, contents })
            },
            Some(_) => {
                let metadata =
                    metadata_at(trees.dest, &path)?.context("Destination file disappeared")?;
                ensure!(metadata.is_file(), "Destination changed during scan");
                compared.totals[1].0 += 1;
                compared.totals[1].1 = compared.totals[1].1.saturating_add(metadata.len());
                let stamp = Stamp::read(&metadata)?;
                let hash = if trees.for_apply && metadata.nlink() > 1 {
                    match open_regular(trees.dest, &path) {
                        Ok((file, metadata)) => {
                            ensure!(
                                Stamp::from_metadata(&metadata)? == stamp,
                                "Destination changed during scan"
                            );
                            let hash = hash_opened(file, metadata, path.clone(), buffer)?.hash;
                            let current = metadata_at(trees.dest, &path)?
                                .context("Destination file disappeared")?;
                            ensure!(
                                Stamp::read(&current)? == stamp,
                                "Destination changed during scan"
                            );
                            Some(hash)
                        },
                        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => None,
                        Err(error) => return Err(error.into()),
                    }
                } else {
                    None
                };
                Some(Destination {
                    stamp,
                    contents: hash.map(Contents::File),
                })
            },
            None => match metadata_at(trees.dest, &path) {
                Ok(Some(metadata)) => {
                    ensure!(
                        !walk::keeps_entry(
                            trees.dest,
                            dest_parent,
                            overrides,
                            &path,
                            metadata.is_dir()
                        )?,
                        "Destination entry conflicts with a source symbolic link"
                    );
                    return Ok(None);
                },
                Ok(None) => None,
                Err(error) if protected_ancestor(&error) => return Ok(None),
                Err(error) => return Err(error.into()),
            },
        };
        Ok(Some(LinkChange { path: path.clone(), desired, observed }))
    })();
    result.with_context(|| format!("Cannot plan symbolic link change for {path:?}"))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn reusing_a_stamp_detects_same_target_at_a_replaced_inode() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
        directory.symlink_contents("target", "entry")?;
        let name = OsStr::new("entry");
        let stamp = Stamp::read(&directory.symlink_metadata(name)?)?;
        directory.symlink_contents("target", "replacement")?;
        directory.rename("replacement", &directory, name)?;
        let error = Link::read_after_stat(&directory, name, stamp)
            .err()
            .context("Accepted a replaced symbolic link")?;
        assert_eq!(error.to_string(), "Symbolic link changed while it was read");
        Ok(())
    }
}
