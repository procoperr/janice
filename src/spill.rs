use std::cmp::Ordering;
use std::ffi::OsString;
use std::io::{self, BufReader};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::Arc;

use anyhow::Result;
use cap_std::fs::Dir;
use ignore::overrides::Override;
use rayon::prelude::*;

use crate::hash::HASH_BUFFER_SIZE;
use crate::paired::{BatchSink, DirectoryPair, FilePair, Trees};
use crate::tape::{read_record, FrontierTape, Parked, Records, Scratch, Sort};
use crate::walk::{stream_names, Leaf, Task};

const FILE: u8 = 0;
const DIRECTORY: u8 = 1;
const COMPARE_BATCH: usize = 16_384;
const WORKER_BATCH: usize = 512;

struct Name {
    kind: u8,
    name: OsString,
    is_link: bool,
}

type NamePair = (Option<Name>, Option<Name>);

pub(crate) fn compare(
    trees: Trees<'_>,
    source_task: Option<&Task>,
    dest_task: Option<&Task>,
    overrides: &Override,
    scratch: &Scratch,
    visit: &BatchSink<'_>,
) -> Result<Children> {
    let mut names = Children {
        left: sorted_names(trees.source, source_task, overrides, trees.options.links, scratch)?,
        right: sorted_names(trees.dest, dest_task, overrides, trees.options.links, scratch)?,
    };
    loop {
        let mut batch = Vec::<FilePair>::new();
        while batch.len() < COMPARE_BATCH {
            let Some((a, b)) = names.take(FILE)? else {
                break;
            };
            batch.push((
                a.and_then(|name| {
                    names.left.as_ref().map(|names| Leaf {
                        path: names.task.path.join(name.name),
                        is_link: name.is_link,
                    })
                }),
                b.and_then(|name| {
                    names.right.as_ref().map(|names| Leaf {
                        path: names.task.path.join(name.name),
                        is_link: name.is_link,
                    })
                }),
            ));
        }
        if batch.is_empty() {
            return Ok(names);
        }
        batch
            .into_par_iter()
            .chunks(WORKER_BATCH)
            .map_init(
                || vec![0; HASH_BUFFER_SIZE],
                |buffer, jobs| {
                    trees.compare_files(jobs, buffer, [source_task, dest_task], overrides)
                },
            )
            .try_for_each(|part| visit(part?))?;
    }
}

pub(crate) struct Children {
    left: Option<Names>,
    right: Option<Names>,
}

impl Children {
    pub(crate) fn opaque(&self) -> bool {
        [self.left.as_ref(), self.right.as_ref()]
            .into_iter()
            .flatten()
            .any(|names| names.opaque)
    }

    fn take(&mut self, kind: u8) -> io::Result<Option<NamePair>> {
        let left = self.left.as_mut().filter(|names| names.has(kind));
        let right = self.right.as_mut().filter(|names| names.has(kind));
        match (left, right) {
            (None, None) => Ok(None),
            (Some(a), None) => Ok(Some((a.pop()?, None))),
            (None, Some(b)) => Ok(Some((None, b.pop()?))),
            (Some(a), Some(b)) => Ok(Some(
                match a
                    .head
                    .as_ref()
                    .map(|head| &head.name)
                    .cmp(&b.head.as_ref().map(|head| &head.name))
                {
                    Ordering::Less => (a.pop()?, None),
                    Ordering::Greater => (None, b.pop()?),
                    Ordering::Equal => (a.pop()?, b.pop()?),
                },
            )),
        }
    }

    pub(crate) fn park(&mut self, frontier: &Arc<FrontierTape>) -> io::Result<()> {
        for names in [self.left.as_mut(), self.right.as_mut()].into_iter().flatten() {
            if let NamesInput::Sorted(records) = &mut names.sorted {
                if let Some(parked) = frontier.park(records)? {
                    names.sorted = NamesInput::Parked(parked);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        ![self.left.as_ref(), self.right.as_ref()]
            .into_iter()
            .flatten()
            .any(|names| names.has(DIRECTORY))
    }

    pub(crate) fn next(&mut self) -> io::Result<Option<DirectoryPair>> {
        Ok(self.take(DIRECTORY)?.map(|(a, b)| {
            (
                a.and_then(|name| self.left.as_ref().map(|names| names.task.child(&name.name))),
                b.and_then(|name| self.right.as_ref().map(|names| names.task.child(&name.name))),
            )
        }))
    }
}

enum NamesInput {
    Sorted(Records),
    Parked(BufReader<Parked>),
}

struct Names {
    task: Task,
    opaque: bool,
    sorted: NamesInput,
    record: Vec<u8>,
    head: Option<Name>,
}

impl Names {
    fn has(&self, kind: u8) -> bool {
        self.head.as_ref().is_some_and(|entry| entry.kind == kind)
    }

    fn pop(&mut self) -> io::Result<Option<Name>> {
        let found = match &mut self.sorted {
            NamesInput::Sorted(input) => read_record(input, &mut self.record),
            NamesInput::Parked(input) => read_record(input, &mut self.record),
        }?;
        let next = if found {
            let (&kind, name) = self
                .record
                .split_first()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Empty name record"))?;
            let (name, is_link) = match name.strip_suffix(&[0]) {
                Some(name) if kind == FILE => (name, true),
                _ => (name, false),
            };
            if !matches!(kind, FILE | DIRECTORY)
                || name.is_empty()
                || name.contains(&0)
                || name.contains(&b'/')
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid sorted name"));
            }
            Some(Name {
                kind,
                name: OsString::from_vec(name.to_vec()),
                is_link,
            })
        } else {
            None
        };
        Ok(std::mem::replace(&mut self.head, next))
    }
}

fn sorted_names(
    root: &Dir,
    task: Option<&Task>,
    overrides: &Override,
    links: bool,
    scratch: &Scratch,
) -> Result<Option<Names>> {
    let Some(task) = task else {
        return Ok(None);
    };
    let mut sort = Sort::new(scratch);
    let mut record = Vec::new();
    let (task, opaque) = stream_names(root, task, overrides, links, |name, kind| {
        record.clear();
        record.push(if kind.is_dir() { DIRECTORY } else { FILE });
        record.extend_from_slice(name.as_bytes());
        if kind.is_symlink() {
            record.push(0);
        }
        sort.push(&record)
    })?;
    let mut names = Names {
        task,
        opaque,
        sorted: NamesInput::Sorted(sort.finish()?),
        record,
        head: None,
    };
    names.pop()?;
    Ok(Some(names))
}
