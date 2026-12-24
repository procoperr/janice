use std::io::{self, Seek, SeekFrom};
use std::path::PathBuf;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;

use super::{path_key, put_hash, read_hash, read_path, read_stamp, stamp, take};
use crate::hash::ContentHash;
use crate::links::Stamp;
use crate::receiver::open_parent;
use crate::tape::{read_record, Records, Scratch, Sort};

type Inode = (u64, u64);

#[derive(Default)]
pub(crate) struct Ownership<Group>(Option<(Inode, Group)>);

impl<Group: Copy + PartialEq> Ownership<Group> {
    pub(crate) fn claim(&mut self, inode: Inode, group: Group) -> bool {
        let (previous, owner) = self.0.get_or_insert((inode, group));
        if *previous != inode {
            (*previous, *owner) = (inode, group);
        }
        *owner == group
    }
}

#[derive(Clone)]
pub(crate) struct Observation {
    pub(crate) path: PathBuf,
    pub(crate) source: Stamp,
    pub(crate) present: bool,
    pub(crate) dest: Option<Stamp>,
    pub(crate) old_hash: Option<ContentHash>,
    pub(crate) destination_attributes: Option<ContentHash>,
}

#[derive(Clone)]
pub(crate) struct CopyStamps {
    pub(crate) source: Stamp,
    pub(crate) dest: Stamp,
}

pub(crate) enum Payload {
    Alias,
    Replace(CopyStamps),
}

pub(crate) enum Repair<'a> {
    Isolate(&'a Observation),
    Join {
        member: &'a Observation,
        pivot: &'a Observation,
    },
}

pub(crate) struct Builder {
    scratch: Scratch,
    dest_order: Sort,
    encoded: Vec<u8>,
}

pub(crate) struct Prepared {
    scratch: Scratch,
    source_order: Records,
}

impl Builder {
    pub(crate) fn new(scratch: &Scratch) -> Self {
        Self {
            scratch: scratch.clone(),
            dest_order: Sort::new(scratch),
            encoded: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, observation: &Observation) -> Result<()> {
        let dest = observation.dest.as_ref().map(inode);
        self.encoded.clear();
        self.encoded.push(u8::from(dest.is_none()));
        key(&mut self.encoded, dest.unwrap_or_default());
        self.encoded.push(u8::from(observation.old_hash.is_some()));
        encode(&mut self.encoded, observation)?;
        Ok(self.dest_order.push(&self.encoded)?)
    }

    pub(crate) fn finish(self) -> Result<Prepared> {
        let Self { scratch, dest_order, mut encoded } = self;
        let mut dest_order = dest_order.finish()?;
        let dest_start = dest_order.stream_position()?;
        let mut source_order = Sort::new(&scratch);
        let mut record = Vec::new();
        let mut ownership = Ownership::default();
        while read_record(&mut dest_order, &mut record)? {
            let mut fields = record.as_slice();
            take::<18>(&mut fields)?;
            let observation = decode(fields)?;
            let source = inode(&observation.source);
            let rank = if let Some(dest) = observation.dest.as_ref().map(inode) {
                // An existing destination inode can represent only one selected source group.
                let owned = ownership.claim(dest, source);
                if observation.old_hash.is_some() {
                    1
                } else if owned {
                    0
                } else {
                    2
                }
            } else if observation.present {
                1
            } else {
                3
            };
            encoded.clear();
            key(&mut encoded, source);
            encoded.push(rank);
            encode(&mut encoded, &observation)?;
            source_order.push(&encoded)?;
        }
        let mut source_order = source_order.finish()?;
        let source_start = source_order.stream_position()?;
        dest_order.seek(SeekFrom::Start(dest_start))?;
        check_separate_inodes(&mut source_order, &mut dest_order)?;
        source_order.seek(SeekFrom::Start(source_start))?;
        Ok(Prepared { scratch, source_order })
    }
}

impl Prepared {
    pub(crate) fn preview(&mut self) -> Result<usize> {
        let start = self.source_order.stream_position()?;
        let mut count = 0;
        self.visit(|_| {
            count += 1;
            Ok(())
        })?;
        self.source_order.seek(SeekFrom::Start(start))?;
        Ok(count)
    }

    pub(crate) fn copy_paths(&mut self) -> Result<Option<Records>> {
        let start = self.source_order.stream_position()?;
        let mut paths = Sort::new(&self.scratch);
        let mut record = Vec::new();
        let mut encoded = Vec::new();
        let mut previous = None;
        while read_record(&mut self.source_order, &mut record)? {
            let (_, observation) = source_record(&record)?;
            let first = first_member(&observation, &mut previous);
            encoded.clear();
            if defer(&observation, first) {
                path_key(&mut encoded, &observation.path)?;
                encoded.push(0);
            } else if observation.old_hash.is_some() {
                let dest = observation.dest.as_ref().context("Missing modified hard link stamp")?;
                path_key(&mut encoded, &observation.path)?;
                encoded.push(1);
                stamp(&mut encoded, &observation.source);
                stamp(&mut encoded, dest);
            } else {
                continue;
            }
            paths.push(&encoded)?;
        }
        self.source_order.seek(SeekFrom::Start(start))?;
        if paths.is_empty() {
            Ok(None)
        } else {
            Ok(Some(paths.finish()?))
        }
    }

    pub(crate) fn refresh(
        self,
        dest: &Dir,
        visit: impl FnMut(Repair<'_>) -> Result<()>,
    ) -> Result<()> {
        let Self { scratch, mut source_order } = self;
        let mut builder = Builder::new(&scratch);
        let mut record = Vec::new();
        let mut previous = None;
        while read_record(&mut source_order, &mut record)? {
            let (_, mut observation) = source_record(&record)?;
            let first = first_member(&observation, &mut previous);
            let missing = !observation.present && !first;
            let path = &observation.path;
            let metadata = open_parent(dest, path)
                .and_then(|(parent, name)| parent.as_ref().unwrap_or(dest).symlink_metadata(name));
            match (missing, metadata) {
                (true, Err(error)) if error.kind() == io::ErrorKind::NotFound => (),
                (true, Ok(_)) => {
                    bail!("Deferred hard link destination appeared at {}", path.display())
                },
                (false, Ok(metadata)) => {
                    ensure!(
                        metadata.is_file(),
                        "Expected an installed regular file at {}",
                        path.display()
                    );
                    let current = Stamp::read(&metadata)?;
                    if let Some(old) = &observation.dest {
                        if first && observation.old_hash.is_some() {
                            ensure!(
                                !old.same_inode(&current),
                                "Expected a new hard link representative at {}",
                                path.display()
                            );
                            observation.old_hash = None;
                            observation.destination_attributes = None;
                        } else {
                            ensure!(
                                old.matches_except_ctime(&current),
                                "Hard link destination changed at {}",
                                path.display()
                            );
                        }
                    }
                    observation.present = true;
                    observation.dest = Some(current);
                },
                (_, Err(error)) => {
                    return Err(error).with_context(|| {
                        format!("Cannot observe hard link destination {}", path.display())
                    })
                },
            }
            builder.push(&observation)?;
        }
        drop(source_order);
        builder.finish()?.visit(visit)
    }

    fn visit(&mut self, mut visit: impl FnMut(Repair<'_>) -> Result<()>) -> Result<()> {
        let mut record = Vec::new();
        let mut pivot: Option<(bool, Observation)> = None;
        while read_record(&mut self.source_order, &mut record)? {
            let (rank, observation) = source_record(&record)?;
            if let Some((isolate, leader)) = &pivot {
                if inode(&leader.source) == inode(&observation.source) {
                    ensure!(
                        leader.source == observation.source,
                        "Source hard-link group changed since it was scanned at {}",
                        observation.path.display()
                    );
                    let same_dest = leader
                        .dest
                        .as_ref()
                        .zip(observation.dest.as_ref())
                        .is_some_and(|(a, b)| inode(a) == inode(b));
                    if *isolate || !same_dest {
                        visit(Repair::Join { member: &observation, pivot: leader })?;
                    }
                    continue;
                }
            }
            let isolate = rank == 2;
            if isolate {
                visit(Repair::Isolate(&observation))?;
            }
            pivot = Some((isolate, observation));
        }
        Ok(())
    }
}

fn check_separate_inodes(source: &mut Records, dest: &mut Records) -> Result<()> {
    let (mut current, mut record) = (Vec::new(), Vec::new());
    let mut has_source = read_record(source, &mut current)?;
    while has_source && read_record(dest, &mut record)? {
        let mut fields = record.as_slice();
        if take::<1>(&mut fields)? != [0] {
            break;
        }
        let dest_inode = take::<16>(&mut fields)?;
        while has_source {
            let source_inode = current.first_chunk::<16>().context("Missing source inode pair")?;
            if *source_inode == dest_inode {
                take::<1>(&mut fields)?;
                let observation = decode(fields)?;
                bail!(
                    "Source and destination share a selected regular inode at {:?}",
                    observation.path
                );
            }
            if *source_inode > dest_inode {
                break;
            }
            has_source = read_record(source, &mut current)?;
        }
    }
    Ok(())
}

fn first_member(observation: &Observation, previous: &mut Option<Inode>) -> bool {
    let source = inode(&observation.source);
    previous.replace(source) != Some(source)
}

fn defer(observation: &Observation, first: bool) -> bool {
    !first && (!observation.present || observation.old_hash.is_some())
}

pub(crate) fn copy_record(mut fields: &[u8]) -> Result<(PathBuf, Payload)> {
    let path = read_path(&mut fields)?;
    let policy = match take::<1>(&mut fields)?[0] {
        0 => Payload::Alias,
        1 => Payload::Replace(CopyStamps {
            source: read_stamp(&mut fields)?,
            dest: read_stamp(&mut fields)?,
        }),
        _ => bail!("Invalid hard link payload policy"),
    };
    ensure!(fields.is_empty(), "Trailing hard link payload data");
    Ok((path, policy))
}

fn inode(metadata: &Stamp) -> Inode {
    (metadata.device, metadata.inode)
}

fn key(out: &mut Vec<u8>, (device, inode): Inode) {
    out.extend_from_slice(&device.to_be_bytes());
    out.extend_from_slice(&inode.to_be_bytes());
}

fn encode(out: &mut Vec<u8>, observation: &Observation) -> Result<()> {
    path_key(out, &observation.path)?;
    stamp(out, &observation.source);
    if let Some(dest) = &observation.dest {
        ensure!(observation.present, "Regular destination observation is marked absent");
        out.push(if observation.old_hash.is_some() { 3 } else { 2 });
        stamp(out, dest);
        if let Some(hash) = &observation.old_hash {
            put_hash(out, hash);
        }
    } else {
        out.push(u8::from(observation.present));
    }
    out.push(u8::from(observation.destination_attributes.is_some()));
    if let Some(attributes) = &observation.destination_attributes {
        put_hash(out, attributes);
    }
    Ok(())
}

fn decode(mut fields: &[u8]) -> Result<Observation> {
    let path = read_path(&mut fields)?;
    let source = read_stamp(&mut fields)?;
    let (present, dest, old_hash) = match take::<1>(&mut fields)?[0] {
        0 => (false, None, None),
        1 => (true, None, None),
        2 => (true, Some(read_stamp(&mut fields)?), None),
        3 => (true, Some(read_stamp(&mut fields)?), Some(read_hash(&mut fields)?)),
        _ => bail!("Invalid destination hard-link stamp"),
    };
    let destination_attributes = match take::<1>(&mut fields)? {
        [0] => None,
        [1] => Some(read_hash(&mut fields)?),
        _ => bail!("Invalid hard-link file metadata observation"),
    };
    ensure!(fields.is_empty(), "Trailing hard-link observation");
    Ok(Observation {
        path,
        source,
        present,
        dest,
        old_hash,
        destination_attributes,
    })
}

fn source_record(mut fields: &[u8]) -> Result<(u8, Observation)> {
    take::<16>(&mut fields)?;
    let [rank] = take::<1>(&mut fields)?;
    ensure!(rank <= 3, "Invalid hard-link representative rank");
    Ok((rank, decode(fields)?))
}
