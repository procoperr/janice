mod apply;

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;

use super::batch::compact::retained_prefix;
use super::{
    directories, expect_reply, lock_receiver, validate_path, Directories, PreparedSession, Stamp,
    MAX_PATH_BYTES,
};
use crate::disk_plan::{path_key, read_path, read_stamp, stamp, take};
use crate::receiver::{open_parent, source_has_path};
use crate::tape::{read_record, Records, Scratch, Sort};
use crate::walk::{self, DeleteRules, IgnoreWitness};

const WINDOW: usize = 256;
const PATH_PREFIX: u8 = 1 << 4;
const MAX_BYTES: usize = 1024 * 1024 * 1024;
const AUTHORIZE: &[u8; 7] = b"DELETE\n";
const COMPLETE: &[u8; 8] = b"DELDONE\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File = 0,
    Link = 1,
    Directory = 2,
}

impl Kind {
    fn read(value: u8, links: bool) -> Result<Self> {
        match value {
            0 => Ok(Self::File),
            1 if links => Ok(Self::Link),
            2 => Ok(Self::Directory),
            _ => bail!("Invalid removal entry type"),
        }
    }

    fn matches(self, metadata: &cap_std::fs::Metadata) -> bool {
        match self {
            Self::File => metadata.is_file(),
            Self::Link => metadata.is_symlink(),
            Self::Directory => metadata.is_dir(),
        }
    }
}

struct Candidate {
    path: PathBuf,
    stamp: Stamp,
    parent: Stamp,
    kind: Kind,
}

impl Candidate {
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        path_key(out, &self.path)?;
        out.push(self.kind as u8);
        stamp(out, &self.stamp);
        stamp(out, &self.parent);
        Ok(())
    }

    fn decode(mut bytes: &[u8]) -> Result<Self> {
        let path = read_path(&mut bytes)?;
        let kind = Kind::read(take::<1>(&mut bytes)?[0], true)?;
        let stamp = read_stamp(&mut bytes)?;
        let parent = read_stamp(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing removal observation");
        Ok(Self { path, stamp, parent, kind })
    }

    fn observe(root: &Dir, path: PathBuf, kind: Kind) -> Result<Self> {
        let (parent, name) = open_parent(root, &path)?;
        let parent = parent.as_ref().unwrap_or(root);
        let stamp = {
            let item = parent.symlink_metadata(name)?;
            ensure!(kind.matches(&item), "Destination entry changed at {path:?}");
            Stamp::read(&item)?
        };
        let parent = Stamp::read(&parent.dir_metadata()?)?;
        Ok(Self { path, stamp, parent, kind })
    }
}

fn verify_omitted_path(root: &Dir, path: &Path, directory: bool) -> Result<()> {
    let check = || -> io::Result<bool> {
        let (parent, name) = open_parent(root, path)?;
        let parent = parent.as_ref().unwrap_or(root);
        parent.symlink_metadata(name)?;
        for entry in parent.entries()? {
            if entry?.file_name() == name {
                return Ok(true);
            }
        }
        Ok(false)
    };
    match check() {
        Ok(true) => Ok(()),
        Err(error) if directory && error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(false) => bail!("Destination name differs from the source spelling at {path:?}"),
        Err(error) => Err(error)
            .with_context(|| format!("Cannot verify an exact destination name at {path:?}")),
    }
}

fn candidates(
    root: &Dir,
    root_stamp: &Stamp,
    plan: &mut directories::Plan,
    scratch: &Scratch,
    links: bool,
) -> Result<Records> {
    let names = RefCell::new((Sort::new(scratch), Vec::new(), 0usize));
    let record = |path: PathBuf, kind: Kind| -> Result<()> {
        ensure!(path.as_os_str().len() <= MAX_PATH_BYTES, "Removal path exceeds session limit");
        let mut state = names.try_borrow_mut().context("Removal scan state is unavailable")?;
        let (sort, bytes, budget) = &mut *state;
        bytes.clear();
        path_key(bytes, &path)?;
        bytes.push(kind as u8);
        *budget += bytes.len() + 4;
        ensure!(*budget <= MAX_BYTES, "Removal scan exceeds its byte budget");
        sort.push(bytes)?;
        Ok(())
    };
    walk::visit_leaves(
        root,
        &[],
        links,
        |path, link| record(path, if link { Kind::Link } else { Kind::File }),
        Some(|path, _: Stamp, _, _: Option<IgnoreWitness>| record(path, Kind::Directory)),
        false,
    )?;
    let (sort, mut bytes, _) = names.into_inner();
    let mut names = sort.finish()?;
    let mut budget = 0usize;
    let mut candidates = Sort::new(scratch);
    plan.rewind()?;
    let mut declared = plan.next_path()?;
    while read_record(&mut names, &mut bytes)? {
        let mut data = bytes.as_slice();
        let path = read_path(&mut data)?;
        while declared.as_ref().is_some_and(|(known, _)| known < &path) {
            let (known, directory) = declared.take().context("Missing directory plan name")?;
            verify_omitted_path(root, &known, directory)?;
            declared = plan.next_path()?;
        }
        if declared.as_ref().is_some_and(|(known, _)| known == &path) {
            declared = plan.next_path()?;
            continue;
        }
        let kind = Kind::read(take::<1>(&mut data)?[0], links)?;
        let candidate = Candidate::observe(root, path, kind)?;
        if candidate.stamp.device != root_stamp.device
            || candidate.parent.device != root_stamp.device
        {
            continue;
        }
        bytes.clear();
        candidate.encode(&mut bytes)?;
        budget += bytes.len() + 4;
        ensure!(budget <= MAX_BYTES, "Removal plan exceeds its byte budget");
        candidates.push(&bytes)?;
    }
    ensure!(
        Stamp::read(&root.dir_metadata()?)? == *root_stamp,
        "Destination root changed during scan"
    );
    Ok(candidates.finish()?)
}

pub(super) fn receive(
    directories: &Directories,
    plan: &mut directories::Plan,
    scratch: &Scratch,
    options: super::ReceiveOptions,
    input: &mut impl Read,
    output: &mut impl Write,
    checkpoint: &mut impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let (mut planned, root_stamp) = {
        let receiver = lock_receiver(directories)?;
        let root = receiver.directory();
        let root_stamp = Stamp::read(&root.dir_metadata()?)?;
        (candidates(root, &root_stamp, plan, scratch, options.links)?, root_stamp)
    };
    let mut approved = Sort::new(scratch);
    let mut bytes = Vec::new();
    let mut window = Vec::with_capacity(WINDOW);
    let mut previous = Vec::new();
    loop {
        while window.len() < WINDOW && read_record(&mut planned, &mut bytes)? {
            window.push(Candidate::decode(&bytes)?);
        }
        output.write_all(&u16::try_from(window.len())?.to_be_bytes())?;
        for entry in &window {
            let path = entry.path.as_os_str().as_bytes();
            let prefix = retained_prefix(&previous, path);
            let flags = (entry.kind as u8) | if prefix == 0 { 0 } else { PATH_PREFIX };
            output.write_all(&u16::try_from(path.len() - prefix)?.to_be_bytes())?;
            output.write_all(&[flags])?;
            if prefix != 0 {
                output.write_all(&u16::try_from(prefix)?.to_be_bytes())?;
            }
            output.write_all(&path[prefix..])?;
            previous.clear();
            previous.extend_from_slice(path);
        }
        output.flush()?;
        if window.is_empty() {
            break;
        }
        let mut ballot = [0; WINDOW.div_ceil(8)];
        let valid = &mut ballot[..window.len().div_ceil(8)];
        input.read_exact(valid)?;
        if window.len() % 8 != 0 {
            ensure!(
                valid[valid.len() - 1] >> (window.len() % 8) == 0,
                "Invalid removal authorization"
            );
        }
        for (index, entry) in window.drain(..).enumerate() {
            if valid[index / 8] & (1 << (index % 8)) != 0 {
                bytes.clear();
                entry.encode(&mut bytes)?;
                approved.push(&bytes)?;
            }
        }
    }
    drop(planned);
    expect_reply(input, AUTHORIZE)?;

    let mut approved = approved.finish()?;
    let start = approved.stream_position()?;
    let mut receiver = lock_receiver(directories)?;
    let root = receiver.directory();
    ensure!(
        Stamp::read(&root.dir_metadata()?)? == root_stamp,
        "Destination root changed before removal"
    );
    let mut policy = DeleteRules::new(&[])?;
    while read_record(&mut approved, &mut bytes)? {
        let entry = Candidate::decode(&bytes)?;
        ensure!(
            policy.allows(root, &entry.path, entry.kind == Kind::Directory)?,
            "Destination removal policy changed at {:?}",
            entry.path
        );
        let current = Candidate::observe(root, entry.path.clone(), entry.kind)?;
        ensure!(
            entry.stamp == current.stamp && entry.parent == current.parent,
            "Destination changed before removal at {:?}",
            entry.path
        );
    }
    approved.seek(SeekFrom::Start(start))?;
    let deleted = apply::apply(
        &mut receiver,
        scratch,
        || {
            if read_record(&mut approved, &mut bytes)? {
                Ok(Some(Candidate::decode(&bytes)?))
            } else {
                Ok(None)
            }
        },
        options.directory_permissions,
        checkpoint,
    )?;
    drop(receiver);
    output.write_all(COMPLETE)?;
    output.write_all(&u64::try_from(deleted)?.to_be_bytes())?;
    output.flush()?;
    Ok(())
}

pub(super) struct Source {
    pub(super) scratch: Scratch,
    pub(super) excludes: Vec<String>,
    pub(super) root: Stamp,
    pub(super) root_rules: IgnoreWitness,
    pub(super) directory_times: bool,
}

pub(super) fn send(
    source: &mut PreparedSession,
    requests: &mut impl Write,
    replies: &mut impl Read,
) -> Result<u64> {
    let configuration = source.deletion.as_ref().context("Missing removal configuration")?;
    let mut approved = Sort::new(&configuration.scratch);
    let mut policy = DeleteRules::new(&configuration.excludes)?;
    let mut remaining = MAX_BYTES;
    let mut previous = None::<PathBuf>;
    let mut bytes = Vec::new();
    let mut approvals = 0u64;
    let root = source.source();
    loop {
        let mut count = [0; 2];
        replies.read_exact(&mut count)?;
        let count = usize::from(u16::from_be_bytes(count));
        if count == 0 {
            break;
        }
        ensure!(count <= WINDOW, "Removal authorization window exceeds its limit");
        let mut ballot = [0u8; WINDOW.div_ceil(8)];
        for index in 0..count {
            let mut fixed = [0; 3];
            replies.read_exact(&mut fixed)?;
            let suffix = usize::from(u16::from_be_bytes([fixed[0], fixed[1]]));
            let previous_path = previous.as_ref().map_or(&[][..], |p| p.as_os_str().as_bytes());
            let prefix = if fixed[2] & PATH_PREFIX != 0 {
                let mut field = [0; 2];
                replies.read_exact(&mut field)?;
                usize::from(u16::from_be_bytes(field))
            } else {
                0
            };
            let len = prefix + suffix;
            ensure!(
                prefix <= previous_path.len() && (1..=MAX_PATH_BYTES).contains(&len),
                "Invalid removal path length"
            );
            remaining = remaining
                .checked_sub(5 + len)
                .context("Removal requests exceed the decoded byte budget")?;
            bytes.clear();
            bytes.extend_from_slice(&previous_path[..prefix]);
            bytes.resize(len, 0);
            replies.read_exact(&mut bytes[prefix..])?;
            let path = PathBuf::from(OsString::from_vec(std::mem::take(&mut bytes)));
            validate_path(&path)?;
            ensure!(
                previous.as_ref().is_none_or(|last| last < &path),
                "Removal paths must be unique and sorted"
            );
            let kind = Kind::read(fixed[2] & !PATH_PREFIX, source.links)?;
            if eligible(root, &mut policy, &path, kind)? {
                path_key(&mut bytes, &path)?;
                bytes.push(kind as u8);
                approved.push(&bytes)?;
                bytes.clear();
                ballot[index / 8] |= 1 << (index % 8);
                approvals += 1;
            }
            previous = Some(path);
        }
        requests.write_all(&ballot[..count.div_ceil(8)])?;
        requests.flush()?;
    }

    let mut approved = approved.finish()?;
    let mut fresh = DeleteRules::new(&configuration.excludes)?;
    while read_record(&mut approved, &mut bytes)? {
        let mut entry = bytes.as_slice();
        let path = read_path(&mut entry)?;
        let kind = Kind::read(take::<1>(&mut entry)?[0], source.links)?;
        ensure!(
            eligible(root, &mut fresh, &path, kind)?,
            "Source changed before removal authorization at {path:?}"
        );
    }
    ensure!(
        Stamp::read(&root.dir_metadata()?)? == configuration.root
            && walk::ignore_witness(root)? == configuration.root_rules,
        "Source root or its ignore rules changed before removal authorization"
    );
    super::topology::verify_source_entries(source)?;
    let (root, directories) =
        source.directory_source().context("Missing source directory proof")?;
    directories.verify(root)?;
    requests.write_all(AUTHORIZE)?;
    requests.flush()?;
    expect_reply(replies, COMPLETE)?;
    let mut result = [0; 8];
    replies.read_exact(&mut result)?;
    let deleted = u64::from_be_bytes(result);
    ensure!(deleted <= approvals, "Receiver reported extra deletions");
    Ok(deleted)
}

fn eligible(root: &Dir, policy: &mut DeleteRules, path: &Path, kind: Kind) -> Result<bool> {
    Ok(policy.allows(root, path, kind == Kind::Directory)?
        && !source_has_path(root, path)
            .with_context(|| format!("Cannot check source path {path:?}"))?)
}
