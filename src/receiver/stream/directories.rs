mod apply;

use std::ffi::OsString;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;

use super::{expect_reply, open_parent, validate_path, Entry, Receiver, Stamp, MAX_PATH_BYTES};
#[cfg(target_os = "linux")]
use crate::disk_plan::directory_permissions::Policy;
use crate::disk_plan::{path_key, read_path, read_stamp, read_timestamp, stamp, take, timestamp};
use crate::tape::{read_record, Records, Scratch, Sort};
use crate::walk::{ignore_witness, IgnoreWitness};

const MAX_PLAN_BYTES: usize = 1024 * 1024 * 1024;
const TIMESTAMP_BYTES: usize = 13;
const OPAQUE: u8 = 1;
const REPEAT_POLICY: u8 = 2;
const PROOF: &[u8; 12] = b"DIRECTORIES\n";
const DONE: &[u8; 8] = b"DIRDONE\n";

pub(super) struct SourceBuilder {
    order: Sort,
    bytes: Vec<u8>,
    wire_bytes: usize,
    permissions: bool,
    prove_rules: bool,
}

impl SourceBuilder {
    pub(super) fn new(scratch: &Scratch, permissions: bool, prove_rules: bool) -> Self {
        Self {
            order: Sort::new(scratch),
            bytes: Vec::new(),
            wire_bytes: 0,
            permissions,
            prove_rules,
        }
    }

    pub(super) fn push(
        &mut self,
        root: &Dir,
        path: &Path,
        witness: &Stamp,
        opaque: bool,
        rules: Option<IgnoreWitness>,
    ) -> Result<()> {
        validate_path(path)?;
        let len = path.as_os_str().len();
        ensure!(len <= MAX_PATH_BYTES, "Directory path exceeds the session limit");
        self.bytes.clear();
        path_key(&mut self.bytes, path)?;
        self.bytes.push(u8::from(opaque));
        stamp(&mut self.bytes, witness);
        if self.prove_rules {
            for rule in rules.context("Missing source ignore witness")? {
                self.bytes.push(u8::from(rule.is_some()));
                if let Some(rule) = rule {
                    stamp(&mut self.bytes, &rule);
                }
            }
        }
        let policy_start = self.bytes.len();
        if self.permissions {
            #[cfg(target_os = "linux")]
            {
                let file = open_directory(root, path)?.open(".")?.into_std();
                let policy = Policy::read(&file)?;
                ensure!(
                    Stamp::from_metadata(&file.metadata()?)? == *witness,
                    "Source directory changed while reading permissions at {path:?}"
                );
                policy.encode(&mut self.bytes)?;
            }
            #[cfg(not(target_os = "linux"))]
            bail!("SSH directory permissions require Linux");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = root;
        self.wire_bytes += 2 + len + 1 + TIMESTAMP_BYTES + (self.bytes.len() - policy_start);
        ensure!(
            self.wire_bytes <= MAX_PLAN_BYTES,
            "Directory declarations exceed the wire budget"
        );
        self.order.push(&self.bytes)?;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<DirectorySource> {
        let mut records = self.order.finish()?;
        let start = records.stream_position()?;
        Ok(DirectorySource {
            records,
            start,
            bytes: Vec::new(),
            permissions: self.permissions,
            prove_rules: self.prove_rules,
        })
    }
}

pub(super) struct DirectorySource {
    records: Records,
    start: u64,
    bytes: Vec<u8>,
    pub(super) permissions: bool,
    prove_rules: bool,
}

impl DirectorySource {
    pub(super) fn declare(&mut self, root: &Dir, output: &mut impl Write) -> Result<()> {
        let mut encoded = Vec::new();
        let mut previous = Vec::new();
        self.visit(root, |path, witness, opaque, policy| {
            let path = path.as_os_str().as_bytes();
            encoded.clear();
            encoded.extend_from_slice(&u16::try_from(path.len())?.to_be_bytes());
            encoded.extend_from_slice(path);
            let repeat = !policy.is_empty() && previous == policy;
            let scope = u8::from(opaque) | (u8::from(repeat) * REPEAT_POLICY);
            encoded.push(scope);
            timestamp(&mut encoded, witness.mtime);
            if !repeat {
                encoded.extend_from_slice(policy);
                previous.clear();
                previous.extend_from_slice(policy);
            }
            output.write_all(&encoded)?;
            Ok(())
        })?;
        output.write_all(&0u16.to_be_bytes())?;
        Ok(())
    }

    pub(super) fn finish(
        &mut self,
        root: &Dir,
        requests: &mut impl Write,
        replies: &mut impl Read,
    ) -> Result<()> {
        self.verify(root)?;
        requests.write_all(PROOF)?;
        requests.flush()?;
        expect_reply(replies, DONE)
    }

    pub(super) fn verify(&mut self, root: &Dir) -> Result<()> {
        self.visit(root, |_, _, _, _| Ok(()))
    }

    fn visit(
        &mut self,
        root: &Dir,
        mut visit: impl FnMut(&Path, &Stamp, bool, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.records.seek(SeekFrom::Start(self.start))?;
        while read_record(&mut self.records, &mut self.bytes)? {
            let mut row = self.bytes.as_slice();
            let path = read_path(&mut row)?;
            let opaque = read_flag(&mut row)?;
            let witness = read_stamp(&mut row)?;
            let dir = open_directory(root, &path)
                .with_context(|| format!("Cannot revalidate source directory {path:?}"))?;
            ensure!(
                Stamp::read(&dir.dir_metadata()?)? == witness,
                "Source directory changed at {path:?}"
            );
            if self.prove_rules {
                let mut expected = [None, None, None];
                for rule in &mut expected {
                    if read_flag(&mut row)? {
                        *rule = Some(read_stamp(&mut row)?);
                    }
                }
                ensure!(
                    ignore_witness(&dir)? == expected,
                    "Source ignore rules changed at {path:?}"
                );
            }
            ensure!(self.permissions != row.is_empty(), "Invalid source directory metadata");
            visit(&path, &witness, opaque, row)?;
        }
        Ok(())
    }
}

pub(super) struct PlanBuilder {
    order: Sort,
    bytes: Vec<u8>,
    decoded: usize,
    scratch: Scratch,
    permissions: bool,
}

impl PlanBuilder {
    pub(super) fn read(
        scratch: &Scratch,
        input: &mut impl Read,
        permissions: bool,
    ) -> Result<Self> {
        let mut plan = Self {
            order: Sort::new(scratch),
            bytes: Vec::new(),
            decoded: 0,
            scratch: scratch.clone(),
            permissions,
        };
        let mut remaining = MAX_PLAN_BYTES;
        #[cfg(target_os = "linux")]
        let mut previous = None::<Vec<u8>>;
        loop {
            let mut length = [0; 2];
            input.read_exact(&mut length)?;
            let len = usize::from(u16::from_be_bytes(length));
            if len == 0 {
                return Ok(plan);
            }
            ensure!(len <= MAX_PATH_BYTES, "Directory path exceeds the session limit");
            remaining = remaining
                .checked_sub(2 + len + 1 + TIMESTAMP_BYTES)
                .context("Directory declarations exceed the wire budget")?;
            let mut path = vec![0; len];
            input.read_exact(&mut path)?;
            let path = PathBuf::from(OsString::from_vec(path));
            validate_path(&path)?;
            let mut metadata = [0; 1 + TIMESTAMP_BYTES];
            input.read_exact(&mut metadata)?;
            let mut encoded = metadata.as_slice();
            let flags = take::<1>(&mut encoded)?[0];
            let allowed = OPAQUE | if permissions { REPEAT_POLICY } else { 0 };
            ensure!(flags & !allowed == 0, "Invalid directory scope flag");
            let opaque = flags & OPAQUE != 0;
            let mtime = read_timestamp(&mut encoded)?;
            #[cfg(target_os = "linux")]
            let policy = if permissions {
                if flags & REPEAT_POLICY == 0 {
                    previous = Some(Policy::read_encoded(input, &mut remaining)?);
                }
                Some(previous.as_ref().context("Missing previous directory policy")?.clone())
            } else {
                None
            };
            #[cfg(not(target_os = "linux"))]
            let policy = {
                ensure!(!permissions, "SSH directory permissions require Linux");
                None
            };
            plan.push(&path, Kind::Directory { mtime, opaque, policy })?;
        }
    }

    pub(super) fn leaf(&mut self, entry: &Entry) -> Result<()> {
        let kind = match entry {
            Entry::File(_) => Kind::File,
            Entry::Link(_) => Kind::Link,
        };
        self.push(entry.path(), kind)
    }

    fn push(&mut self, path: &Path, kind: Kind) -> Result<()> {
        self.bytes.clear();
        path_key(&mut self.bytes, path)?;
        match kind {
            Kind::Directory { mtime, opaque, policy } => {
                self.bytes.extend_from_slice(&[0, u8::from(opaque)]);
                timestamp(&mut self.bytes, mtime);
                if let Some(policy) = policy {
                    self.bytes.extend_from_slice(&policy);
                }
            },
            Kind::File => self.bytes.push(1),
            Kind::Link => self.bytes.push(2),
        }
        self.decoded += self.bytes.len() + 4;
        ensure!(self.decoded <= MAX_PLAN_BYTES, "Directory plan exceeds its decoded budget");
        self.order.push(&self.bytes)?;
        Ok(())
    }

    pub(super) fn finish(self, root: &Dir) -> Result<Plan> {
        let mut records = self.order.finish()?;
        let start = records.stream_position()?;
        let mut plan = Plan {
            records,
            start,
            bytes: self.bytes,
            scratch: self.scratch,
            permissions: self.permissions,
        };
        let mut previous = None::<PathBuf>;
        let mut parents = Vec::<PathBuf>::new();
        while let Some(row) = plan.next()? {
            ensure!(
                previous.as_ref().is_none_or(|last| last < &row.path),
                "Duplicate directory or file declaration at {:?}",
                row.path
            );
            while parents.last().is_some_and(|path| !row.path.starts_with(path)) {
                parents.pop();
            }
            let parent = parents.last().map_or_else(|| Path::new(""), PathBuf::as_path);
            ensure!(
                row.path.parent() == Some(parent),
                "Missing parent directory declaration for {:?}",
                row.path
            );
            if matches!(row.kind, Kind::Directory { .. }) {
                match open_directory(root, &row.path) {
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Cannot open destination directory {:?}", row.path)
                        });
                    },
                }
                parents.push(row.path.clone());
            }
            previous = Some(row.path);
        }
        plan.rewind()?;
        Ok(plan)
    }
}

pub(super) struct Plan {
    scratch: Scratch,
    records: Records,
    start: u64,
    bytes: Vec<u8>,
    permissions: bool,
}

impl Plan {
    pub(super) fn rewind(&mut self) -> Result<()> {
        self.records.seek(SeekFrom::Start(self.start))?;
        Ok(())
    }

    fn next(&mut self) -> Result<Option<Row>> {
        if !read_record(&mut self.records, &mut self.bytes)? {
            return Ok(None);
        }
        let mut record = self.bytes.as_slice();
        let path = read_path(&mut record)?;
        let kind = match take::<1>(&mut record)?[0] {
            0 => {
                let opaque = read_flag(&mut record)?;
                let mtime = read_timestamp(&mut record)?;
                let policy = if self.permissions {
                    let bytes = record.to_vec();
                    record = &[];
                    Some(bytes)
                } else {
                    None
                };
                Kind::Directory { mtime, opaque, policy }
            },
            1 => Kind::File,
            2 => Kind::Link,
            _ => bail!("Unknown directory plan row type"),
        };
        ensure!(record.is_empty(), "Trailing directory plan metadata");
        Ok(Some(Row { path, kind }))
    }

    pub(super) fn next_path(&mut self) -> Result<Option<(PathBuf, bool)>> {
        Ok(self
            .next()?
            .map(|entry| (entry.path, matches!(entry.kind, Kind::Directory { .. }))))
    }

    pub(super) fn apply(
        &mut self,
        receiver: &mut Receiver,
        checkpoint: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        apply::apply(receiver, self, checkpoint)
    }
}

struct Row {
    path: PathBuf,
    kind: Kind,
}

enum Kind {
    Directory {
        mtime: SystemTime,
        opaque: bool,
        policy: Option<Vec<u8>>,
    },
    File,
    Link,
}

pub(super) fn await_proof(input: &mut impl Read) -> Result<()> {
    expect_reply(input, PROOF)
}

pub(super) fn done(output: &mut impl Write) -> Result<()> {
    output.write_all(DONE)?;
    output.flush()?;
    Ok(())
}

pub(super) fn open_directory(root: &Dir, path: &Path) -> io::Result<Dir> {
    use cap_fs_ext::DirExt;

    let (parent, name) = open_parent(root, path)?;
    parent.as_ref().unwrap_or(root).open_dir_nofollow(name)
}

fn read_flag(input: &mut &[u8]) -> Result<bool> {
    match take::<1>(input)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => bail!("Invalid directory scope flag"),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::UNIX_EPOCH;

    use cap_std::ambient_authority;

    use super::*;

    fn declaration(output: &mut Vec<u8>, name: u8, flags: u8) {
        output.extend_from_slice(&[0, 1, name, flags]);
        timestamp(output, UNIX_EPOCH);
    }

    #[test]
    fn consecutive_directories_can_share_exact_policy() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        let scratch = Scratch::new(temp.path().join("scratch"), [temp.path()]);
        let policy = [1, 232, 0, 0, 0, 0];
        let mut wire = Vec::new();
        declaration(&mut wire, b'a', 0);
        wire.extend_from_slice(&policy);
        declaration(&mut wire, b'b', REPEAT_POLICY | OPAQUE);
        wire.extend_from_slice(&[0, 0]);

        let mut plan = PlanBuilder::read(&scratch, &mut wire.as_slice(), true)?.finish(&root)?;
        for (path, opaque) in [("a", false), ("b", true)] {
            let item = plan.next()?.context("Missing fixture directory")?;
            assert_eq!(item.path, Path::new(path));
            match item.kind {
                Kind::Directory { mtime, opaque: seen, policy: Some(bytes) } => {
                    assert_eq!(
                        (mtime, seen, bytes.as_slice()),
                        (UNIX_EPOCH, opaque, policy.as_slice())
                    );
                },
                _ => panic!("Missing fixture policy"),
            }
        }
        assert!(plan.next()?.is_none());
        Ok(())
    }

    #[test]
    fn repeat_requires_a_previous_policy_and_permissions_profile() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let scratch = Scratch::new(temp.path().join("scratch"), [temp.path()]);
        let mut wire = Vec::new();
        declaration(&mut wire, b'a', REPEAT_POLICY);
        wire.extend_from_slice(&[0, 0]);

        for (permissions, expected) in [(true, "previous directory policy"), (false, "scope flag")]
        {
            let error = PlanBuilder::read(&scratch, &mut wire.as_slice(), permissions)
                .err()
                .context("Unexpectedly accepted a directory repeat")?;
            assert!(error.to_string().contains(expected), "{error}");
        }
        Ok(())
    }
}
