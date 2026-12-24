//! Linux regular file metadata on opened inodes.
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use anyhow::{ensure, Context, Result};
use rustix::fs::{fgetxattr, flistxattr, fremovexattr, fsetxattr, XattrFlags};
use rustix::io::Errno;

use crate::disk_plan::directory_permissions::basic_acl;
use crate::hash::{ContentHash, Hasher};
use crate::links::Stamp;
use crate::paired::FileWitness;

const ACL: &[u8] = b"system.posix_acl_access";
const XATTR_LIMIT: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct Attributes {
    names: Vec<u8>,
    value: Vec<u8>,
}

impl Attributes {
    pub(crate) fn observe(&mut self, file: &File, stamp: Stamp) -> Result<FileWitness> {
        let attributes = self.digest(file)?;
        check_stamp(file, &stamp)?;
        Ok(FileWitness { stamp, attributes })
    }

    pub(crate) fn verify(
        &mut self,
        file: &File,
        stamp: &Stamp,
        expected: &ContentHash,
    ) -> Result<()> {
        ensure!(self.digest(file)? == *expected, "File ACL or extended attributes changed");
        check_stamp(file, stamp)
    }

    pub(crate) fn install(
        &mut self,
        source: &File,
        stage: &File,
        stamp: &Stamp,
        expected: Option<&ContentHash>,
    ) -> Result<()> {
        check_stamp(source, stamp)?;
        self.prepare_stage(stage)?;
        let mut digest = Hasher::new();
        visit(source, &mut self.names, &mut self.value, managed, |name, value| {
            feed(&mut digest, name, value);
            if name != ACL {
                fsetxattr(stage, OsStr::from_bytes(name), value, XattrFlags::empty())?;
            }
            Ok(())
        })?;
        let acl = read(source, ACL, &mut self.value)?.map(<[u8]>::to_vec);
        self.apply_access(stage, stamp.mode & 0o777, acl.as_deref())?;
        let source_attributes = digest.finalize();
        if let Some(expected) = expected {
            ensure!(source_attributes == *expected, "Source file attributes changed");
        }
        check_stamp(source, stamp)?;
        ensure!(
            self.digest(stage)? == source_attributes
                && stage.metadata()?.mode() & 0o7777 == stamp.mode & 0o777,
            "Cannot reproduce the file attributes and permissions"
        );
        Ok(())
    }

    fn prepare_stage(&mut self, stage: &File) -> Result<()> {
        if stage.metadata()?.mode() & 0o7777 != 0o600 {
            stage.set_permissions(Permissions::from_mode(0o600))?;
        }
        let staged_names = list(stage, &mut self.names)?;
        for name in staged_names.into_iter().filter(|name| name.starts_with(b"user.")) {
            fremovexattr(stage, OsStr::from_bytes(name))?;
        }
        Ok(())
    }

    fn apply_access(&mut self, stage: &File, mode: u32, acl: Option<&[u8]>) -> Result<()> {
        if let Some(acl) = acl {
            fsetxattr(stage, OsStr::from_bytes(ACL), acl, XattrFlags::empty())?;
        } else if read(stage, ACL, &mut self.value)?.is_some() {
            fsetxattr(stage, OsStr::from_bytes(ACL), &basic_acl(mode), XattrFlags::empty())?;
        }
        if stage.metadata()?.mode() & 0o7777 != mode {
            stage.set_permissions(Permissions::from_mode(mode))?;
        }
        Ok(())
    }

    #[cfg(feature = "blake3")]
    pub(crate) fn send(
        &mut self,
        source: &File,
        stamp: &Stamp,
        output: &mut impl std::io::Write,
    ) -> Result<()> {
        check_stamp(source, stamp)?;
        visit(source, &mut self.names, &mut self.value, managed, |name, value| {
            output.write_all(&u16::try_from(name.len())?.to_be_bytes())?;
            output.write_all(&(value.len() as u32).to_be_bytes())?;
            output.write_all(name)?;
            output.write_all(value)?;
            Ok(())
        })?;
        check_stamp(source, stamp)?;
        output.write_all(&[0; 2])?;
        Ok(())
    }

    #[cfg(feature = "blake3")]
    pub(crate) fn receive(
        &mut self,
        stage: &File,
        mode: u32,
        expected: &[u8; 32],
        input: &mut impl std::io::Read,
    ) -> Result<()> {
        ensure!(
            rustix::process::geteuid().as_raw() == 0 || mode & 0o400 != 0,
            "Preserved file permissions must retain owner read access"
        );
        self.prepare_stage(stage)?;
        let mut previous = Vec::new();
        let mut remaining = XATTR_LIMIT;
        let mut acl = None;
        let mut digest = Hasher::new();
        loop {
            let mut length = [0; 2];
            input.read_exact(&mut length)?;
            let length = usize::from(u16::from_be_bytes(length));
            if length == 0 {
                break;
            }
            ensure!(length <= 255, "Attribute name exceeds the Linux limit");
            remaining = remaining
                .checked_sub(length + 1)
                .context("Attribute names exceed the Linux list limit")?;
            let mut value_length = [0; 4];
            input.read_exact(&mut value_length)?;
            let count = u32::from_be_bytes(value_length) as usize;
            ensure!(count <= XATTR_LIMIT, "Extended attribute exceeds the Linux value limit");
            self.names.resize(length, 0);
            input.read_exact(&mut self.names)?;
            let name = self.names.as_slice();
            ensure!(
                managed(name)
                    && name != b"user."
                    && !name.contains(&0)
                    && previous.as_slice() < name,
                "Invalid or disordered managed attribute name"
            );
            self.value.resize(count, 0);
            input.read_exact(&mut self.value)?;
            feed(&mut digest, name, &self.value);
            if name == ACL {
                acl = Some(self.value.clone());
            } else {
                fsetxattr(stage, OsStr::from_bytes(name), &self.value, XattrFlags::empty())?;
            }
            previous.clear();
            previous.extend_from_slice(name);
        }
        ensure!(
            digest.finalize().as_bytes() == expected,
            "Received file metadata differs from the declaration"
        );
        self.apply_access(stage, mode, acl.as_deref())?;
        ensure!(
            self.digest(stage)?.as_bytes() == expected && stage.metadata()?.mode() & 0o7777 == mode,
            "Cannot reproduce the received file attributes and permissions"
        );
        Ok(())
    }

    pub(crate) fn protect_unmanaged(&mut self, live: &File, stage: &File) -> Result<()> {
        let protected = |file: &File, names: &mut Vec<u8>, value: &mut Vec<u8>| {
            let mut hasher = Hasher::new();
            visit(
                file,
                names,
                value,
                |key| !managed(key),
                |key, value| {
                    feed(&mut hasher, key, value);
                    Ok(())
                },
            )?;
            Ok::<_, anyhow::Error>(hasher.finalize())
        };
        let before = protected(live, &mut self.names, &mut self.value)?;
        let after = protected(stage, &mut self.names, &mut self.value)?;
        ensure!(before == after, "Cannot replace a file with different unmanaged attributes");
        Ok(())
    }

    fn digest(&mut self, file: &File) -> Result<ContentHash> {
        let mut digest = Hasher::new();
        visit(file, &mut self.names, &mut self.value, managed, |name, value| {
            feed(&mut digest, name, value);
            Ok(())
        })?;
        Ok(digest.finalize())
    }
}

fn feed(digest: &mut Hasher, name: &[u8], value: &[u8]) {
    digest.update_chunk(&(name.len() as u32).to_be_bytes());
    digest.update_chunk(name);
    digest.update_chunk(&(value.len() as u32).to_be_bytes());
    digest.update_chunk(value);
}

fn managed(name: &[u8]) -> bool {
    name.starts_with(b"user.") || name == ACL
}

fn check_stamp(file: &File, expected: &Stamp) -> Result<()> {
    ensure!(
        Stamp::from_metadata(&file.metadata()?)? == *expected,
        "File changed while its ACL or extended attributes were read"
    );
    Ok(())
}

fn visit(
    file: &File,
    names: &mut Vec<u8>,
    buffer: &mut Vec<u8>,
    select: impl Fn(&[u8]) -> bool,
    mut action: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    for name in list(file, names)?.into_iter().filter(|name| select(name)) {
        let value =
            read(file, name, buffer)?.context("An observed extended attribute disappeared")?;
        action(name, value)?;
    }
    Ok(())
}

fn list<'a>(file: &File, names: &'a mut Vec<u8>) -> Result<Vec<&'a [u8]>> {
    let Some(names) = read_buffer(names, |buffer| flistxattr(file, buffer))? else {
        return Ok(Vec::new());
    };
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let names = names.strip_suffix(&[0]).context("Invalid extended attribute name list")?;
    let mut keys: Vec<_> = names.split(|byte| *byte == 0).collect();
    keys.sort_unstable();
    ensure!(
        keys.first().is_none_or(|key| !key.is_empty()),
        "Invalid extended attribute name"
    );
    Ok(keys)
}

pub(crate) fn read<'a>(
    file: &File,
    name: &[u8],
    value: &'a mut Vec<u8>,
) -> Result<Option<&'a [u8]>> {
    let name = OsStr::from_bytes(name);
    read_buffer(value, |buffer| fgetxattr(file, name, buffer))
}

fn read_buffer(
    buffer: &mut Vec<u8>,
    mut read: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
) -> Result<Option<&[u8]>> {
    if buffer.is_empty() {
        buffer.resize(256, 0);
    }
    loop {
        match read(buffer) {
            Ok(count) => {
                return Ok(Some(buffer.get(..count).context("Invalid extended attribute length")?))
            },
            Err(Errno::NODATA | Errno::NOTSUP) => return Ok(None),
            Err(Errno::RANGE) if buffer.len() < XATTR_LIMIT => {
                buffer.resize((buffer.len() * 2).min(XATTR_LIMIT), 0);
            },
            Err(error) => return Err(error.into()),
        }
    }
}
