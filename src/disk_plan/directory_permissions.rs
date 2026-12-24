use std::fs::{File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use anyhow::{ensure, Context, Result};
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use rustix::fs::{fremovexattr, fsetxattr, XattrFlags};

use crate::receiver::can_set_group_id;

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";
const MODE: u32 = 0o7777;
const ACL_VERSION: u32 = 2;
const ACL_USER_OBJ: u16 = 1;
const ACL_GROUP_OBJ: u16 = 4;
const ACL_OTHER: u16 = 32;
const ACL_UNDEFINED_ID: u32 = u32::MAX;

pub(crate) fn check_staging_access(root: &Dir, stage: &str) -> Result<()> {
    use cap_std::fs::MetadataExt;
    use std::io::ErrorKind;

    if rustix::process::geteuid().as_raw() == 0 {
        return Ok(());
    }

    let status = std::fs::read_to_string("/proc/self/status")?;
    let field = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .context("Cannot read the process umask")?;
    let mask = u32::from_str_radix(field.trim(), 8)?;
    ensure!(
        mask & 0o700 == 0,
        "The process umask must retain owner access to recovery files"
    );
    match root.open_dir_nofollow(stage) {
        Ok(staging) => {
            ensure!(
                staging.dir_metadata()?.mode() & 0o700 == 0o700,
                "The staging directory must retain owner read, write and search access"
            );
            check_inheritance(&staging, 0o6)?;
        },
        Err(error) if error.kind() == ErrorKind::NotFound => check_inheritance(root, 0o7)?,
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn check_inheritance(parent: &Dir, required: u16) -> Result<()> {
    if rustix::process::geteuid().as_raw() == 0 {
        return Ok(());
    }
    let file = parent.open(".")?.into_std();
    if let Some(acl) = read_acl(&file, DEFAULT)? {
        let (tag, access) = acl
            .get(4..8)
            .context("Invalid inherited directory ACL")?
            .split_first_chunk::<2>()
            .context("Invalid inherited directory ACL")?;
        ensure!(
            u16::from_le_bytes(*tag) == ACL_USER_OBJ
                && u16::from_le_bytes(access.try_into()?) & required == required,
            "The parent default ACL would prevent recovery access to a new entry"
        );
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(crate) struct Policy {
    mode: u32,
    access: Option<Vec<u8>>,
    default: Option<Vec<u8>>,
}

impl Policy {
    pub(crate) fn read(file: &File) -> Result<Self> {
        let mode = file.metadata()?.mode() & MODE;
        Ok(Self {
            mode,
            access: read_acl(file, ACCESS)?,
            default: read_acl(file, DEFAULT)?,
        })
    }

    pub(crate) fn check_recoverable_mode(&self) -> Result<()> {
        ensure!(
            rustix::process::geteuid().as_raw() == 0 || self.mode & 0o500 == 0o500,
            "Directory permissions must retain owner read and search access"
        );
        Ok(())
    }

    pub(crate) fn check_owner_access(&self, file: &File) -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let metadata = file.metadata()?;
        self.check_recoverable_mode()?;
        ensure!(
            uid == 0 || metadata.uid() == uid,
            "Directory permissions must retain owner read and search access"
        );
        ensure!(
            self.mode & 0o2000 == 0 || can_set_group_id(metadata.gid())?,
            "Cannot preserve the directory set-group-ID bit"
        );
        Ok(())
    }

    pub(crate) fn apply(&self, file: &File, previous: &Self) -> Result<()> {
        if self.access != previous.access {
            let acl = self.access.clone().unwrap_or_else(|| basic_acl(self.mode));
            fsetxattr(file, ACCESS, &acl, XattrFlags::empty())?;
        }
        if file.metadata()?.mode() & MODE != self.mode {
            file.set_permissions(Permissions::from_mode(self.mode))?;
        }
        if self.default != previous.default {
            if let Some(acl) = &self.default {
                fsetxattr(file, DEFAULT, acl, XattrFlags::empty())?;
            } else {
                fremovexattr(file, DEFAULT)?;
            }
        }
        ensure!(
            Self::read(file)? == *self,
            "Filesystem did not retain the directory permissions"
        );
        Ok(())
    }
}

fn read_acl(file: &File, name: &str) -> Result<Option<Vec<u8>>> {
    let mut buffer = Vec::new();
    let Some(len) =
        crate::file_metadata::read(file, name.as_bytes(), &mut buffer)?.map(<[u8]>::len)
    else {
        return Ok(None);
    };
    buffer.truncate(len);
    Ok(Some(buffer))
}

pub(crate) fn basic_acl(mode: u32) -> Vec<u8> {
    // Installing a mode-equivalent Linux ACL removes the extended ACL atomically.
    let mut bytes = Vec::with_capacity(28);
    bytes.extend_from_slice(&ACL_VERSION.to_le_bytes());
    for (tag, bits) in [(ACL_USER_OBJ, mode >> 6), (ACL_GROUP_OBJ, mode >> 3), (ACL_OTHER, mode)] {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&((bits as u16) & 7).to_le_bytes());
        bytes.extend_from_slice(&ACL_UNDEFINED_ID.to_le_bytes());
    }
    bytes
}

#[cfg(feature = "blake3")]
mod wire {
    use std::io::Read;

    use anyhow::bail;

    use super::*;

    const ACL_USER: u16 = 2;
    const ACL_GROUP: u16 = 8;
    const ACL_MASK: u16 = 16;
    // The four-byte header and eight-byte entries must fit within a 64 KiB xattr.
    const ACL_MAX_BYTES: usize = 64 * 1024 - 4;
    const POLICY_HEADER_BYTES: usize = 6;
    const MAX_POLICY_BYTES: usize = POLICY_HEADER_BYTES + 2 * ACL_MAX_BYTES;

    impl Policy {
        pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
            ensure!(self.mode & !MODE == 0, "Invalid directory mode");
            let (access, default) = (self.access.as_deref(), self.default.as_deref());
            check_acls(self.mode, access, default)?;
            let (access, default) = (access.unwrap_or_default(), default.unwrap_or_default());
            out.extend_from_slice(&(self.mode as u16).to_be_bytes());
            out.extend_from_slice(&(access.len() as u16).to_be_bytes());
            out.extend_from_slice(&(default.len() as u16).to_be_bytes());
            out.extend_from_slice(access);
            out.extend_from_slice(default);
            Ok(())
        }

        pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
            ensure!(bytes.len() <= MAX_POLICY_BYTES, "Directory policy exceeds the byte limit");
            let (header, bytes) = bytes
                .split_first_chunk::<POLICY_HEADER_BYTES>()
                .context("Truncated directory policy header")?;
            let (mode, access_len, default_len) = decode_header(header)?;
            ensure!(
                bytes.len() == access_len + default_len,
                "Directory policy length differs from its declaration"
            );
            let (access, default) = bytes.split_at(access_len);
            let access = (!access.is_empty()).then_some(access);
            let default = (!default.is_empty()).then_some(default);
            check_acls(mode, access, default)?;
            Ok(Self {
                mode,
                access: access.map(<[u8]>::to_vec),
                default: default.map(<[u8]>::to_vec),
            })
        }

        pub(crate) fn read_encoded(
            input: &mut impl Read,
            remaining: &mut usize,
        ) -> Result<Vec<u8>> {
            *remaining = remaining
                .checked_sub(POLICY_HEADER_BYTES)
                .context("Directory policy exceeds the remaining declaration budget")?;
            let mut header = [0; POLICY_HEADER_BYTES];
            input.read_exact(&mut header)?;
            let (_, access_len, default_len) = decode_header(&header)?;
            let body_len = access_len + default_len;
            *remaining = remaining
                .checked_sub(body_len)
                .context("Directory policy exceeds the remaining declaration budget")?;
            let mut bytes = vec![0; POLICY_HEADER_BYTES + body_len];
            bytes[..POLICY_HEADER_BYTES].copy_from_slice(&header);
            input.read_exact(&mut bytes[POLICY_HEADER_BYTES..])?;
            Self::decode(&bytes)?.check_recoverable_mode()?;
            Ok(bytes)
        }
    }

    fn decode_header(header: &[u8; POLICY_HEADER_BYTES]) -> Result<(u32, usize, usize)> {
        let [mode_high, mode_low, access_high, access_low, default_high, default_low] = *header;
        let mode = u32::from(u16::from_be_bytes([mode_high, mode_low]));
        let access_len = usize::from(u16::from_be_bytes([access_high, access_low]));
        let default_len = usize::from(u16::from_be_bytes([default_high, default_low]));
        ensure!(mode & !MODE == 0, "Invalid directory mode");
        ensure!(
            access_len <= ACL_MAX_BYTES && default_len <= ACL_MAX_BYTES,
            "Directory ACL exceeds the byte limit"
        );
        Ok((mode, access_len, default_len))
    }

    fn check_acls(mode: u32, access: Option<&[u8]>, default: Option<&[u8]>) -> Result<()> {
        if let Some(acl) = access {
            let (permissions, extended) = check_acl(acl)?;
            ensure!(extended, "The access ACL is representable by directory mode alone");
            ensure!(permissions == mode & 0o777, "Directory mode differs from its access ACL");
        }
        if let Some(acl) = default {
            check_acl(acl)?;
        }
        Ok(())
    }

    fn check_acl(acl: &[u8]) -> Result<(u32, bool)> {
        ensure!(acl.len() <= ACL_MAX_BYTES, "Directory ACL exceeds the byte limit");
        let (version, entries) =
            acl.split_first_chunk::<4>().context("Missing directory ACL version")?;
        ensure!(u32::from_le_bytes(*version) == ACL_VERSION, "Unsupported directory ACL version");
        let entries = entries.chunks_exact(8);
        ensure!(entries.remainder().is_empty(), "Invalid directory ACL entry length");
        let (mut owner, mut group, mut mask, mut other) = (None, None, None, None);
        let mut previous = None;
        let mut named = false;
        for entry in entries {
            let tag = u16::from_le_bytes([entry[0], entry[1]]);
            let permissions = u32::from(u16::from_le_bytes([entry[2], entry[3]]));
            let id = u32::from_le_bytes(entry[4..].try_into()?);
            ensure!(permissions <= 7, "Invalid directory ACL permissions");
            ensure!(
                previous.is_none_or(|key| key < (tag, id)),
                "Directory ACL entries must be distinct and in canonical order"
            );
            previous = Some((tag, id));
            let is_named = matches!(tag, ACL_USER | ACL_GROUP);
            ensure!((id != ACL_UNDEFINED_ID) == is_named, "Invalid directory ACL identifier");
            match tag {
                ACL_USER_OBJ => owner = Some(permissions),
                ACL_GROUP_OBJ => group = Some(permissions),
                ACL_MASK => mask = Some(permissions),
                ACL_OTHER => other = Some(permissions),
                ACL_USER | ACL_GROUP => named = true,
                _ => bail!("Unknown directory ACL tag"),
            }
        }
        let (Some(owner), Some(group), Some(other)) = (owner, group, other) else {
            bail!("Missing required directory ACL entry");
        };
        ensure!(!named || mask.is_some(), "Missing directory ACL mask");
        Ok(((owner << 6) | (mask.unwrap_or(group) << 3) | other, mask.is_some()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn extended_acl() -> Vec<u8> {
            let mut acl = ACL_VERSION.to_le_bytes().to_vec();
            for (tag, permissions, id) in [
                (ACL_USER_OBJ, 7u16, ACL_UNDEFINED_ID),
                (ACL_USER, 4, 1000),
                (ACL_USER, 5, 1001),
                (ACL_GROUP_OBJ, 6, ACL_UNDEFINED_ID),
                (ACL_MASK, 5, ACL_UNDEFINED_ID),
                (ACL_OTHER, 1, ACL_UNDEFINED_ID),
            ] {
                acl.extend_from_slice(&tag.to_le_bytes());
                acl.extend_from_slice(&permissions.to_le_bytes());
                acl.extend_from_slice(&id.to_le_bytes());
            }
            acl
        }

        #[test]
        fn directory_policy_round_trip_and_stream_budget() -> Result<()> {
            let policy = Policy {
                mode: 0o2751,
                access: Some(extended_acl()),
                default: Some(basic_acl(0o750)),
            };
            let mut encoded = Vec::new();
            policy.encode(&mut encoded)?;
            assert_eq!(encoded[..6], [0x05, 0xe9, 0, 52, 0, 28]);
            assert!(Policy::decode(&encoded)? == policy);

            let mut remaining = encoded.len() - 1;
            let mut input = encoded.as_slice();
            assert!(Policy::read_encoded(&mut input, &mut remaining).is_err());
            assert_eq!(input, &encoded[POLICY_HEADER_BYTES..]);

            let mut remaining = encoded.len() + 1;
            encoded.push(0xfe);
            let mut input = encoded.as_slice();
            assert_eq!(
                Policy::read_encoded(&mut input, &mut remaining)?,
                &encoded[..encoded.len() - 1]
            );
            assert_eq!(input, &[0xfe]);
            assert_eq!(remaining, 1);
            assert!(Policy::decode(&encoded).is_err());
            Ok(())
        }

        #[test]
        fn directory_policy_checks_canonical_acl_and_mode() -> Result<()> {
            let mut encoded = Vec::new();
            let policy = Policy {
                mode: 0o751,
                access: Some(extended_acl()),
                default: None,
            };
            policy.encode(&mut encoded)?;
            let access = POLICY_HEADER_BYTES;
            for (offset, value) in [(1, 0xea), (access, 3), (access + 6, 8), (access + 24, 0xe7)] {
                let mut changed = encoded.clone();
                changed[offset] = value;
                assert!(Policy::decode(&changed).is_err(), "Accepted change at byte {offset}");
            }

            let acl = basic_acl(0o751);
            let mut mode_only_access = vec![0x01, 0xe9, 0, 28, 0, 0];
            mode_only_access.extend_from_slice(&acl);
            assert!(Policy::decode(&mode_only_access).is_err());

            let mut mask_only = extended_acl();
            mask_only.drain(12..28);
            Policy {
                mode: 0o751,
                access: Some(mask_only),
                default: None,
            }
            .encode(&mut Vec::new())?;
            Ok(())
        }
    }
}
