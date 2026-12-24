use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;

use crate::links::Link;

use super::{lock_receiver, open_parent, Directories, LinkDeclaration, Observed, Stamp};

pub(super) const MAX_TARGET_BYTES: usize = 4096;

pub(super) fn observe_match(
    root: &Dir,
    planned: &LinkDeclaration,
) -> Result<(Option<Stamp>, bool)> {
    let path = &planned.path;
    let observed = (|| {
        let (parent, name) = open_parent(root, path)?;
        let metadata = parent.as_ref().unwrap_or(root).symlink_metadata(name)?;
        Ok::<_, io::Error>((parent, name, metadata))
    })();
    let (parent, name, metadata) = match observed {
        Ok(entry) => entry,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((None, false)),
        Err(error) => return Err(error).with_context(|| format!("Cannot observe {path:?}")),
    };
    ensure!(
        metadata.is_file() || metadata.is_symlink(),
        "Destination entry conflicts with {path:?}"
    );
    let stamp = Stamp::read(&metadata)?;
    if !metadata.is_symlink() || stamp.mtime != planned.mtime || stamp.size != planned.size() {
        return Ok((Some(stamp), false));
    }
    let link = Link::read_after_stat(parent.as_ref().unwrap_or(root), name, stamp)
        .with_context(|| format!("Cannot verify destination symbolic link {path:?}"))?;
    let unchanged = planned.matches_target(link.target.as_os_str().as_bytes());
    Ok((Some(link.stamp), unchanged))
}

pub(super) fn receive(
    directories: &Directories,
    planned: &LinkDeclaration,
    initial: Option<Stamp>,
    input: &mut impl Read,
    output: &mut impl Write,
    directory_permissions: bool,
) -> Result<()> {
    output.write_all(b"SEND\n")?;
    output.write_all(&0u64.to_be_bytes())?;
    output.flush()?;
    let mut bytes = vec![0; usize::try_from(planned.size())?];
    input
        .read_exact(&mut bytes)
        .context("Cannot read the complete symbolic link target")?;
    ensure!(!bytes.contains(&0), "NUL in symbolic link target");
    ensure!(
        planned.matches_target(&bytes),
        "Symbolic link target does not match the declaration"
    );
    let target = Path::new(OsStr::from_bytes(&bytes));

    let mut receiver = lock_receiver(directories)?;
    let relative = &planned.path;
    let (current, unchanged) = observe_match(&receiver.directory, planned)?;
    if !unchanged {
        if current != initial {
            bail!("Destination changed while receiving {:?}", relative);
        }
        receiver.with_directory_access(directory_permissions, |receiver| {
            receiver.mark_pending(relative.ancestors().skip(1).collect())?;
            let changed = receiver.prepare_directories(std::iter::once(relative.as_path()))?;
            receiver.publish_link(
                relative,
                target,
                Some(planned.mtime),
                initial.as_ref().map(Observed::Stamp),
                true,
                || Ok(()),
            )?;
            receiver.sync_publications(changed)?;
            Ok(())
        })?;
        receiver.finish_pending()?;
    }
    output.write_all(b"OK\n")?;
    output.flush()?;
    Ok(())
}

pub(super) fn verify_source(
    root: &Dir,
    planned: &LinkDeclaration,
    identity: &super::SourceIdentity,
) -> Result<Link> {
    let link = Link::read(root, &planned.path)?;
    let target = link.target.as_os_str().as_bytes();
    ensure!(
        &link.stamp.source_identity() == identity
            && link.stamp.mtime == planned.mtime
            && target.len() as u64 == planned.size()
            && planned.matches_target(target),
        "Source symbolic link changed since scanning: {}",
        planned.path.display()
    );
    Ok(link)
}

pub(super) fn send(
    root: &Dir,
    planned: &LinkDeclaration,
    identity: &super::SourceIdentity,
    requests: &mut impl Write,
    replies: &mut impl Read,
) -> Result<u64> {
    super::expect_reply(replies, b"SEND\n")?;
    super::expect_reply(replies, &[0; 8])?;
    let link = verify_source(root, planned, identity)?;
    requests.write_all(link.target.as_os_str().as_bytes())?;
    requests.flush()?;
    super::expect_reply(replies, b"OK\n")?;
    Ok(planned.size())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::hash::hash_bytes;
    use crate::receiver::stream::{
        receive_session, Entry, LinkTarget, LiteralTarget, CONTENT_OFFSET,
    };

    #[test]
    fn changed_literal_link_requires_the_declared_target_before_publication() -> Result<()> {
        let destination = tempfile::tempdir()?;
        let path = destination.path().join("entry");
        fs::write(&path, b"preserve me")?;
        let entry = Entry::Link(LinkDeclaration {
            path: "entry".into(),
            mtime: UNIX_EPOCH,
            target: LinkTarget::Literal(LiteralTarget::new(b"abc")?),
        });
        let mut input = b"JSM9\0\x01\x60\0\x05entry".to_vec();
        input.extend_from_slice(&entry.fields()?[..CONTENT_OFFSET + 3]);
        input.extend_from_slice(b"abd");
        let mut reply = Vec::new();
        let error =
            receive_session(destination.path(), input.as_slice(), &mut reply, true).unwrap_err();
        assert_eq!(error.to_string(), "Symbolic link target does not match the declaration");
        assert_eq!(reply, b"READY\n\0SEND\n\0\0\0\0\0\0\0\0");
        assert_eq!(fs::read(&path)?, b"preserve me");
        Ok(())
    }

    #[test]
    fn rejected_link_bodies_preserve_the_existing_entry() -> Result<()> {
        let destination = tempfile::tempdir()?;
        let path = destination.path().join("entry");
        fs::write(&path, b"preserve me")?;

        for (target, supplied, detail) in [
            (&b"abc"[..], &b"ab"[..], "Cannot read the complete symbolic link target"),
            (&b"abc"[..], &b"abd"[..], "Symbolic link target does not match the declaration"),
            (&b"a\0c"[..], &b"a\0c"[..], "NUL in symbolic link target"),
        ] {
            let entry = Entry::Link(LinkDeclaration {
                path: "entry".into(),
                mtime: UNIX_EPOCH,
                target: LinkTarget::Digest {
                    size: target.len() as u64,
                    hash: hash_bytes(target),
                },
            });
            let mut input = b"JSM8\0\x01\x20\0\x05entry".to_vec();
            input.extend_from_slice(&entry.fields()?);
            input.extend_from_slice(supplied);
            let mut reply = Vec::new();
            let error = receive_session(destination.path(), input.as_slice(), &mut reply, true)
                .unwrap_err();
            assert!(error.to_string().contains(detail), "{error:#}");
            assert_eq!(reply, b"READY\n\0SEND\n\0\0\0\0\0\0\0\0");
            assert_eq!(fs::read(&path)?, b"preserve me");
            assert!(!destination.path().join(".jan-tmp/pending").exists());
        }
        Ok(())
    }
}
