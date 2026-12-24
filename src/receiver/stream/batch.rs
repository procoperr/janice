use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use cap_std::fs::Dir;
use rayon::prelude::*;

use super::{
    check_source, check_source_stamp, expect_reply, link, lock_receiver, observe_match,
    open_regular, read_file_fields, read_relative_path, receive_payload, send_offset, Entry,
    FileMeta, Framing, PreparedSession, Receiver, SourceIdentity, Stamp, COPY_BUFFER_SIZE,
    FILE_FIELDS_LEN, MAX_LEGACY_BYTES, MAX_PATH_BYTES, MAX_STREAM_BYTES,
};

#[path = "compact.rs"]
pub(super) mod compact;

use compact::Compact;

const VERSION: [u8; 4] = *b"JSM7";
const LINK_VERSION: [u8; 4] = *b"JSM9";
const FILES_PER_LOCK: usize = 128;
const MAX_WINDOW_FILES: usize = 4096;
const MATCHES_PER_TASK: usize = 64;
const MAX_DECLARATION_BYTES: usize = 512 * 1024;
const MAX_CONTENT_BYTES: u64 = 16 * 1024 * 1024;

pub(super) enum Format {
    Group,
    Window,
    Compact,
    Storage,
    Checkpoint,
    Links,
    LiteralLinks,
}

impl Format {
    pub(super) fn allows_links(&self) -> bool {
        matches!(self, Self::Links | Self::LiteralLinks)
    }

    pub(super) fn from_version(version: [u8; 4]) -> Option<Self> {
        match &version {
            b"JSM3" => Some(Self::Group),
            b"JSM4" => Some(Self::Window),
            b"JSM5" => Some(Self::Compact),
            b"JSM6" => Some(Self::Storage),
            b"JSM7" => Some(Self::Checkpoint),
            b"JSM8" => Some(Self::Links),
            b"JSM9" => Some(Self::LiteralLinks),
            _ => None,
        }
    }
}

pub(super) fn receive_session(
    root: &Path,
    mut input: impl Read,
    mut output: impl Write,
    format: Format,
) -> Result<()> {
    let (declaration_limit, decoded_limit) = match format {
        Format::Group => {
            (FILES_PER_LOCK, 2 + FILES_PER_LOCK * (2 + MAX_PATH_BYTES + FILE_FIELDS_LEN))
        },
        Format::Window
        | Format::Compact
        | Format::Storage
        | Format::Checkpoint
        | Format::Links
        | Format::LiteralLinks => (MAX_WINDOW_FILES, MAX_DECLARATION_BYTES),
    };
    let (framing, maximum) = match format {
        Format::Checkpoint => (Framing::CheckpointSession, MAX_STREAM_BYTES),
        Format::Links | Format::LiteralLinks => (Framing::LinkSession, MAX_STREAM_BYTES),
        Format::Storage => (Framing::StorageSession, MAX_STREAM_BYTES),
        _ => (Framing::ResumeSession, MAX_LEGACY_BYTES),
    };
    let allow_links = format.allows_links();
    let allow_literals = matches!(format, Format::LiteralLinks);
    let mut previous_group_tail = None;
    let mut codec = Compact::default();
    let directories = Receiver::open_directories(root)?;
    output.write_all(b"READY\n")?;
    output.flush()?;
    let mut buffer = vec![0; COPY_BUFFER_SIZE];

    loop {
        let mut length = [0; 2];
        input.read_exact(&mut length).context("Cannot read the declaration count")?;
        let count = usize::from(u16::from_be_bytes(length));
        if count == 0 {
            output.write_all(b"DONE\n")?;
            output.flush()?;
            return Ok(());
        }
        ensure!(count <= declaration_limit, "Too many declarations in one group");

        let mut planned: Vec<Entry> = Vec::with_capacity(count);
        let mut decoded_bytes = 2;
        let mut remaining = MAX_DECLARATION_BYTES - 2;
        let mut logical_bytes = 0u64;
        codec.reset();
        for _ in 0..count {
            let entry = if matches!(
                format,
                Format::Compact
                    | Format::Storage
                    | Format::Checkpoint
                    | Format::Links
                    | Format::LiteralLinks
            ) {
                codec.read(&mut input, &mut remaining, maximum, allow_links, allow_literals)?
            } else {
                let path = read_relative_path(&mut input, Framing::ResumeSession)?
                    .context("Missing path in declaration group")?;
                Entry::File(read_file_fields(&path, &mut input, maximum)?)
            };
            let path = entry.path();
            if allow_links {
                let previous = planned.last().map(Entry::path).or(previous_group_tail.as_deref());
                ensure!(
                    previous.is_none_or(|previous| previous < path && !path.starts_with(previous)),
                    "Declarations must name distinct leaves in component order"
                );
            }
            decoded_bytes += declaration_size(path);
            ensure!(
                decoded_bytes <= decoded_limit,
                "Declaration group exceeds its decoded byte budget"
            );
            ensure!(
                count == 1 || entry.size() <= MAX_CONTENT_BYTES - logical_bytes,
                "Declaration group exceeds its byte budget"
            );
            logical_bytes += entry.size();
            planned.push(entry);
        }
        if allow_links {
            previous_group_tail = planned.last().map(|entry| entry.path().to_path_buf());
        }

        let mut matches = vec![0; count.div_ceil(8)];
        let mut changed = Vec::new();
        let mut files = planned.into_iter().enumerate();
        for _ in (0..count).step_by(FILES_PER_LOCK) {
            let receiver = lock_receiver(&directories)?;
            for (index, entry) in files.by_ref().take(FILES_PER_LOCK) {
                let (initial, unchanged) = match &entry {
                    Entry::Link(link_entry) => {
                        link::observe_match(&receiver.directory, link_entry)?
                    },
                    Entry::File(file) => observe_match(&receiver, file, &mut buffer, allow_links)?,
                };
                if unchanged {
                    matches[index / 8] |= 1 << (index % 8);
                } else {
                    changed.push((entry, initial));
                }
            }
        }

        output.write_all(&matches)?;
        output.flush()?;
        for (entry, initial) in changed {
            match entry {
                Entry::Link(link_entry) => {
                    link::receive(
                        &directories,
                        &link_entry,
                        initial,
                        &mut input,
                        &mut output,
                        false,
                    )?;
                },
                Entry::File(file) => {
                    receive_payload(
                        &directories,
                        &file,
                        initial,
                        &mut input,
                        &mut output,
                        &mut buffer,
                        framing,
                    )?;
                },
            }
        }
    }
}

pub(super) struct Source<'a> {
    planned: &'a FileMeta,
    file: File,
    stamp: Stamp,
}

impl<'a> Source<'a> {
    pub(super) fn open(
        root: &Dir,
        planned: &'a FileMeta,
        identity: &SourceIdentity,
    ) -> Result<Self> {
        let (file, initial) = open_regular(root, &planned.path)?;
        check_source(&initial, planned)?;
        let stamp = Stamp::from_metadata(&initial)?;
        ensure!(
            &stamp.source_identity() == identity,
            "Source changed since scanning: {}",
            planned.path.display()
        );
        Ok(Self { planned, file, stamp })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn attributes(
        &self,
        attributes: &mut crate::file_metadata::Attributes,
    ) -> Result<[u8; 32]> {
        let witness = attributes.observe(&self.file, self.stamp.clone())?;
        Ok(witness.attributes.as_bytes().try_into()?)
    }

    pub(super) fn send_attributes(&self, requests: &mut impl Write) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            crate::file_metadata::Attributes::default().send(&self.file, &self.stamp, requests)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = requests;
            bail!("SSH file metadata requires Linux")
        }
    }

    pub(super) fn send_body(
        &mut self,
        offset: u64,
        requests: &mut impl Write,
        sparse: bool,
    ) -> Result<u64> {
        let sent = if sparse {
            super::sparse::send(&mut self.file, offset, self.planned.size, requests)?
        } else {
            self.file.seek(SeekFrom::Start(offset))?;
            let remaining = self.planned.size - offset;
            let sent = io::copy(&mut (&self.file).take(remaining), requests)?;
            ensure!(sent == remaining, "Source ended early: {}", self.planned.path.display());
            sent
        };
        check_source_stamp(&self.file, &self.stamp, &self.planned.path)?;
        Ok(sent)
    }
}

pub(super) fn verify_matches(source: &Dir, run: &[(Entry, SourceIdentity)]) -> Result<()> {
    let check = |(entry, identity): &(Entry, SourceIdentity)| match entry {
        Entry::Link(planned) => link::verify_source(source, planned, identity).err(),
        Entry::File(planned) => Source::open(source, planned, identity).err(),
    };
    let failed = if run.len() >= 2 * MATCHES_PER_TASK && rayon::current_num_threads() > 1 {
        run.par_iter().with_min_len(MATCHES_PER_TASK).find_map_first(check)
    } else {
        run.iter().find_map(check)
    };
    failed.map_or(Ok(()), Err)
}

fn declaration_size(path: &Path) -> usize {
    2 + path.as_os_str().len() + FILE_FIELDS_LEN
}

/// Send a prepared source through bounded declaration windows.
pub fn send_session(
    mut plan: PreparedSession,
    mut requests: impl Write,
    mut replies: impl Read,
) -> Result<(usize, usize, u64)> {
    requests.write_all(if plan.links { &LINK_VERSION } else { &VERSION })?;
    requests.flush()?;
    expect_reply(&mut replies, b"READY\n")?;

    let mut matched = 0;
    let mut published = 0;
    let mut payload = 0u64;
    let mut buffer = vec![0; COPY_BUFFER_SIZE];
    let mut declarations = Vec::new();
    let mut group = Vec::with_capacity(MAX_WINDOW_FILES);
    let mut matches = Vec::new();
    let mut codec = Compact::default();
    let mut next = plan.next_file()?;

    while next.is_some() {
        declarations.clear();
        declarations.extend_from_slice(&[0; 2]);
        let mut group_bytes = 0;
        let mut decoded_bytes = 2;
        codec.reset();
        while group.len() < MAX_WINDOW_FILES {
            let Some((entry, identity)) = next.take() else {
                break;
            };
            let decoded = declaration_size(entry.path());
            if !group.is_empty()
                && (group_bytes + entry.size() > MAX_CONTENT_BYTES
                    || decoded_bytes + decoded > MAX_DECLARATION_BYTES)
            {
                next = Some((entry, identity));
                break;
            }
            let before = declarations.len();
            codec.write(&mut declarations, &entry)?;
            if declarations.len() > MAX_DECLARATION_BYTES {
                declarations.truncate(before);
                next = Some((entry, identity));
                break;
            }
            group_bytes += entry.size();
            decoded_bytes += decoded;
            group.push((entry, identity));
            next = plan.next_file()?;
        }
        let count = group.len();
        declarations[..2].copy_from_slice(&(count as u16).to_be_bytes());
        requests.write_all(&declarations)?;
        requests.flush()?;

        matches.resize(count.div_ceil(8), 0);
        replies
            .read_exact(&mut matches)
            .context("Cannot read the declaration match map")?;
        if count % 8 != 0 && matches[matches.len() - 1] >> (count % 8) != 0 {
            bail!("Invalid declaration match map padding");
        }

        let mut start = 0;
        while start < count {
            let end = (start..count)
                .find(|&index| matches[index / 8] & (1 << (index % 8)) == 0)
                .unwrap_or(count);
            if start != end {
                verify_matches(plan.source(), &group[start..end])?;
                matched += end - start;
            }
            if let Some((entry, identity)) = group.get(end) {
                let sent = match entry {
                    Entry::Link(planned) => {
                        link::send(plan.source(), planned, identity, &mut requests, &mut replies)?
                    },
                    Entry::File(planned) => {
                        let mut source = Source::open(plan.source(), planned, identity)?;
                        send_file(
                            &mut source,
                            &mut requests,
                            &mut replies,
                            &mut buffer,
                            b"OK\n",
                            false,
                            Body::default(),
                        )?
                    },
                };
                published += 1;
                payload = payload.checked_add(sent).context("Payload byte count overflow")?;
            }
            start = end + 1;
        }
        group.clear();
    }

    requests.write_all(&[0; 2])?;
    requests.flush()?;
    expect_reply(&mut replies, b"DONE\n")?;
    Ok((matched, published, payload))
}

#[derive(Clone, Copy, Default)]
pub(super) struct Body {
    pub(super) sparse: bool,
    pub(super) delta: bool,
}

pub(super) fn send_file<const N: usize>(
    source: &mut Source<'_>,
    requests: &mut impl Write,
    replies: &mut impl Read,
    buffer: &mut [u8],
    receipt: &[u8; N],
    metadata: bool,
    body: Body,
) -> Result<u64> {
    let offset =
        send_offset(&mut source.file, &source.stamp, source.planned, requests, replies, buffer)?;
    let sent = if body.delta {
        super::delta::send(
            &mut source.file,
            replies,
            requests,
            buffer,
            offset,
            source.planned.size,
            body.sparse,
        )?
    } else {
        None
    };
    let sent = match sent {
        Some(sent) => sent,
        None => source.send_body(offset, requests, body.sparse)?,
    };
    if metadata {
        source.send_attributes(requests)?;
    }
    if body.delta {
        check_source_stamp(&source.file, &source.stamp, &source.planned.path)?;
        requests.write_all(b"OK\n")?;
    }
    requests.flush()?;
    expect_reply(replies, receipt)?;
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use crate::hash::hash_bytes;
    use crate::receiver::stream::receive_session;

    use super::*;

    #[test]
    fn rejects_overlapping_leaves_before_returning_matches() -> Result<()> {
        for second in ["a", "a/child", "a//child", "a/./child"] {
            let destination = tempfile::tempdir()?;
            let mut input = b"JSM8\0\x02".to_vec();
            let mut codec = Compact::default();
            for name in ["a", second] {
                let entry = Entry::Link(super::super::LinkDeclaration {
                    path: name.into(),
                    mtime: UNIX_EPOCH,
                    target: super::super::LinkTarget::Digest { size: 1, hash: hash_bytes(b"x") },
                });
                codec.write(&mut input, &entry)?;
            }
            let mut output = Vec::new();
            let error = receive_session(destination.path(), input.as_slice(), &mut output, true)
                .unwrap_err();
            assert!(
                error.to_string().contains("distinct leaves")
                    || error.to_string().contains("Noncanonical declaration path"),
                "{error:#}"
            );
            assert_eq!(output, b"READY\n");
            assert!(destination.path().join("a").symlink_metadata().is_err());
        }
        Ok(())
    }
}
