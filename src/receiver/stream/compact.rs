use std::ffi::OsStr;
use std::io::Read;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use super::super::{
    literal_length, validate_path, Entry, CONTENT_OFFSET, FILE_FIELDS_LEN, MAX_PATH_BYTES,
};

const FIELD_BYTES: [Range<usize>; 4] =
    [0..8, 8..20, 20..CONTENT_OFFSET, CONTENT_OFFSET..FILE_FIELDS_LEN];
const REUSED_FIELDS: u8 = 0b1111;
const PATH_PREFIX: u8 = 1 << 4;
const LINK: u8 = 1 << 5;
const LITERAL: u8 = 1 << 6;
const REUSE_CONTENT: u8 = 1 << 3;

pub(in super::super) fn retained_prefix(previous: &[u8], path: &[u8]) -> usize {
    let count = previous.iter().zip(path).take_while(|(a, b)| a == b).count();
    if count > 2 {
        count
    } else {
        0
    }
}

#[derive(Default)]
pub(in super::super) struct Compact {
    path: Vec<u8>,
    fields: Option<[u8; FILE_FIELDS_LEN]>,
    literal: bool,
}

impl Compact {
    pub(in super::super) fn reset(&mut self) {
        self.path.clear();
        self.fields = None;
        self.literal = false;
    }

    pub(in super::super) fn write(&mut self, output: &mut Vec<u8>, entry: &Entry) -> Result<()> {
        let fields = entry.fields()?;
        let literal = entry.literal();
        let path = entry.path().as_os_str().as_bytes();
        let prefix = retained_prefix(&self.path, path);
        let mut flags = if prefix != 0 { PATH_PREFIX } else { 0 };
        let offset = output.len();
        output.push(0);
        output.extend_from_slice(&((path.len() - prefix) as u16).to_be_bytes());
        if prefix != 0 {
            output.extend_from_slice(&(prefix as u16).to_be_bytes());
        }
        output.extend_from_slice(&path[prefix..]);
        for (index, range) in FIELD_BYTES.into_iter().enumerate() {
            let content = 1 << index == REUSE_CONTENT;
            if self.fields.as_ref().is_some_and(|previous| {
                previous[range.clone()] == fields[range.clone()]
                    && (!content || self.literal == literal.is_some())
            }) {
                flags |= 1 << index;
            } else if let Some(target) = literal.filter(|_| content) {
                output.extend_from_slice(target);
            } else {
                output.extend_from_slice(&fields[range]);
            }
        }
        output[offset] = flags
            | if matches!(entry, Entry::Link(_)) {
                LINK
            } else {
                0
            }
            | if literal.is_some() { LITERAL } else { 0 };
        self.path.clear();
        self.path.extend_from_slice(path);
        self.fields = Some(fields);
        self.literal = literal.is_some();
        Ok(())
    }

    pub(in super::super) fn read(
        &mut self,
        input: &mut impl Read,
        remaining: &mut usize,
        maximum: u64,
        allow_links: bool,
        allow_literals: bool,
    ) -> Result<Entry> {
        ensure!(*remaining >= 3, "Declaration group exceeds its wire byte budget");
        let mut header = [0; 3];
        input.read_exact(&mut header).context("Cannot read the compact declaration")?;
        let [flags, high, low] = header;
        let types = (if allow_links { LINK } else { 0 }) | if allow_literals { LITERAL } else { 0 };
        ensure!(flags & !(REUSED_FIELDS | PATH_PREFIX | types) == 0, "Invalid declaration flags");
        let is_link = flags & LINK != 0;
        let literal = flags & LITERAL != 0;
        let reuse_content = flags & REUSE_CONTENT != 0;
        ensure!(!literal || is_link, "A literal target requires a symbolic link");
        ensure!(
            !reuse_content || literal == self.literal,
            "Incompatible declaration content reuse"
        );
        ensure!(
            flags & REUSED_FIELDS == 0 || self.fields.is_some(),
            "Missing previous declaration fields"
        );
        let suffix = usize::from(u16::from_be_bytes([high, low]));
        let (prefix, overhead) = if flags & PATH_PREFIX == 0 {
            (0, 3)
        } else {
            ensure!(*remaining >= 5, "Declaration group exceeds its wire byte budget");
            let mut prefix = [0; 2];
            input.read_exact(&mut prefix).context("Cannot read the path prefix length")?;
            (usize::from(u16::from_be_bytes(prefix)), 5)
        };
        ensure!(prefix <= self.path.len(), "Invalid declaration path prefix");
        ensure!((1..=MAX_PATH_BYTES).contains(&(prefix + suffix)), "Invalid path length");
        let field_count = FIELD_BYTES.len() - usize::from(literal);
        let explicit_fields: usize = FIELD_BYTES[..field_count]
            .iter()
            .enumerate()
            .filter(|(index, _)| flags & (1 << index) == 0)
            .map(|(_, range)| range.len())
            .sum();
        let mut used = overhead + suffix + explicit_fields;
        ensure!(used <= *remaining, "Declaration group exceeds its wire byte budget");
        self.path.resize(prefix + suffix, 0);
        input.read_exact(&mut self.path[prefix..]).context("Cannot read file path")?;
        let path = Path::new(OsStr::from_bytes(&self.path));
        validate_path(path)?;
        if allow_links {
            ensure!(
                self.path
                    .split(|&byte| byte == b'/')
                    .all(|part| !part.is_empty() && part != b"."),
                "Noncanonical declaration path"
            );
        }

        let mut packed = [0; FILE_FIELDS_LEN];
        input
            .read_exact(&mut packed[..explicit_fields])
            .context("Cannot read the file header")?;
        let mut fields = self.fields.unwrap_or([0; FILE_FIELDS_LEN]);
        let mut explicit = 0;
        for (index, range) in FIELD_BYTES.into_iter().take(field_count).enumerate() {
            if flags & (1 << index) == 0 {
                let end = explicit + range.len();
                fields[range].copy_from_slice(&packed[explicit..end]);
                explicit = end;
            }
        }
        if literal {
            let length = literal_length(&fields)?;
            if reuse_content {
                ensure!(
                    self.fields.as_ref().is_some_and(|previous| previous[..8] == fields[..8]),
                    "Incompatible literal symbolic link length reuse"
                );
            } else {
                used += length;
                ensure!(used <= *remaining, "Declaration group exceeds its wire byte budget");
                fields[CONTENT_OFFSET..].fill(0);
                input
                    .read_exact(&mut fields[CONTENT_OFFSET..CONTENT_OFFSET + length])
                    .context("Cannot read the literal symbolic link target")?;
            }
        }
        let entry = Entry::from_fields(path.to_path_buf(), fields, maximum, is_link, literal)?;
        self.fields = Some(fields);
        self.literal = literal;
        *remaining -= used;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::time::{Duration, UNIX_EPOCH};

    use super::super::super::{
        LinkDeclaration, LinkTarget, LiteralTarget, MAX_LITERAL_BYTES, MAX_STREAM_BYTES,
    };
    use crate::core::FileMeta;
    use crate::hash::ContentHash;

    use super::*;

    #[test]
    fn preserves_opaque_paths_and_all_field_masks() -> Result<()> {
        let first = FileMeta {
            path: OsString::from_vec(b"tree/raw-\xff-first".to_vec()).into(),
            size: 12,
            mtime: UNIX_EPOCH + Duration::new(1_730_000_000, 321),
            hash: ContentHash::Blake3([0xc3; 32]),
            permissions: Some(0o640),
        };
        for mask in 0..=REUSED_FIELDS {
            let mut next = first.clone();
            next.path = OsString::from_vec(b"tree/raw-\xff-next".to_vec()).into();
            if mask & 1 == 0 {
                next.size += 1;
            }
            if mask & 2 == 0 {
                next.mtime += Duration::from_nanos(1);
            }
            if mask & 4 == 0 {
                next.permissions = Some(0o600);
            }
            if mask & 8 == 0 {
                next.hash = ContentHash::Blake3([0x3c; 32]);
            }
            let mut writing = Compact::default();
            let mut body = Vec::new();
            writing.write(&mut body, &Entry::File(first.clone()))?;
            let offset = body.len();
            writing.write(&mut body, &Entry::File(next.clone()))?;
            assert_eq!(body[offset], PATH_PREFIX | mask);
            let mut remaining = body.len();
            let mut input = body.as_slice();
            let mut reading = Compact::default();
            for expected in [&first, &next] {
                let entry =
                    reading.read(&mut input, &mut remaining, MAX_STREAM_BYTES, false, false)?;
                assert_eq!(entry.path(), expected.path);
                assert_eq!(entry.fields()?, Entry::File(expected.clone()).fields()?);
            }
            assert!(input.is_empty());
            assert_eq!(remaining, 0);
            writing.reset();
            body.clear();
            writing.write(&mut body, &Entry::File(next))?;
            assert_eq!(body[0], 0);
        }
        Ok(())
    }

    #[test]
    fn link_marker_and_signed_time_round_trip_only_when_enabled() -> Result<()> {
        let mtime = UNIX_EPOCH - Duration::new(1, 287);
        let entry = Entry::Link(LinkDeclaration {
            path: "tree/link".into(),
            mtime,
            target: LinkTarget::Digest {
                size: 2,
                hash: ContentHash::Blake3([0x3c; 32]),
            },
        });
        let mut bytes = Vec::new();
        Compact::default().write(&mut bytes, &entry)?;
        assert_eq!(bytes[0], LINK);
        let mut remaining = bytes.len();
        let error = Compact::default()
            .read(&mut bytes.as_slice(), &mut remaining, MAX_STREAM_BYTES, false, false)
            .unwrap_err();
        assert_eq!(error.to_string(), "Invalid declaration flags");

        let decoded = Compact::default().read(
            &mut bytes.as_slice(),
            &mut remaining,
            MAX_STREAM_BYTES,
            true,
            false,
        )?;
        assert!(matches!(decoded, Entry::Link(link) if link.mtime == mtime));
        assert_eq!(remaining, 0);
        Ok(())
    }

    fn link(path: &str, target: &[u8]) -> Result<Entry> {
        let target = if target.len() <= MAX_LITERAL_BYTES {
            LinkTarget::Literal(LiteralTarget::new(target)?)
        } else {
            LinkTarget::Digest {
                size: target.len() as u64,
                hash: crate::hash::hash_bytes(target),
            }
        };
        Ok(Entry::Link(LinkDeclaration {
            path: path.into(),
            mtime: UNIX_EPOCH - Duration::from_nanos(1),
            target,
        }))
    }

    #[test]
    fn short_targets_use_literal_bytes_and_keep_legacy_digest_fallback() -> Result<()> {
        let entries = [
            (link("a", b"x")?, &b"x"[..]),
            (link("b", b"x")?, &b"x"[..]),
            (link("c", &[0xff; 31])?, &[0xff; 31][..]),
            (link("d", &[b'y'; 32])?, &[b'y'; 32][..]),
            (link("e", &[b'z'; 31])?, &[b'z'; 31][..]),
        ];
        let mut writer = Compact::default();
        let mut reader = Compact::default();
        let mut body = Vec::new();
        for (index, (entry, target)) in entries.iter().enumerate() {
            body.clear();
            writer.write(&mut body, entry)?;
            assert_eq!(body[0] & LITERAL != 0, target.len() <= 31);
            assert_eq!(body[0] & REUSE_CONTENT != 0, index == 1);
            let mut size = body.len();
            let decoded =
                reader.read(&mut body.as_slice(), &mut size, MAX_STREAM_BYTES, true, true)?;
            assert!(matches!(&decoded, Entry::Link(link) if link.matches_target(target)));
            assert_eq!(decoded.literal(), entry.literal());
            assert_eq!(decoded.fields()?, entry.fields()?);
            assert_eq!(decoded.path(), entry.path());
            assert_eq!(size, 0);
        }
        Ok(())
    }

    #[test]
    fn literal_target_budget_and_previous_slot_are_validated() -> Result<()> {
        let mut body = Vec::new();
        Compact::default().write(&mut body, &link("a", b"xyz")?)?;
        for (input, budget, allowed, detail) in [
            (body.as_slice(), body.len(), false, "Invalid declaration flags"),
            (body.as_slice(), body.len() - 1, true, "exceeds its wire byte budget"),
            (
                &body[..body.len() - 1],
                body.len(),
                true,
                "Cannot read the literal symbolic link target",
            ),
        ] {
            let (mut input, mut budget) = (input, budget);
            let error = Compact::default()
                .read(&mut input, &mut budget, MAX_STREAM_BYTES, true, allowed)
                .unwrap_err();
            assert!(error.to_string().contains(detail), "{error:#}");
        }

        for (tag, bad_size, detail) in [
            (LINK | LITERAL | 0b1110, true, "Incompatible literal symbolic link length reuse"),
            (LINK | 0b1111, false, "Incompatible declaration content reuse"),
        ] {
            let mut reader = Compact::default();
            let mut budget = body.len();
            reader.read(&mut body.as_slice(), &mut budget, MAX_STREAM_BYTES, true, true)?;
            let mut next = vec![tag, 0, 1, b'b'];
            if bad_size {
                next.extend_from_slice(&2u64.to_be_bytes());
            }
            let mut budget = next.len();
            let error = reader
                .read(&mut next.as_slice(), &mut budget, MAX_STREAM_BYTES, true, true)
                .unwrap_err();
            assert!(error.to_string().contains(detail), "{error:#}");
        }

        let last = body.len() - 1;
        body[last] = 0;
        let mut budget = body.len();
        let error = Compact::default()
            .read(&mut body.as_slice(), &mut budget, MAX_STREAM_BYTES, true, true)
            .unwrap_err();
        assert_eq!(error.to_string(), "Invalid literal symbolic link target");
        Ok(())
    }

    #[test]
    fn rejects_invalid_declaration_headers_and_lengths() {
        for (frame, remaining, detail) in [
            (&[0x80, 0, 0][..], 3, "Invalid declaration flags"),
            (&[1, 0, 1][..], 4, "Missing previous declaration fields"),
            (&[PATH_PREFIX, 0, 1, 0, 1][..], 6, "Invalid declaration path prefix"),
            (&[0, 16, 1][..], 4156, "Invalid path length"),
            (&[0, 0, 1, b'a'][..], 4, "exceeds its wire byte budget"),
            (&[0, 0, 1, b'a'][..], 60, "Cannot read the file header"),
        ] {
            let mut input = frame;
            let mut available = remaining;
            let error = Compact::default()
                .read(&mut input, &mut available, MAX_STREAM_BYTES, false, false)
                .unwrap_err();
            assert!(error.to_string().contains(detail), "{error:#}");
        }
    }
}
