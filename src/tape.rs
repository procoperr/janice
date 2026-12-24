use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

const RUN_BYTES: usize = 1024 * 1024;
const MAX_SPANS: usize = RUN_BYTES / size_of::<(u32, u32)>();
const MAX_RECORD: usize = 64 * 1024;
const FAN_IN: usize = 16;
const BUFFER: usize = 32 * 1024;

#[derive(Clone)]
pub(crate) struct Scratch(Arc<ScratchState>);

struct ScratchState {
    requested: PathBuf,
    roots: Vec<PathBuf>,
    ready: OnceLock<io::Result<(PathBuf, u64)>>,
    live_bytes: Mutex<u64>,
}

impl Scratch {
    pub(crate) fn new<'a>(requested: PathBuf, roots: impl IntoIterator<Item = &'a Path>) -> Self {
        Self(Arc::new(ScratchState {
            requested,
            roots: roots.into_iter().map(Path::to_path_buf).collect(),
            ready: OnceLock::new(),
            live_bytes: Mutex::new(0),
        }))
    }

    fn location(&self) -> io::Result<&(PathBuf, u64)> {
        self.0
            .ready
            .get_or_init(|| {
                let directory = self.0.requested.canonicalize().map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "Cannot open scratch directory {} ({error})",
                            self.0.requested.display()
                        ),
                    )
                })?;
                for root in &self.0.roots {
                    if directory.starts_with(root.canonicalize()?) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Scratch must be outside the synchronized trees",
                        ));
                    }
                }
                let available = fs4::available_space(&directory)?;
                Ok((directory, available))
            })
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }

    pub(crate) fn open(&self) -> io::Result<Tape> {
        let (directory, _) = self.location()?;
        let file = tempfile::tempfile_in(directory).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Cannot create a temporary plan in {} ({error})", directory.display()),
            )
        })?;
        Ok(Tape { file, charged: 0, scratch: self.clone() })
    }
}

pub(crate) struct Tape {
    file: File,
    charged: u64,
    scratch: Scratch,
}

impl Tape {
    pub(crate) fn reserve(&mut self, n: u64) -> io::Result<()> {
        let (_, limit) = self.scratch.location()?;
        let mut used = self.scratch.0.live_bytes.lock().unwrap_or_else(PoisonError::into_inner);
        *used = used.checked_add(n).filter(|total| total <= limit).ok_or_else(|| {
            io::Error::new(io::ErrorKind::StorageFull, "Plan exceeds available scratch space")
        })?;
        self.charged += n;
        Ok(())
    }

    #[cfg(feature = "blake3")]
    pub(crate) fn read_exact_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_exact_at(bytes, offset)
    }

    fn clear(&mut self) -> io::Result<()> {
        self.file.set_len(0)?;
        self.release();
        self.rewind()
    }

    fn release(&mut self) {
        let mut used = self.scratch.0.live_bytes.lock().unwrap_or_else(PoisonError::into_inner);
        *used -= std::mem::take(&mut self.charged);
    }
}

impl Drop for Tape {
    fn drop(&mut self) {
        self.release();
    }
}

impl Read for Tape {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}

impl Seek for Tape {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

impl Write for Tape {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) struct FrontierTape {
    scratch: Scratch,
    tape: Mutex<Option<Tape>>,
}

impl FrontierTape {
    pub(crate) fn new(scratch: &Scratch) -> Arc<Self> {
        Arc::new(Self {
            scratch: scratch.clone(),
            tape: Mutex::new(None),
        })
    }

    pub(crate) fn scratch(&self) -> &Scratch {
        &self.scratch
    }

    pub(crate) fn park(
        self: &Arc<Self>,
        records: &mut Records,
    ) -> io::Result<Option<BufReader<Parked>>> {
        let Records::Disk(reader) = records else {
            return Ok(None);
        };
        let remaining =
            reader.get_ref().charged.checked_sub(reader.stream_position()?).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid frontier cursor position")
            })?;
        let mut start = 0;
        if remaining != 0 {
            let mut slot = self.tape.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(self.scratch.open()?);
            }
            let tape = slot.as_mut().ok_or_else(|| io::Error::other("Missing frontier tape"))?;
            start = tape.charged;
            tape.reserve(remaining)?;
            if io::copy(&mut reader.take(remaining), tape)? != remaining {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete frontier"));
            }
        }
        Ok(Some(BufReader::with_capacity(
            BUFFER,
            Parked {
                tape: self.clone(),
                next: start,
                end: start + remaining,
            },
        )))
    }
}

pub(crate) struct Parked {
    tape: Arc<FrontierTape>,
    next: u64,
    end: u64,
}

impl Read for Parked {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let limit = (self.end - self.next).min(bytes.len() as u64) as usize;
        if limit == 0 {
            return Ok(0);
        }
        let slot = self.tape.tape.lock().unwrap_or_else(PoisonError::into_inner);
        let tape = slot.as_ref().ok_or_else(|| io::Error::other("Missing frontier tape"))?;
        let read = tape.file.read_at(&mut bytes[..limit], self.next)?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete frontier"));
        }
        self.next += read as u64;
        Ok(read)
    }
}

pub(crate) enum Records {
    Memory(Cursor<Vec<u8>>),
    Disk(BufReader<Tape>),
}

impl Records {
    #[cfg(feature = "blake3")]
    pub(crate) fn record_at<'a>(
        &'a self,
        start: u32,
        end: u32,
        buffer: &'a mut Vec<u8>,
    ) -> io::Result<&'a [u8]> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid indexed plan record");
        let length = end.checked_sub(start).ok_or_else(invalid)? as usize;
        let header = size_of::<u32>();
        if !(header + 1..=header + MAX_RECORD).contains(&length) {
            return Err(invalid());
        }
        let framed = match self {
            Self::Memory(cursor) => {
                cursor.get_ref().get(start as usize..end as usize).ok_or_else(invalid)?
            },
            Self::Disk(tape) => {
                buffer.resize(length, 0);
                tape.get_ref().read_exact_at(buffer, u64::from(start))?;
                buffer.as_slice()
            },
        };
        let (header, record) = framed.split_first_chunk::<4>().ok_or_else(invalid)?;
        if u32::from_le_bytes(*header) as usize != record.len() {
            return Err(invalid());
        }
        Ok(record)
    }
}

impl Read for Records {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Memory(cursor) => cursor.read(bytes),
            Self::Disk(tape) => tape.read(bytes),
        }
    }
}

impl BufRead for Records {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Memory(cursor) => cursor.fill_buf(),
            Self::Disk(tape) => tape.fill_buf(),
        }
    }

    fn consume(&mut self, n: usize) {
        match self {
            Self::Memory(cursor) => cursor.consume(n),
            Self::Disk(tape) => tape.consume(n),
        }
    }
}

impl Seek for Records {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Memory(cursor) => cursor.seek(pos),
            Self::Disk(tape) => tape.seek(pos),
        }
    }
}

pub(crate) struct Sort {
    scratch: Scratch,
    tape: Option<BufWriter<Tape>>,
    bytes: Vec<u8>,
    spans: Vec<(u32, u32)>,
    runs: usize,
    run_start: u64,
    extended: bool,
    last_record: Vec<u8>,
}

impl Sort {
    pub(crate) fn new(scratch: &Scratch) -> Self {
        Self {
            scratch: scratch.clone(),
            tape: None,
            bytes: Vec::new(),
            spans: Vec::new(),
            runs: 0,
            run_start: 0,
            extended: false,
            last_record: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, record: &[u8]) -> io::Result<()> {
        if record.is_empty() || record.len() > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Plan record size"));
        }
        if self.bytes.len() + record.len() > RUN_BYTES || self.spans.len() == MAX_SPANS {
            self.flush_run()?;
        }
        let start = self.bytes.len() as u32;
        self.bytes.extend_from_slice(record);
        self.spans.push((start, self.bytes.len() as u32));
        Ok(())
    }

    fn sort_spans(&mut self) {
        let bytes = &self.bytes;
        let payload = |&(start, end): &(u32, u32)| &bytes[start as usize..end as usize];
        self.spans.sort_unstable_by(|a, b| payload(a).cmp(payload(b)));
    }

    fn flush_run(&mut self) -> io::Result<()> {
        if self.spans.is_empty() {
            return Ok(());
        }
        self.sort_spans();
        let (first, end) = self.spans[0];
        let extend = self.runs != 0
            && self.last_record.as_slice() <= &self.bytes[first as usize..end as usize];
        if !extend {
            self.close_run()?;
        }
        if self.tape.is_none() {
            self.tape = Some(BufWriter::with_capacity(BUFFER, self.scratch.open()?));
        }
        let tape = self.tape.as_mut().ok_or_else(|| io::Error::other("Missing plan tape"))?;
        let length = (self.bytes.len() + self.spans.len() * size_of::<u32>()) as u64;
        if extend {
            tape.get_mut().reserve(length)?;
            self.extended = true;
        } else {
            self.run_start = tape.get_ref().charged;
            tape.get_mut().reserve(length + 8)?;
            tape.write_all(&length.to_le_bytes())?;
            self.runs += 1;
        }
        for &(start, end) in &self.spans {
            write_record(tape, &self.bytes[start as usize..end as usize])?;
        }
        let (start, end) = self.spans[self.spans.len() - 1];
        self.last_record.clear();
        self.last_record.extend_from_slice(&self.bytes[start as usize..end as usize]);
        self.spans.clear();
        self.bytes.clear();
        Ok(())
    }

    fn close_run(&mut self) -> io::Result<()> {
        if self.extended {
            let tape = self.tape.as_mut().ok_or_else(|| io::Error::other("Missing plan tape"))?;
            tape.flush()?;
            let tape = tape.get_ref();
            let length = tape.charged - self.run_start - 8;
            tape.file.write_all_at(&length.to_le_bytes(), self.run_start)?;
            self.extended = false;
        }
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.runs == 0 && self.spans.is_empty()
    }

    fn into_runs(mut self) -> io::Result<(Tape, usize)> {
        self.flush_run()?;
        self.close_run()?;
        let tape = self.tape.take().ok_or_else(|| io::Error::other("Missing plan tape"))?;
        Ok((tape.into_inner().map_err(|error| error.into_error())?, self.runs))
    }

    pub(crate) fn replay(
        mut self,
        mut visit: impl FnMut(&[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        if self.runs == 0 {
            self.sort_spans();
            for (start, end) in self.spans {
                visit(&self.bytes[start as usize..end as usize])?;
            }
            return Ok(());
        }
        let (tape, runs) = self.into_runs()?;
        let mut bytes = Vec::new();
        let mut start = 0;
        let size = tape.file.metadata()?.len();
        for _ in 0..runs {
            let run = open_run(&tape.file, start, size)?;
            start = run.end;
            let mut reader = BufReader::with_capacity(BUFFER, run);
            while read_record(&mut reader, &mut bytes)? {
                visit(&bytes)?;
            }
        }
        anyhow::ensure!(start == size, "Trailing plan runs");
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<Records> {
        if self.runs == 0 {
            self.sort_spans();
            let mut bytes =
                Vec::with_capacity(self.bytes.len() + self.spans.len() * size_of::<u32>());
            for (start, end) in self.spans {
                write_record(&mut bytes, &self.bytes[start as usize..end as usize])?;
            }
            return Ok(Records::Memory(Cursor::new(bytes)));
        }
        let scratch = self.scratch.clone();
        let (mut tape, mut runs) = self.into_runs()?;
        if runs > 1 {
            let mut other = scratch.open()?;
            while runs > 1 {
                other.clear()?;
                let merged = runs.div_ceil(FAN_IN);
                let removed_headers = (runs - merged) as u64 * 8;
                let length = tape.charged.checked_sub(removed_headers).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid plan tape length")
                })?;
                other.reserve(length)?;
                merge(&tape.file, &mut other.file, runs)?;
                std::mem::swap(&mut tape, &mut other);
                runs = merged;
            }
        }
        tape.seek(SeekFrom::Start(8))?;
        Ok(Records::Disk(BufReader::with_capacity(BUFFER, tape)))
    }
}

struct Run<'a> {
    tape: &'a File,
    next: u64,
    end: u64,
}

impl Read for Run<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = (self.end - self.next).min(buffer.len() as u64) as usize;
        if limit == 0 {
            return Ok(0);
        }
        let read = self.tape.read_at(&mut buffer[..limit], self.next)?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated plan run"));
        }
        self.next += read as u64;
        Ok(read)
    }
}

fn open_run(tape: &File, start: u64, size: u64) -> io::Result<Run<'_>> {
    let mut field = [0; 8];
    tape.read_exact_at(&mut field, start)?;
    let length = u64::from_le_bytes(field);
    let next = start + 8;
    let end = next
        .checked_add(length)
        .filter(|end| length != 0 && *end <= size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid plan run"))?;
    Ok(Run { tape, next, end })
}

fn merge(input: &File, output: &mut File, runs: usize) -> io::Result<()> {
    let full_size = input.metadata()?.len();
    let mut start = 0;
    let mut writer = BufWriter::with_capacity(BUFFER, output);
    for first in (0..runs).step_by(FAN_IN) {
        let mut sources = Vec::with_capacity(FAN_IN);
        let mut group_size = 0;
        for _ in first..runs.min(first + FAN_IN) {
            let run = open_run(input, start, full_size)?;
            group_size += run.end - run.next;
            start = run.end;
            sources.push(BufReader::with_capacity(BUFFER, run));
        }
        writer.write_all(&group_size.to_le_bytes())?;
        let mut heads = BinaryHeap::with_capacity(sources.len());
        for (index, reader) in sources.iter_mut().enumerate() {
            let mut record = Vec::new();
            if read_record(reader, &mut record)? {
                heads.push(Reverse((record, index)));
            }
        }
        while let Some(Reverse((mut record, index))) = heads.pop() {
            write_record(&mut writer, &record)?;
            if read_record(&mut sources[index], &mut record)? {
                heads.push(Reverse((record, index)));
            }
        }
    }
    if start != full_size {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Trailing plan runs"));
    }
    writer.flush()
}

pub fn read_record(reader: &mut impl BufRead, bytes: &mut Vec<u8>) -> io::Result<bool> {
    if reader.fill_buf()?.is_empty() {
        return Ok(false);
    }
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_RECORD {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid plan record length"));
    }
    bytes.resize(length, 0);
    reader.read_exact(bytes)?;
    Ok(true)
}

fn write_record(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(path: &Path, limit: u64) -> Scratch {
        let scratch = Scratch::new(path.to_path_buf(), []);
        scratch
            .0
            .ready
            .set(Ok((path.to_path_buf(), limit)))
            .expect("empty scratch state");
        scratch
    }

    #[test]
    fn scratch_rejects_an_aliased_sync_root() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("dest");
        let alias = temp.path().join("alias");
        std::fs::create_dir(&dest)?;
        std::os::unix::fs::symlink(&dest, &alias)?;

        let scratch = Scratch::new(dest, [alias.as_path()]);
        let error = scratch.location().expect_err("scratch must be outside the sync root");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn small_sort_does_not_need_a_scratch_directory() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let mut sort = Sort::new(&Scratch::new(temp.path().join("absent"), []));
        sort.push(b"z")?;
        sort.push(b"a")?;
        let mut records = sort.finish()?;
        assert!(matches!(records, Records::Memory(_)));
        let mut bytes = Vec::new();
        assert!(read_record(&mut records, &mut bytes)?);
        assert_eq!(bytes, b"a");
        assert!(read_record(&mut records, &mut bytes)?);
        assert_eq!(bytes, b"z");
        assert!(!read_record(&mut records, &mut bytes)?);
        Ok(())
    }

    #[test]
    fn active_tapes_share_the_budget_and_return_it_on_drop() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let scratch = limited(temp.path(), 1_100_000);
        let mut first = Sort::new(&scratch);
        let mut second = Sort::new(&scratch);
        let record = vec![b'x'; MAX_RECORD];
        for _ in 0..RUN_BYTES / MAX_RECORD {
            first.push(&record)?;
            second.push(&record)?;
        }
        first.push(&record)?;
        let error = second.push(&record).expect_err("the shared budget is occupied");
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        drop(first);
        second.push(&record)?;
        drop(second);
        assert_eq!(*scratch.0.live_bytes.lock().expect("budget state"), 0);
        assert!(temp.path().read_dir()?.next().is_none());
        Ok(())
    }

    #[test]
    fn adjacent_spills_join_only_in_key_order() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let scratch = Scratch::new(temp.path().to_path_buf(), []);
        let build = || -> io::Result<Sort> {
            let mut sort = Sort::new(&scratch);
            for chunk in [b"ba", b"db", b"ec", b"ba", b"gf"] {
                for byte in chunk {
                    sort.push(&[*byte])?;
                }
                sort.flush_run()?;
            }
            assert_eq!(sort.runs, 3);
            assert_eq!(*scratch.0.live_bytes.lock().expect("budget state"), 10 * 5 + 3 * 8);
            Ok(sort)
        };

        let mut replayed = Vec::new();
        build()?.replay(|record| {
            replayed.extend_from_slice(record);
            Ok(())
        })?;
        assert_eq!(replayed, b"abbdceabfg");

        let mut records = build()?.finish()?;
        let mut sorted = Vec::new();
        let mut record = Vec::new();
        while read_record(&mut records, &mut record)? {
            sorted.extend_from_slice(&record);
        }
        assert_eq!(sorted, b"aabbbcdefg");
        drop(records);
        assert_eq!(*scratch.0.live_bytes.lock().expect("budget state"), 0);
        Ok(())
    }

    #[test]
    fn merge_reserves_output_before_it_writes() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let scratch = limited(temp.path(), 2_000_000);
        let mut sorter = Sort::new(&scratch);
        let record = vec![b'x'; MAX_RECORD];
        for _ in 0..RUN_BYTES / MAX_RECORD {
            sorter.push(&record)?;
        }
        sorter.push(b"a")?;
        let error = sorter.finish().err().expect("two tapes exceed the budget");
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert_eq!(*scratch.0.live_bytes.lock().expect("budget state"), 0);
        assert!(temp.path().read_dir()?.next().is_none());
        Ok(())
    }
}
