//! Restore temporary owner write access after directory publication.
use std::fs::{File, Permissions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{ensure, Context, Result};
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;

use super::{
    can_set_group_id, nofollow_options, open_parent, open_regular, sync_directory,
    sync_directory_file,
};
use crate::disk_plan::take;

const JOURNAL: &str = "directory-access";
const HEADER: &[u8] = b"janice-directory-access-1\0";
const OWNER_WRITE: u32 = 0o200;
const OWNER_READ_SEARCH: u32 = 0o500;
const MODE: u32 = 0o7777;
const WITNESS_LEN: usize = 28;
const MAX_RECORD: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct DirectoryAccess {
    pub(super) enabled: bool,
    log: Mutex<Option<File>>,
}

impl DirectoryAccess {
    pub(super) fn write_access(&self, directory: &Dir, path: &Path, staging: &Dir) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0 {
            return Ok(());
        }
        {
            use cap_std::fs::MetadataExt;

            let metadata = directory.dir_metadata()?;
            if metadata.uid() != uid || metadata.mode() & OWNER_WRITE != 0 {
                return Ok(());
            }
        }

        let mut log = self
            .log
            .lock()
            .map_err(|_| anyhow::anyhow!("Directory access state unavailable"))?;
        let file = directory.open(".")?.into_std();
        let metadata = file.metadata()?;
        let mode = metadata.mode() & MODE;
        if metadata.uid() != uid || mode & OWNER_WRITE != 0 {
            return Ok(());
        }
        ensure!(
            mode & OWNER_READ_SEARCH == OWNER_READ_SEARCH,
            "Directory access cannot be restored at {path:?}"
        );

        ensure!(
            mode & 0o2000 == 0 || can_set_group_id(metadata.gid())?,
            "Cannot retain the directory set-group-ID bit at {path:?}"
        );

        let relative = path.as_os_str().as_bytes();
        let size = WITNESS_LEN + relative.len();
        ensure!(size <= MAX_RECORD, "Directory access path exceeds its journal limit");
        if !path.as_os_str().is_empty() {
            super::validate_path(path)?;
        }
        if log.is_none() {
            let mut options = nofollow_options();
            use cap_std::fs::OpenOptionsExt;
            options.append(true).create_new(true).mode(0o600);
            let mut journal = staging.open_with(JOURNAL, &options)?.into_std();
            journal.write_all(HEADER)?;
            journal.sync_all()?;
            sync_directory(staging, Path::new("."))?;
            *log = Some(journal);
        }
        let journal = log.as_mut().context("Missing directory access journal")?;
        let mut record = Vec::with_capacity(4 + size);
        record.extend_from_slice(&u32::try_from(size)?.to_le_bytes());
        record.extend_from_slice(&metadata.dev().to_le_bytes());
        record.extend_from_slice(&metadata.ino().to_le_bytes());
        record.extend_from_slice(&uid.to_le_bytes());
        record.extend_from_slice(&metadata.gid().to_le_bytes());
        record.extend_from_slice(&mode.to_le_bytes());
        record.extend_from_slice(relative);
        journal.write_all(&record)?;
        journal.sync_all()?;
        file.set_permissions(Permissions::from_mode(mode | OWNER_WRITE))?;
        ensure!(
            file.metadata()?.mode() & MODE == mode | OWNER_WRITE,
            "Cannot retain directory permission bits at {path:?}"
        );
        Ok(())
    }

    pub(super) fn restore(&self, root: &Dir, staging: &Dir) -> Result<()> {
        self.log
            .lock()
            .map_err(|_| anyhow::anyhow!("Directory access state unavailable"))?
            .take();
        let file = match open_regular(staging, Path::new(JOURNAL)) {
            Ok((file, _)) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let mut stream = BufReader::new(file);
        let mut header = [0; HEADER.len()];
        match stream.read_exact(&mut header) {
            Ok(()) => {
                ensure!(header == HEADER, "Unknown directory access journal");
                restore_records(&mut stream, root)?;
            },
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => (),
            Err(error) => return Err(error.into()),
        }
        staging.remove_file(JOURNAL)?;
        sync_directory(staging, Path::new("."))?;
        Ok(())
    }
}

fn restore_records(mut stream: impl Read, root: &Dir) -> Result<()> {
    use std::ffi::OsStr;

    let mut buffer = Vec::new();
    loop {
        let mut length = [0u8; 4];
        match stream.read_exact(&mut length) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let length = usize::try_from(u32::from_le_bytes(length))?;
        ensure!((WITNESS_LEN..=MAX_RECORD).contains(&length), "Invalid directory access record");
        buffer.resize(length, 0);
        match stream.read_exact(&mut buffer) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let mut fields = buffer.as_slice();
        let device = u64::from_le_bytes(take(&mut fields)?);
        let inode = u64::from_le_bytes(take(&mut fields)?);
        let uid = u32::from_le_bytes(take(&mut fields)?);
        let gid = u32::from_le_bytes(take(&mut fields)?);
        let mode = u32::from_le_bytes(take(&mut fields)?);
        ensure!(
            mode & !MODE == 0 && mode & (OWNER_READ_SEARCH | OWNER_WRITE) == OWNER_READ_SEARCH,
            "Invalid directory access mode"
        );
        let path = Path::new(OsStr::from_bytes(fields));
        let file = if fields.is_empty() {
            root.open(".")?.into_std()
        } else {
            super::validate_path(path)?;
            let (parent, name) = open_parent(root, path)?;
            parent.as_ref().unwrap_or(root).open_dir_nofollow(name)?.open(".")?.into_std()
        };
        let found = file.metadata()?;
        let current = found.mode() & MODE;
        ensure!(
            found.dev() == device
                && found.ino() == inode
                && found.uid() == uid
                && found.gid() == gid
                && (current == mode || current == mode | OWNER_WRITE),
            "Directory changed before access restoration at {path:?}"
        );
        if current != mode {
            ensure!(
                mode & 0o2000 == 0 || can_set_group_id(gid)?,
                "Cannot restore the directory set-group-ID bit at {path:?}"
            );
            file.set_permissions(Permissions::from_mode(mode))?;
            ensure!(
                file.metadata()?.mode() & MODE == mode,
                "Cannot restore directory access at {path:?}"
            );
        }
        sync_directory_file(&file)?;
    }
}
