use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::SystemTime;

use tempfile::tempdir;

fn set_modified(path: &Path, time: SystemTime) -> std::io::Result<()> {
    // Windows requires write-attributes access to set timestamps.
    fs::OpenOptions::new().write(true).open(path)?.set_modified(time)
}

#[test]
fn rename_removes_old_path_only_with_delete() -> std::io::Result<()> {
    for delete in [false, true] {
        let dir = tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        fs::create_dir(&source)?;
        fs::create_dir(&dest)?;
        fs::write(source.join("new.txt"), b"same content")?;
        fs::write(dest.join("old.txt"), b"same content")?;

        let mut jan = Command::new(env!("CARGO_BIN_EXE_jan"));
        jan.args([&source, &dest]).args(["--yes", "--verify"]);
        if delete {
            jan.arg("--delete");
        }

        let output = jan.output()?;
        assert!(output.status.success(), "{:?}", output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("12B copied") || stdout.contains("0B copied, 12B reused"));
        assert_eq!(fs::read(dest.join("new.txt"))?, b"same content");
        assert_eq!(dest.join("old.txt").exists(), !delete);
    }
    Ok(())
}

#[test]
fn file_source_fails_without_changing_destination() -> std::io::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::write(&source, b"not a directory")?;
    fs::create_dir(&dest)?;
    let retained = dest.join("keep.txt");
    fs::write(&retained, b"keep")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--delete"])
        .output()?;

    assert!(!output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Not a directory"));
    assert_eq!(fs::read(retained)?, b"keep");
    assert_eq!(fs::read_dir(&dest)?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn incomplete_source_scan_fails_without_changing_destination() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    let unreadable = source.join("unreadable");
    fs::create_dir_all(&unreadable)?;
    fs::create_dir_all(dest.join("unreadable"))?;
    fs::write(unreadable.join("keep.txt"), b"source")?;
    let retained = dest.join("unreadable/keep.txt");
    fs::write(&retained, b"destination")?;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))?;

    let read_result = fs::read_dir(&unreadable);
    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--delete"])
        .output();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700))?;
    if read_result.is_ok() {
        return Ok(());
    }

    assert_eq!(read_result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    let output = output?;
    assert!(!output.status.success(), "{:?}", output);
    assert_eq!(fs::read(retained)?, b"destination");
    Ok(())
}

#[test]
fn dry_run_leaves_destination_untouched() -> std::io::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    fs::write(source.join("new.txt"), b"new")?;
    fs::write(dest.join("old.txt"), b"old")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--dry-run", "--delete"])
        .output()?;

    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::read(dest.join("old.txt"))?, b"old");
    assert_eq!(fs::read_dir(&dest)?.count(), 1);
    Ok(())
}

#[test]
fn competing_writer_cannot_apply_changes() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    fs::write(source.join("new.txt"), b"new")?;
    let first = janice::receiver::Receiver::open(&dest)?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .arg("--yes")
        .output()?;
    assert!(!output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Another Janice process"));
    assert!(!dest.join("new.txt").exists());

    drop(first);
    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .arg("--yes")
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::read(dest.join("new.txt"))?, b"new");
    Ok(())
}

#[test]
fn recovery_preserves_completed_files() -> std::io::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    let staging = dest.join(janice::JAN_TEMP_DIR);
    fs::create_dir(&source)?;
    fs::create_dir_all(&staging)?;
    fs::write(source.join("complete.txt"), b"complete")?;
    fs::write(dest.join("complete.txt"), b"complete")?;
    set_modified(
        &dest.join("complete.txt"),
        fs::metadata(source.join("complete.txt"))?.modified()?,
    )?;
    fs::write(staging.join("111-0.tmp"), b"incomplete")?;
    fs::write(staging.join("unrelated.txt"), b"unrelated")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .arg("--yes")
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("In sync"));
    assert_eq!(fs::read(dest.join("complete.txt"))?, b"complete");
    assert!(!staging.join("111-0.tmp").exists());
    assert_eq!(fs::read(staging.join("unrelated.txt"))?, b"unrelated");
    Ok(())
}

#[test]
fn destination_nested_in_source_is_rejected() -> std::io::Result<()> {
    let dir = tempdir()?;
    let dest = dir.path().join("nested");
    fs::create_dir(&dest)?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([dir.path(), &dest])
        .arg("--yes")
        .output()?;

    assert!(!output.status.success(), "{:?}", output);
    assert_eq!(fs::read_dir(&dest)?.count(), 0);
    Ok(())
}

#[test]
fn excluded_source_file_protects_matching_destination_path() -> std::io::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    fs::write(source.join(".ignore"), b"keep.txt\n")?;
    fs::write(source.join("keep.txt"), b"ignored source")?;
    fs::write(dest.join("keep.txt"), b"destination")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--delete"])
        .output()?;

    assert!(output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 kept"));
    assert_eq!(fs::read(dest.join("keep.txt"))?, b"destination");
    Ok(())
}

#[test]
fn changed_source_content_is_rejected_even_with_the_same_size_and_time() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    let path = source.join("file");
    fs::write(&path, b"old")?;
    fs::write(dest.join("file"), b"destination")?;
    let scanned = janice::scan_directory(&source)?;
    let mut receiver = janice::receiver::Receiver::open(&dest)?;
    let observed = receiver.scan(&[])?;
    let diff = janice::diff_scans(&scanned, &observed)?;

    fs::write(&path, b"new")?;
    set_modified(&path, scanned.files[0].mtime)?;
    let outcome = receiver.apply(&source, &observed, &diff, &janice::SyncOptions::default());

    let error = outcome.expect_err("the published content must match the plan");
    assert!(format!("{error:#}").contains("Hash verification failed"));
    assert_eq!(fs::read(dest.join("file"))?, b"destination");
    Ok(())
}

#[cfg(unix)]
#[test]
fn metadata_only_update_leaves_hard_link_untouched() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    let source_file = source.join("file");
    let dest_file = dest.join("file");
    let alias = dir.path().join("alias");

    fs::write(&source_file, b"same content")?;
    fs::set_permissions(&source_file, fs::Permissions::from_mode(0o600))?;
    let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    set_modified(&source_file, modified)?;
    fs::write(&dest_file, b"same content")?;
    fs::set_permissions(&dest_file, fs::Permissions::from_mode(0o644))?;
    fs::hard_link(&dest_file, &alias)?;
    let alias_time = fs::metadata(&alias)?.modified()?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .arg("--yes")
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::read(&dest_file)?, b"same content");
    assert_eq!(fs::metadata(&dest_file)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&dest_file)?.modified()?, modified);
    assert_eq!(fs::metadata(&alias)?.permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(&alias)?.modified()?, alias_time);
    Ok(())
}

#[test]
fn replacement_preserves_destination_changed_after_scan() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    fs::write(source.join("file"), b"source")?;
    fs::write(dest.join("file"), b"initial")?;
    let scanned = janice::scan_directory(&source)?;
    let mut receiver = janice::receiver::Receiver::open(&dest)?;
    let observed = receiver.scan(&[])?;
    let diff = janice::diff_scans(&scanned, &observed)?;

    fs::write(dest.join("file"), b"edited outside Janice")?;
    let outcome = receiver.apply(&source, &observed, &diff, &janice::SyncOptions::default());

    let error = outcome.expect_err("the observed destination is stale");
    assert!(format!("{error:#}").contains("Destination changed since it was scanned"));
    assert_eq!(fs::read(dest.join("file"))?, b"edited outside Janice");
    Ok(())
}

#[test]
fn quick_comparison_is_opt_in() -> std::io::Result<()> {
    use std::time::Duration;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    let source_file = source.join("file");
    let dest_file = dest.join("file");
    fs::write(&source_file, b"one")?;
    fs::write(&dest_file, b"two")?;
    let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    set_modified(&source_file, modified)?;
    set_modified(&dest_file, modified)?;

    let quick = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--quick", "--delete"])
        .output()?;
    assert!(quick.status.success(), "{:?}", quick);
    assert_eq!(fs::read(&dest_file)?, b"two");

    let strict = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .arg("--yes")
        .output()?;
    assert!(strict.status.success(), "{:?}", strict);
    assert_eq!(fs::read(dest_file)?, b"one");
    Ok(())
}

#[test]
fn discovery_honors_local_ignore_precedence() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join(".git/info"))?;
    fs::create_dir(root.join("nested"))?;
    fs::write(root.join(".git/info/exclude"), b"info-only\n")?;
    fs::write(root.join(".gitignore"), b"*.tmp\n")?;
    fs::write(root.join(".ignore"), b"!top.tmp\nroot-only\n")?;
    fs::write(root.join("nested/.gitignore"), b"!keep.tmp\n")?;
    for name in [
        "info-only",
        "root-only",
        "ignored.tmp",
        "top.tmp",
        "nested/keep.tmp",
        "nested/ignored.tmp",
        "nested/excluded",
    ] {
        fs::write(root.join(name), b"content")?;
    }

    let scan = janice::scan_directory_with_excludes(root, &["nested/excluded".into()])?;
    let paths = scan.files.iter().map(|file| file.path.as_path()).collect::<Vec<_>>();
    for file in ["top.tmp", "nested/keep.tmp"] {
        assert!(paths.contains(&std::path::Path::new(file)), "{file}");
    }
    for file in ["info-only", "root-only", "ignored.tmp", "nested/ignored.tmp", "nested/excluded"] {
        assert!(!paths.contains(&std::path::Path::new(file)), "{file}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn discovery_uses_only_regular_rule_files_inside_selected_root() -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;

    let dir = tempdir()?;
    let root = dir.path().join("tree");
    fs::create_dir_all(root.join(".git"))?;
    fs::write(dir.path().join(".ignore"), b"retained\n")?;
    symlink(dir.path().join(".ignore"), root.join(".gitignore"))?;
    fs::write(root.join("retained"), b"included")?;

    let scan = janice::scan_directory(&root)?;
    assert_eq!(scan.files.len(), 1);
    assert_eq!(scan.files[0].path, std::path::Path::new("retained"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn copy_preserves_reported_sparse_holes() -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    let source_file = source.join("image");
    let mut file = OpenOptions::new().read(true).write(true).create_new(true).open(&source_file)?;
    let size = 8 * 1024 * 1024;
    file.write_all(b"first extent")?;
    file.seek(SeekFrom::Start(size / 2))?;
    file.write_all(b"second extent")?;
    file.set_len(size)?;
    file.sync_all()?;

    let source_metadata = file.metadata()?;
    if !rustix::fs::seek(&file, rustix::fs::SeekFrom::Hole(0)).is_ok_and(|pos| pos < size) {
        return Ok(());
    }

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--verify"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);

    let mirrored = dest.join("image");
    let metadata = fs::metadata(&mirrored)?;
    assert_eq!(metadata.len(), size);
    assert_eq!(janice::hash_file(&source_file)?, janice::hash_file(&mirrored)?);
    assert!(metadata.blocks() <= source_metadata.blocks() + 16);
    Ok(())
}

#[cfg(unix)]
#[test]
fn skipped_symlink_preserves_the_matching_destination_directory() -> std::io::Result<()> {
    use std::os::unix::fs::symlink;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir_all(dest.join("alias"))?;
    symlink("missing", source.join("alias"))?;
    fs::write(source.join("new"), b"copy")?;
    fs::write(dest.join("alias/retained"), b"keep")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--delete"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::read(dest.join("alias/retained"))?, b"keep");
    assert_eq!(fs::read(dest.join("new"))?, b"copy");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn large_copy_is_independent_of_later_source_writes() -> anyhow::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    fs::create_dir(&source)?;
    fs::create_dir(&dest)?;
    let source_path = source.join("large");
    let target_path = dest.join("large");
    let length = 32 * 1024 * 1024;
    let mut file = fs::File::create(&source_path)?;
    file.set_len(length)?;
    file.write_all(b"first")?;
    file.sync_all()?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--verify", "-j2"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::metadata(&target_path)?.len(), length);
    assert_eq!(janice::hash::hash_file(&source_path)?, janice::hash::hash_file(&target_path)?);

    let inode = fs::metadata(&target_path)?.ino();
    fs::hard_link(&source_path, source.join("duplicate"))?;
    let duplicate = dest.join("duplicate");
    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--delete", "--verify", "-j2"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(fs::metadata(&target_path)?.ino(), inode);
    assert_ne!(fs::metadata(&duplicate)?.ino(), inode);
    assert_eq!(janice::hash::hash_file(&target_path)?, janice::hash::hash_file(&duplicate)?);

    fs::OpenOptions::new().write(true).open(&source_path)?.write_all(b"later")?;
    for path in [target_path, duplicate] {
        let mut prefix = [0; 5];
        fs::File::open(path)?.read_exact(&mut prefix)?;
        assert_eq!(&prefix, b"first");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn existing_staging_directory_requires_private_access() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for (mode, accepted) in [(0o755, true), (0o770, false)] {
        let dir = tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        let stage = dest.join(janice::JAN_TEMP_DIR);
        fs::create_dir(&source)?;
        fs::create_dir_all(&stage)?;
        fs::set_permissions(&stage, fs::Permissions::from_mode(mode))?;
        fs::write(source.join("new"), b"payload")?;
        fs::write(dest.join("old"), b"keep if unavailable")?;

        let output = Command::new(env!("CARGO_BIN_EXE_jan"))
            .args([&source, &dest])
            .args(["--yes", "--delete"])
            .output()?;

        assert_eq!(output.status.success(), accepted, "{:?}", output);
        assert_eq!(dest.join("new").exists(), accepted);
        assert_eq!(dest.join("old").exists(), !accepted);
        let expected = if accepted { 0o700 } else { mode };
        assert_eq!(fs::metadata(stage)?.permissions().mode() & 0o777, expected);
    }
    Ok(())
}

#[test]
fn verbose_dry_run_counts_matching_files() -> std::io::Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    for root in [&source, &dest] {
        fs::create_dir(root)?;
        fs::write(root.join("matching"), b"same")?;
        set_modified(
            &root.join("matching"),
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        )?;
    }
    fs::write(source.join("changed"), b"new")?;
    fs::write(dest.join("changed"), b"old")?;

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--dry-run", "--verbose"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    let summary = String::from_utf8_lossy(&output.stdout);
    assert_eq!(summary.matches("2 files checked, 7B").count(), 2, "{summary}");
    assert!(summary.contains("1 modified"), "{summary}");
    assert_eq!(fs::read(dest.join("changed"))?, b"old");
    assert!(!dest.join(janice::JAN_TEMP_DIR).exists());
    Ok(())
}

#[test]
fn strict_local_comparison_detects_change_at_end_of_large_file() -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};

    let dir = tempdir()?;
    let source = dir.path().join("source");
    let dest = dir.path().join("dest");
    let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    for (root, last_byte) in [(&source, b'S'), (&dest, b'D')] {
        fs::create_dir(root)?;
        let mut file = fs::File::create(root.join("large"))?;
        file.set_len(16 * 1024 * 1024)?;
        file.seek(SeekFrom::End(-1))?;
        file.write_all(&[last_byte])?;
        file.set_modified(mtime)?;
    }

    let mut jan = Command::new(env!("CARGO_BIN_EXE_jan"));
    let preview = jan.args([&source, &dest]).args(["--dry-run", "-j2"]).output()?;
    assert!(preview.status.success(), "{:?}", preview);
    assert!(String::from_utf8_lossy(&preview.stdout).contains("1 modified"));
    assert!(!dest.join(janice::JAN_TEMP_DIR).exists());

    let output = Command::new(env!("CARGO_BIN_EXE_jan"))
        .args([&source, &dest])
        .args(["--yes", "--verify", "-j2"])
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    let mut file = fs::File::open(dest.join("large"))?;
    file.seek(SeekFrom::End(-1))?;
    let mut bytes = [0];
    file.read_exact(&mut bytes)?;
    assert_eq!(bytes, [b'S']);
    assert_eq!(file.metadata()?.modified()?, mtime);
    Ok(())
}
