//! Enumerate regular files and load ignore rules through the tree's directory handle.

#[cfg(unix)]
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, FileType};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::overrides::{Override, OverrideBuilder};
use ignore::Match;
use rayon::prelude::*;

use crate::io::is_reserved;
#[cfg(all(unix, feature = "blake3"))]
use crate::links::Stamp;
use crate::receiver::open_regular;

#[derive(Default)]
struct Rules {
    parent: Option<Arc<Rules>>,
    ignore: Option<Gitignore>,
    git: Option<Gitignore>,
    exclude: Option<Gitignore>,
    repository: bool,
}

#[derive(Default)]
struct RuleFiles {
    ignore: bool,
    git_ignore: bool,
    git: Option<FileType>,
    jj: bool,
}

impl RuleFiles {
    fn observe(&mut self, name: &std::ffi::OsStr, kind: FileType) {
        if name == ".ignore" {
            self.ignore = kind.is_file();
        } else if name == ".gitignore" {
            self.git_ignore = kind.is_file();
        } else if name == ".git" {
            self.git = Some(kind);
        } else if name == ".jj" {
            self.jj = kind.is_dir();
        }
    }
}

#[derive(Default)]
pub(crate) struct Task {
    pub(crate) path: PathBuf,
    parent_rules: Option<Arc<Rules>>,
}

pub(crate) struct Leaf {
    pub(crate) path: PathBuf,
    #[cfg(unix)]
    pub(crate) is_link: bool,
}

#[derive(Default)]
pub(crate) struct Entries {
    pub(crate) files: Vec<Leaf>,
    pub(crate) directories: Vec<Task>,
    pub(crate) is_wide: bool,
    pub(crate) opaque: bool,
}

pub(crate) fn overrides(exclude_patterns: &[String]) -> Result<Override> {
    let mut overrides = OverrideBuilder::new("");
    for pattern in exclude_patterns {
        overrides
            .add(&format!("!{pattern}"))
            .with_context(|| format!("Invalid exclude pattern {pattern:?}"))?;
    }
    Ok(overrides.build()?)
}

pub(crate) fn paths(root: &Dir, exclude_patterns: &[String]) -> Result<Vec<PathBuf>> {
    let overrides = overrides(exclude_patterns)?;
    let mut files = Vec::new();
    let mut current = vec![Task::default()];
    while !current.is_empty() {
        let scanned = current
            .into_par_iter()
            .map(|task| list(root, &task, &overrides))
            .collect::<Result<Vec<_>>>()?;
        current = Vec::new();
        for entries in scanned {
            files.extend(entries.files.into_iter().map(|file| file.path));
            current.extend(entries.directories);
        }
    }

    files.sort_unstable();
    Ok(files)
}

pub(crate) fn list(root: &Dir, task: &Task, overrides: &Override) -> Result<Entries> {
    list_up_to(root, task, overrides, false, usize::MAX, usize::MAX)
}

pub(crate) fn list_up_to(
    root: &Dir,
    task: &Task,
    overrides: &Override,
    links: bool,
    name_budget: usize,
    child_budget: usize,
) -> Result<Entries> {
    let mut name_bytes = 0usize;
    let opened = if task.path.as_os_str().is_empty() {
        None
    } else {
        Some(
            root.open_dir_nofollow(&task.path)
                .with_context(|| format!("Cannot open directory {}", task.path.display()))?,
        )
    };
    let dir = opened.as_ref().unwrap_or(root);
    let mut rule_files = RuleFiles::default();
    let mut entries = Entries::default();
    for entry in dir
        .entries()
        .with_context(|| format!("Cannot read directory {:?}", task.path))?
    {
        let entry = entry?;
        let name = entry.file_name();
        if is_reserved(&name) {
            entries.opaque = true;
            continue;
        }
        let kind = entry.file_type()?;
        if !(kind.is_dir() || kind.is_file() || links && kind.is_symlink()) {
            entries.opaque = true;
            continue;
        }

        if (kind.is_dir() || kind.is_file()) && name.as_encoded_bytes().starts_with(b".") {
            rule_files.observe(&name, kind);
        }
        name_bytes = name_bytes
            .saturating_add(task.path.as_os_str().len() + name.len() + std::mem::size_of::<Task>());
        if name_bytes > name_budget || (kind.is_dir() && entries.directories.len() >= child_budget)
        {
            return Ok(Entries { is_wide: true, ..Entries::default() });
        }
        let path = task.path.join(name);
        if kind.is_dir() {
            entries.directories.push(Task { path, parent_rules: None });
        } else {
            entries.files.push(Leaf {
                path,
                #[cfg(unix)]
                is_link: kind.is_symlink(),
            });
        }
    }

    let rules = rules_in(dir, task, rule_files)
        .with_context(|| format!("Cannot load ignore rules in {:?}", task.path))?;
    if rules.is_some() || !overrides.is_empty() {
        let keep = |path: &Path, is_dir| kept(overrides, rules.as_deref(), path, is_dir);

        let count = entries.files.len() + entries.directories.len();
        entries.files.retain(|file| keep(&file.path, false));
        entries.directories.retain_mut(|child| {
            if keep(&child.path, true) {
                child.parent_rules = rules.clone();
                true
            } else {
                false
            }
        });
        entries.opaque |= count != entries.files.len() + entries.directories.len();
    }
    Ok(entries)
}

fn kept(overrides: &Override, rules: Option<&Rules>, path: &Path, is_dir: bool) -> bool {
    match overrides.matched(path, is_dir) {
        Match::Ignore(_) => false,
        Match::Whitelist(_) => true,
        Match::None => !is_ignored(rules, path, is_dir),
    }
}

#[cfg(unix)]
impl Task {
    pub(crate) fn child(&self, name: &OsStr) -> Self {
        Self {
            path: self.path.join(name),
            parent_rules: self.parent_rules.clone(),
        }
    }
}

#[cfg(unix)]
pub(crate) fn stream_names(
    root: &Dir,
    task: &Task,
    overrides: &Override,
    links: bool,
    mut emit: impl FnMut(&OsStr, FileType) -> io::Result<()>,
) -> Result<(Task, bool)> {
    let (dir, rules) = directory_rules(root, task)?;
    let mut opaque = false;
    for item in dir.entries()? {
        let item = item?;
        let name = item.file_name();
        if is_reserved(&name) {
            opaque = true;
            continue;
        }
        let kind = item.file_type()?;
        if (kind.is_file() || kind.is_dir() || links && kind.is_symlink())
            && (rules.is_none() && overrides.is_empty()
                || kept(overrides, rules.as_deref(), &task.path.join(&name), kind.is_dir()))
        {
            emit(&name, kind)?;
        } else {
            opaque = true;
        }
    }
    Ok((
        Task {
            path: task.path.clone(),
            parent_rules: rules,
        },
        opaque,
    ))
}

#[cfg(unix)]
pub(crate) fn keeps_entry(
    root: &Dir,
    task: Option<&Task>,
    overrides: &Override,
    path: &Path,
    is_dir: bool,
) -> Result<bool> {
    let Some(task) = task else {
        return Ok(false);
    };
    let (_, rules) = directory_rules(root, task)?;
    Ok(kept(overrides, rules.as_deref(), path, is_dir))
}

#[cfg(unix)]
fn open_scan_directory(root: &Dir, path: &Path) -> io::Result<Dir> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    root.open_dir_nofollow(path)
}

#[cfg(unix)]
fn directory_rules(root: &Dir, task: &Task) -> Result<(Dir, Option<Arc<Rules>>)> {
    let dir = open_scan_directory(root, &task.path)?;
    let rules = rules_for_directory(&dir, task)?;
    Ok((dir, rules))
}

#[cfg(unix)]
fn rules_for_directory(dir: &Dir, task: &Task) -> Result<Option<Arc<Rules>>> {
    let mut features = RuleFiles::default();
    for name in [".ignore", ".gitignore", ".git", ".jj"] {
        if let Some(metadata) = entry_metadata(dir, name)? {
            let kind = metadata.file_type();
            if kind.is_file() || kind.is_dir() {
                features.observe(OsStr::new(name), kind);
            }
        }
    }
    rules_in(dir, task, features)
}

#[cfg(all(unix, feature = "blake3"))]
pub(crate) type IgnoreWitness = [Option<Stamp>; 3];

/// Observe the ignore files used for this directory, including inode change times.
#[cfg(all(unix, feature = "blake3"))]
pub(crate) fn ignore_witness(dir: &Dir) -> Result<IgnoreWitness> {
    fn regular_stamp(dir: &Dir, name: &str) -> io::Result<Option<Stamp>> {
        entry_metadata(dir, name)?
            .filter(|metadata| metadata.is_file())
            .as_ref()
            .map(Stamp::read)
            .transpose()
    }

    let ignore = regular_stamp(dir, ".ignore")?;
    let git = regular_stamp(dir, ".gitignore")?;
    let exclude = if entry_metadata(dir, ".git")?.is_some_and(|metadata| metadata.is_dir()) {
        match git_info(dir)? {
            Some(info) => regular_stamp(&info, "exclude")?,
            None => None,
        }
    } else {
        None
    };
    Ok([ignore, git, exclude])
}

#[cfg(all(unix, feature = "blake3"))]
pub(crate) fn visit_leaves(
    root: &Dir,
    excludes: &[String],
    links: bool,
    mut visit: impl FnMut(PathBuf, bool) -> Result<()>,
    mut visit_directory: Option<
        impl FnMut(PathBuf, Stamp, bool, Option<IgnoreWitness>) -> Result<()>,
    >,
    observe_rules: bool,
) -> Result<()> {
    struct Snapshot {
        stamp: Stamp,
        opaque: bool,
    }

    struct Cursor {
        task: Task,
        entries: cap_std::fs::ReadDir,
        snapshot: Option<Snapshot>,
    }

    fn cursor(
        root: &Dir,
        mut task: Task,
        directories: bool,
        witnesses: Option<&mut Vec<IgnoreWitness>>,
    ) -> Result<Cursor> {
        let dir = open_scan_directory(root, &task.path)
            .with_context(|| format!("Cannot open directory scan {:?}", task.path))?;
        let snapshot = if directories && !task.path.as_os_str().is_empty() {
            let stamp = Stamp::read(&dir.dir_metadata()?)?;
            if let Some(witnesses) = witnesses {
                witnesses.push(ignore_witness(&dir)?);
            }
            Some(Snapshot { stamp, opaque: false })
        } else {
            None
        };
        task.parent_rules = rules_for_directory(&dir, &task)
            .with_context(|| format!("Cannot load ignore rules in {:?}", task.path))?;
        Ok(Cursor { task, entries: dir.entries()?, snapshot })
    }

    let directories = visit_directory.is_some();
    let mut witnesses = (directories && observe_rules).then(Vec::new);
    let overrides = overrides(excludes)?;
    let mut pending = vec![cursor(root, Task::default(), directories, None)?];
    while let Some(Cursor { task, entries, snapshot }) = pending.last_mut() {
        let Some(entry) = entries.next() else {
            let finished = pending.pop().context("Missing directory scan")?;
            if let (Some(visit), Some(snapshot)) = (&mut visit_directory, finished.snapshot) {
                let path = finished.task.path;
                let dir = open_scan_directory(root, &path)?;
                anyhow::ensure!(
                    Stamp::read(&dir.dir_metadata()?)? == snapshot.stamp,
                    "Source directory changed at {path:?}"
                );
                let rules = if let Some(witnesses) = &mut witnesses {
                    let before = witnesses.pop().context("Missing source ignore witness")?;
                    anyhow::ensure!(
                        ignore_witness(&dir)? == before,
                        "Source ignore rules changed at {path:?}"
                    );
                    Some(before)
                } else {
                    None
                };
                visit(path, snapshot.stamp, snapshot.opaque, rules)?;
            }
            continue;
        };
        let entry = entry?;
        let name = entry.file_name();
        if is_reserved(&name) {
            if let Some(snapshot) = snapshot {
                snapshot.opaque = true;
            }
            continue;
        }
        let kind = entry.file_type()?;
        if !(kind.is_file() || kind.is_dir() || links && kind.is_symlink()) {
            if let Some(snapshot) = snapshot {
                snapshot.opaque = true;
            }
            continue;
        }
        let path = task.path.join(name);
        if !kept(&overrides, task.parent_rules.as_deref(), &path, kind.is_dir()) {
            if let Some(snapshot) = snapshot {
                snapshot.opaque = true;
            }
            continue;
        }
        if kind.is_dir() {
            let child = Task {
                path,
                parent_rules: task.parent_rules.clone(),
            };
            pending.push(cursor(root, child, directories, witnesses.as_mut())?);
        } else {
            visit(path, kind.is_symlink())?;
        }
    }
    Ok(())
}

/// Source-side filters for one stream of deletion candidates.
#[cfg(all(unix, feature = "blake3"))]
pub(crate) struct DeleteRules {
    overrides: Override,
    parent: PathBuf,
    parents: Vec<DeleteParent>,
}

#[cfg(all(unix, feature = "blake3"))]
struct DeleteParent {
    rules: Option<Arc<Rules>>,
    missing: bool,
}

#[cfg(all(unix, feature = "blake3"))]
impl DeleteRules {
    pub(crate) fn new(excludes: &[String]) -> Result<Self> {
        Ok(Self {
            overrides: overrides(excludes)?,
            parent: PathBuf::new(),
            parents: Vec::new(),
        })
    }

    /// Check only filters. The caller verifies that the source entry is absent.
    ///
    /// Reuse this cursor for ordered candidates under one source root. A fresh
    /// cursor reloads the rules for the final source proof.
    pub(crate) fn allows(&mut self, root: &Dir, path: &Path, is_dir: bool) -> Result<bool> {
        use std::path::Component;

        let parent = path.parent().context("Missing deletion candidate parent")?;
        let mut path_len = 0;
        for component in path.components() {
            let Component::Normal(name) = component else {
                anyhow::bail!("Expected a relative deletion candidate path");
            };
            if is_reserved(name) {
                return Ok(false);
            }
            anyhow::ensure!(
                !name.as_encoded_bytes().contains(&0),
                "NUL in deletion candidate path"
            );
            path_len += usize::from(path_len != 0) + name.len();
        }
        anyhow::ensure!(
            path_len == path.as_os_str().len(),
            "Expected a canonical relative deletion candidate path"
        );

        if self.parents.is_empty() {
            let (_, rules) = directory_rules(root, &Task::default())?;
            self.parents.push(DeleteParent { rules, missing: false });
        }
        while !parent.starts_with(&self.parent) {
            self.parent.pop();
            self.parents.pop();
        }
        let remaining = parent.strip_prefix(&self.parent)?;
        for component in remaining.components() {
            let previous = self.parents.last().context("Missing deletion filter ancestry")?;
            let next = self.parent.join(component.as_os_str());
            if !kept(&self.overrides, previous.rules.as_deref(), &next, true) {
                return Ok(false);
            }

            // Carry the applicable ancestor rules into a source subtree that is absent.
            let mut observed = DeleteParent {
                rules: previous.rules.clone(),
                missing: true,
            };
            if !previous.missing {
                let directory =
                    crate::receiver::open_parent(root, &next).and_then(|(parent, name)| {
                        parent.as_ref().unwrap_or(root).open_dir_nofollow(name)
                    });
                match directory {
                    Ok(dir) => {
                        let task = Task {
                            path: next.clone(),
                            parent_rules: observed.rules.take(),
                        };
                        observed.rules = rules_for_directory(&dir, &task)
                            .with_context(|| format!("Cannot load deletion filters in {next:?}"))?;
                        observed.missing = false;
                    },
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error)
                        if error.kind() == io::ErrorKind::NotADirectory
                            || error.raw_os_error()
                                == Some(rustix::io::Errno::LOOP.raw_os_error()) =>
                    {
                        return Ok(false);
                    },
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("Cannot inspect source directory {next:?}"));
                    },
                }
            }
            self.parents.push(observed);
            self.parent = next;
        }
        let rules = &self.parents.last().context("Missing deletion filters")?.rules;
        Ok(kept(&self.overrides, rules.as_deref(), path, is_dir))
    }
}

fn rules_in(dir: &Dir, task: &Task, files: RuleFiles) -> Result<Option<Arc<Rules>>> {
    let ignore = files.ignore.then(|| load_patterns(dir, ".ignore", &task.path)).transpose()?;
    let git = files
        .git_ignore
        .then(|| load_patterns(dir, ".gitignore", &task.path))
        .transpose()?;
    let repository = files.git.is_some() || files.jj;

    let exclude = if files.git.is_some_and(|kind| kind.is_dir()) {
        match git_info(dir)? {
            Some(info)
                if entry_metadata(&info, "exclude")?.is_some_and(|metadata| metadata.is_file()) =>
            {
                Some(load_patterns(&info, "exclude", &task.path)?)
            },
            _ => None,
        }
    } else {
        None
    };

    if ignore.is_none() && git.is_none() && exclude.is_none() && !repository {
        return Ok(task.parent_rules.clone());
    }

    Ok(Some(Arc::new(Rules {
        parent: task.parent_rules.clone(),
        ignore,
        git,
        exclude,
        repository,
    })))
}

fn git_info(dir: &Dir) -> io::Result<Option<Dir>> {
    let git = dir.open_dir_nofollow(".git")?;
    match git.open_dir_nofollow("info") {
        Ok(info) => Ok(Some(info)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn entry_metadata(dir: &Dir, name: &str) -> io::Result<Option<cap_std::fs::Metadata>> {
    match dir.symlink_metadata(name) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn load_patterns(dir: &Dir, name: &str, path: &Path) -> Result<Gitignore> {
    const MAX_PATTERN_BYTES: u64 = 100 * 1024 * 1024;

    let (file, before) = open_regular(dir, Path::new(name))?;
    if before.len() > MAX_PATTERN_BYTES {
        anyhow::bail!("Ignore file {name} is too large");
    }
    let mut builder = GitignoreBuilder::new(path);
    let mut reader = BufReader::new((&file).take(MAX_PATTERN_BYTES + 1));
    for (index, line) in reader.by_ref().lines().enumerate() {
        let line = line.with_context(|| format!("Cannot read {name} line {}", index + 1))?;
        let pattern = if index == 0 {
            line.strip_prefix('\u{feff}').unwrap_or(&line)
        } else {
            &line
        };
        builder
            .add_line(None, pattern)
            .with_context(|| format!("Invalid {name} pattern at line {}", index + 1))?;
    }
    let after = file.metadata()?;
    if reader.into_inner().limit() == 0
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        anyhow::bail!("Ignore file {name} changed during the scan");
    }
    Ok(builder.build()?)
}

fn is_ignored(mut rules: Option<&Rules>, path: &Path, is_dir: bool) -> bool {
    let mut git = None;
    let mut exclude = None;
    let mut repository = false;

    while let Some(current) = rules {
        if let Some(ignored) = matches(current.ignore.as_ref(), path, is_dir) {
            return ignored;
        }

        if !repository {
            git = git.or_else(|| matches(current.git.as_ref(), path, is_dir));
            exclude = exclude.or_else(|| matches(current.exclude.as_ref(), path, is_dir));
            repository = current.repository;
        }
        rules = current.parent.as_deref();
    }

    repository && git.or(exclude).unwrap_or(false)
}

fn matches(matcher: Option<&Gitignore>, path: &Path, is_dir: bool) -> Option<bool> {
    match matcher?.matched(path, is_dir) {
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
        Match::None => None,
    }
}

#[cfg(all(test, unix, feature = "blake3"))]
mod tests {
    use super::*;
    use cap_std::ambient_authority;

    #[test]
    fn deletion_filters_follow_source_ancestry_into_missing_directories() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        root.write(".ignore", "*.tmp\n")?;
        root.create_dir("kept")?;
        root.write("kept/.ignore", "!*.tmp\nprotected/\n")?;
        root.write("plain", "source file")?;

        let mut rules = DeleteRules::new(&["ignored/".into()])?;
        for (path, is_dir, expected) in [
            ("ignored/deep/file", false, false),
            ("kept/missing", true, true),
            ("kept/missing/deep/file.tmp", false, true),
            ("kept/protected", true, false),
            ("kept/protected/file.tmp", false, false),
            ("other/deep/file.tmp", false, false),
            ("other/deep/regular", false, true),
            ("plain/child", false, false),
        ] {
            assert_eq!(rules.allows(&root, Path::new(path), is_dir)?, expected, "{path}");
        }

        root.write("kept/.ignore", "*.tmp\n")?;
        let mut rules = DeleteRules::new(&[])?;
        assert!(!rules.allows(&root, Path::new("kept/missing/deep/file.tmp"), false)?);
        Ok(())
    }

    #[test]
    fn deletion_filters_report_unreadable_ignore_rules() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        root.create_dir("branch")?;
        root.write("branch/.ignore", [0xff])?;

        let mut rules = DeleteRules::new(&[])?;
        let error = rules.allows(&root, Path::new("branch/leaf"), false).unwrap_err();
        assert!(error.to_string().contains("Cannot load deletion filters"));
        Ok(())
    }
}
