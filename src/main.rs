use anyhow::{Context, Result};
use clap::Parser;
use owo_colors::OwoColorize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant};

#[cfg(not(unix))]
use janice::core::{diff_scans_with_metadata, scan_quick};
use janice::paired::PreviewPaths;
#[cfg(unix)]
use janice::paired::{Comparison, ScanOptions};
#[cfg(not(unix))]
use janice::receiver::Receiver;
use janice::receiver::{check_roots, ApplyStats};
#[cfg(not(unix))]
use janice::DiffResult;
use janice::SyncOptions;

mod ssh;

#[derive(Parser)]
#[command(
    name = "jan",
    version,
    about = "Beautifully fast, simple & reliable file syncing"
)]
struct Cli {
    /// Source directory
    #[arg(required_unless_present = "receive_stdio")]
    source: Option<PathBuf>,

    /// Destination directory or OpenSSH host with --ssh
    #[arg(required_unless_present = "receive_stdio")]
    dest: Option<PathBuf>,

    /// Send to the configured destination on an OpenSSH host
    #[arg(long, conflicts_with_all = ["dry_run", "quick", "verify"])]
    ssh: bool,

    /// Receive a session on standard I/O into this operator-selected root
    #[arg(long, value_name = "ROOT", conflicts_with_all = [
        "source", "dest", "ssh", "dry_run", "yes", "quiet", "verbose", "threads",
        "exclude", "quick", "verify"
    ])]
    receive_stdio: Option<PathBuf>,

    /// Dry run (show changes without applying)
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Remove destination-only entries or authorize remote removals
    #[arg(short, long)]
    delete: bool,

    /// Skip confirmation prompt
    #[arg(short, long)]
    yes: bool,

    /// Quiet mode (no progress)
    #[arg(short, long)]
    quiet: bool,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,

    /// Number of threads (default: CPU count)
    #[arg(short = 'j', long, value_name = "THREADS")]
    threads: Option<usize>,

    /// Exclude files matching glob patterns (can be used multiple times)
    #[arg(short, long, value_name = "PATTERN")]
    exclude: Vec<String>,

    /// Skip content reads when size, modification time, and access bits match
    #[arg(long)]
    quick: bool,

    /// Copy symbolic links as symbolic links on Unix
    #[arg(short, long)]
    links: bool,

    /// Preserve hard-link groups among selected regular files on Unix
    #[arg(short = 'H', long)]
    hard_links: bool,

    /// Preserve modification times for selected directories on Unix
    #[arg(long)]
    directory_times: bool,

    /// Preserve directory timestamps, permission bits and POSIX ACLs on Linux
    #[arg(long)]
    directory_permissions: bool,

    /// Preserve regular-file POSIX ACLs and user extended attributes on Linux
    #[arg(long)]
    file_metadata: bool,

    /// Preserve sparse extents in SSH transfers
    #[arg(short = 'S', long)]
    sparse: bool,

    /// Transfer changed blocks of large files over SSH
    #[arg(long)]
    delta: bool,

    /// Verify staged files by reading them back before publication
    #[arg(long)]
    verify: bool,
}

fn main() {
    if let Err(e) = run() {
        let _ = writeln!(std::io::stderr().lock(), "{} {e:#}", "Error:".red());
        process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Some(root) = cli.receive_stdio.as_deref() {
        return ssh::receive(root, &cli);
    }
    let source = cli.source.as_deref().context("Missing source directory")?;
    let dest = cli.dest.as_deref().context("Missing destination")?;

    // Configure thread pool if specified
    if let Some(t) = cli.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(t)
            .build_global()
            .map_err(|e| anyhow::anyhow!("Failed to configure thread pool: {e}"))?;
    }

    if cli.ssh {
        if !cli.yes && !cli.quiet {
            if cli.delete {
                println!(
                    "Mirror {} to {} over SSH and remove destination-only entries?",
                    source.display(),
                    dest.display()
                );
            } else {
                println!("Send {} to {} over SSH?", source.display(), dest.display());
            }
        }
        if confirm(&cli)? {
            let (matched, published, payload, deleted) = ssh::send(source, dest.as_os_str(), &cli)?;
            if !cli.quiet {
                println!("{matched} matched, {published} published, {payload} payload bytes");
                if cli.delete {
                    println!("{deleted} deleted");
                }
            }
        }
        return Ok(());
    }

    anyhow::ensure!(!cli.sparse, "--sparse applies to SSH sessions");
    anyhow::ensure!(!cli.delta, "--delta applies to SSH sessions");
    #[cfg(not(unix))]
    anyhow::ensure!(!cli.links, "Symbolic link mirroring requires Unix");
    #[cfg(not(unix))]
    anyhow::ensure!(
        !cli.hard_links && !cli.directory_times,
        "Hard links and directory timestamps require Unix"
    );
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(
        !cli.directory_permissions && !cli.file_metadata,
        "ACL and extended attribute preservation require Linux"
    );
    let source = source.canonicalize()?;
    let dest = dest.canonicalize()?;
    check_roots(&source, &dest)?;

    let options = SyncOptions {
        delete_removed: cli.delete,
        preserve_timestamps: true,
        verify_after_copy: cli.verify,
    };

    apply_local(&cli, &source, &dest, &options)
}

#[cfg(unix)]
fn apply_local(cli: &Cli, source: &Path, dest: &Path, options: &SyncOptions) -> Result<()> {
    let comparison = if cli.quick {
        Comparison::Quick
    } else {
        Comparison::Content
    };
    use janice::disk_plan::{DirectoryMetadata, MetadataOptions};

    let attributes = if cli.directory_permissions {
        DirectoryMetadata::Permissions
    } else if cli.directory_times {
        DirectoryMetadata::Times
    } else {
        DirectoryMetadata::None
    };
    let plan = janice::disk_plan::prepare_with_metadata(
        source,
        dest,
        &cli.exclude,
        cli.dry_run,
        cli.verbose && !cli.quiet,
        ScanOptions {
            comparison,
            links: cli.links,
            hard_links: cli.hard_links,
        },
        MetadataOptions {
            directories: attributes,
            files: cli.file_metadata,
        },
    )?;
    let preview = &plan.preview;
    if cli.verbose && !cli.quiet {
        let action = if cli.quick && !cli.links {
            "hashed"
        } else {
            "checked"
        };
        for (root, (count, bytes)) in [source, dest].into_iter().zip(preview.totals) {
            println!("{}: {count} files {action}, {}", root.display(), format_bytes(bytes));
        }
    }
    let [added, modified, renamed, removed] = preview.counts;
    if added + modified + renamed + preview.hard_link_repairs + preview.directory_changes == 0
        && (!cli.delete || removed == 0)
    {
        if !cli.quiet {
            println!("In sync");
        }
        return Ok(());
    }
    if !cli.quiet {
        print_diff_summary(&preview.sample, preview.counts, cli.delete, cli.verbose);
        if preview.directory_changes != 0 {
            println!("{} directories to check", preview.directory_changes);
        }
        if preview.hard_link_repairs != 0 {
            println!("{} hard-link repairs in the current topology", preview.hard_link_repairs);
        }
    }
    if cli.dry_run {
        if !cli.quiet {
            println!("(dry run)");
        }
        return Ok(());
    }
    if confirm(cli)? {
        let start = Instant::now();
        let (stats, directories) = plan.apply_with_directory_stats(options, disk_checkpoint)?;
        if !cli.quiet {
            print_apply_stats(stats, start.elapsed(), directories);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_local(cli: &Cli, source: &Path, dest: &Path, options: &SyncOptions) -> Result<()> {
    let (receiver, mut src, dst, totals) = if cli.quick {
        let receiver = (!cli.dry_run).then(|| Receiver::open(dest)).transpose()?;
        let (src, dst) = match &receiver {
            Some(receiver) => receiver.scan_quick(source, &cli.exclude)?,
            None => scan_quick(source, dest, &cli.exclude)?,
        };
        (receiver, src, dst, None)
    } else if cli.dry_run {
        let compared = janice::paired::scan(source, dest, &cli.exclude)?;
        (None, compared.source, compared.dest, Some(compared.totals))
    } else {
        if !std::fs::metadata(source)?.is_dir() {
            anyhow::bail!("Not a directory: {}", source.display());
        }
        let receiver = Receiver::open(dest)?;
        let compared = receiver.scan_pair(source, &cli.exclude)?;
        (Some(receiver), compared.source, compared.dest, Some(compared.totals))
    };

    if cli.verbose && !cli.quiet {
        let action = if totals.is_some() {
            "checked"
        } else {
            "hashed"
        };
        for (index, scan) in [&src, &dst].iter().enumerate() {
            let (count, bytes) = totals
                .map(|totals| totals[index])
                .unwrap_or_else(|| (scan.files.len(), scan.total_size()));
            println!("{}: {count} files {action}, {}", scan.root.display(), format_bytes(bytes));
        }
    }

    // Compute diff
    let diff = if dst.files.is_empty() {
        src.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        DiffResult {
            added: src.files,
            ..DiffResult::default()
        }
    } else {
        diff_scans_with_metadata(&src, &dst, options.preserve_timestamps)?
    };

    // Check if there are any changes
    let changes = diff.added.len() + diff.modified.len() + diff.renamed.len();
    if changes == 0 && (!cli.delete || diff.removed.is_empty()) {
        if !cli.quiet {
            println!("In sync");
        }
        return Ok(());
    }

    // Display summary
    if !cli.quiet {
        let counts =
            [diff.added.len(), diff.modified.len(), diff.renamed.len(), diff.removed.len()];
        let sample = if cli.verbose {
            let paths = |files: &[janice::FileMeta]| {
                files.iter().take(5).map(|file| file.path.clone()).collect()
            };
            PreviewPaths {
                added: paths(&diff.added),
                modified: paths(&diff.modified),
                renamed: diff
                    .renamed
                    .iter()
                    .take(5)
                    .map(|(old, new)| (old.path.clone(), new.path.clone()))
                    .collect(),
                removed: paths(&diff.removed),
            }
        } else {
            PreviewPaths::default()
        };
        print_diff_summary(&sample, counts, cli.delete, cli.verbose);
    }

    // Dry run - exit after showing changes
    let Some(mut receiver) = receiver else {
        if !cli.quiet {
            println!("(dry run)");
        }
        return Ok(());
    };

    if confirm(cli)? {
        let start = Instant::now();
        let stats = receiver.apply(source, &dst, &diff, options)?;
        if !cli.quiet {
            print_apply_stats(stats, start.elapsed());
        }
    }

    Ok(())
}

fn confirm(cli: &Cli) -> Result<bool> {
    if cli.yes || cli.quiet {
        return Ok(true);
    }
    print!("Proceed? [y/N] ");
    std::io::stdout().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    Ok(input.trim().eq_ignore_ascii_case("y"))
}

#[cfg(unix)]
fn disk_checkpoint(event: &str) -> Result<()> {
    if std::env::var_os("JANICE_PLAN_CHECKPOINT").as_deref() == Some(std::ffi::OsStr::new(event)) {
        let mut stderr = std::io::stderr().lock();
        writeln!(stderr, "janice checkpoint {event}")?;
        stderr.flush()?;
        drop(stderr);
        let mut response = String::new();
        anyhow::ensure!(
            std::io::stdin().read_line(&mut response)? != 0,
            "The plan test checkpoint was closed"
        );
    }
    Ok(())
}

fn print_apply_stats(
    stats: ApplyStats,
    elapsed: Duration,
    #[cfg(unix)] directories: janice::disk_plan::DirectoryStats,
) {
    let mut results = Vec::new();
    if stats.copied_bytes > 0 || stats.reused_bytes > 0 {
        results.push(format!("{} copied", format_bytes(stats.copied_bytes)));
    }
    if stats.reused_bytes > 0 {
        results.push(format!("{} reused", format_bytes(stats.reused_bytes)));
    }
    if stats.cloned_bytes > 0 {
        results.push(format!("{} cloned from source", format_bytes(stats.cloned_bytes)));
    }
    if stats.deleted_files > 0 {
        results.push(format!("{} deleted", stats.deleted_files));
    }
    if stats.hard_link_repairs > 0 {
        results.push(format!("{} hard-link repairs", stats.hard_link_repairs));
    }
    #[cfg(unix)]
    if directories.created > 0 {
        results.push(format!("{} directories created", directories.created));
    }
    #[cfg(unix)]
    if directories.timestamps > 0 {
        results.push(format!("{} directory timestamps set", directories.timestamps));
    }
    #[cfg(unix)]
    if directories.permissions > 0 {
        results.push(format!("{} directory permissions set", directories.permissions));
    }
    if stats.protected_files > 0 {
        results.push(format!("{} kept", stats.protected_files));
    }

    if results.is_empty() {
        println!("{}", "Done".green());
    } else {
        println!(
            "{} {} in {:.2}s",
            "Done.".green().bold(),
            results.join(", "),
            elapsed.as_secs_f64()
        );
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "K", "M", "G", "T"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;

    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }

    if unit_idx == 0 {
        format!("{}{}", bytes, UNITS[0])
    } else {
        format!("{:.2}{}", size, UNITS[unit_idx])
    }
}

fn print_diff_summary(diff: &PreviewPaths, counts: [usize; 4], delete: bool, verbose: bool) {
    let [added, modified, renamed, removed] = counts;
    let mut parts = Vec::new();

    let added = added + if delete { 0 } else { renamed };
    if added > 0 {
        parts.push(format!("{added} new").green().to_string());
    }
    if modified > 0 {
        parts.push(format!("{} modified", modified).yellow().to_string());
    }
    if delete && renamed > 0 {
        parts.push(format!("{} rename candidates", renamed).cyan().to_string());
    }
    if delete && removed > 0 {
        parts.push(format!("{} removal candidates", removed).red().to_string());
    }

    println!("{}", parts.join(", "));

    if verbose {
        if added > 0 {
            println!("New:");
            let additions = diff
                .added
                .iter()
                .chain(diff.renamed.iter().filter(|_| !delete).map(|(_, new)| new));
            for file in additions.take(5) {
                println!("  {file:?}");
            }
            if added > 5 {
                println!("  ... {} more", added - 5);
            }
        }

        if modified > 0 {
            println!("Modified:");
            for file in diff.modified.iter().take(5) {
                println!("  {file:?}");
            }
            if modified > 5 {
                println!("  ... {} more", modified - 5);
            }
        }

        if delete && renamed > 0 {
            println!("Rename candidates");
            for (old, new) in diff.renamed.iter().take(5) {
                println!("  {old:?} -> {new:?}");
            }
            if renamed > 5 {
                println!("  ... {} more", renamed - 5);
            }
        }

        if delete && removed > 0 {
            println!("Removal candidates");
            for file in diff.removed.iter().take(5) {
                println!("  {file:?}");
            }
            if removed > 5 {
                println!("  ... {} more", removed - 5);
            }
        }
    }
}
