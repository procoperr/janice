use std::ffi::OsStr;
use std::path::Path;

use anyhow::Result;

use super::Cli;

#[cfg(all(unix, feature = "blake3"))]
pub(super) fn send(source: &Path, host: &OsStr, cli: &Cli) -> Result<(usize, usize, u64, u64)> {
    use std::process::{Command, Stdio};

    use anyhow::{ensure, Context};
    use janice::receiver::stream::{send_indexed_session, send_session, PreparedSession};

    let plan = PreparedSession::with_options(source, &cli.exclude, options(cli))?;
    let mut child = Command::new("ssh")
        .args(["-T", "-a", "-x", "-oBatchMode=yes", "-oClearAllForwardings=yes", "--"])
        .arg(host)
        .arg("jan --receive-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("Cannot start OpenSSH")?;
    let transfer = (|| {
        let requests = child.stdin.take().context("Cannot open SSH input")?;
        let replies = child.stdout.take().context("Cannot open SSH output")?;
        if cli.delete
            || cli.sparse
            || cli.delta
            || cli.hard_links
            || cli.file_metadata
            || cli.directory_times
            || cli.directory_permissions
        {
            send_indexed_session(plan, requests, replies)
        } else {
            let (matched, published, payload) = send_session(plan, requests, replies)?;
            Ok((matched, published, payload, 0))
        }
    })();
    if transfer.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let result = transfer?;
    ensure!(status?.success(), "SSH file session failed");
    Ok(result)
}

#[cfg(not(all(unix, feature = "blake3")))]
pub(super) fn send(_: &Path, _: &OsStr, _: &Cli) -> Result<(usize, usize, u64, u64)> {
    anyhow::bail!("SSH synchronization requires Unix and BLAKE3")
}

#[cfg(all(unix, feature = "blake3"))]
pub(super) fn receive(root: &Path, cli: &Cli) -> Result<()> {
    use std::io;

    use janice::receiver::stream::receive_session_with_options;
    receive_session_with_options(
        root,
        io::stdin().lock(),
        io::stdout().lock(),
        options(cli),
        ssh_checkpoint,
    )
}

#[cfg(not(all(unix, feature = "blake3")))]
pub(super) fn receive(_: &Path, _: &Cli) -> Result<()> {
    anyhow::bail!("SSH synchronization requires Unix and BLAKE3")
}

#[cfg(all(unix, feature = "blake3"))]
fn options(cli: &Cli) -> janice::receiver::stream::ReceiveOptions {
    janice::receiver::stream::ReceiveOptions {
        links: cli.links,
        hard_links: cli.hard_links,
        file_metadata: cli.file_metadata,
        directory_times: cli.directory_times,
        directory_permissions: cli.directory_permissions,
        delete: cli.delete,
        sparse: cli.sparse,
        delta: cli.delta,
    }
}

#[cfg(all(unix, feature = "blake3"))]
fn ssh_checkpoint(event: &str) -> Result<()> {
    if std::env::var_os("JANICE_SSH_CHECKPOINT").as_deref() == Some(OsStr::new(event)) {
        eprintln!("janice ssh checkpoint {event}");
        std::process::exit(86);
    }
    Ok(())
}
