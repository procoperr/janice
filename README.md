# Janice `jan`

A sync tool that lives with your filing habits.

## Why

Because copying the same 5GB file *again* just because you renamed it is barbaric.

## What it does

It looks at both sides, figures out what's actually different, and only touches that. No drama, no wasted bandwidth, no "oops I recopied a 12GB video because I renamed a folder" energy. BLAKE3 keeps hashing fast, streaming keeps memory flat, and rename detection keeps your mistakes cheap.

## Install

```bash
cargo install janice --locked
```

Or [grab a binary](https://github.com/procoperr/janice/releases) if compiling triggers your fight‑or‑flight. Building from source takes Rust 1.85 or newer. Keep `--locked` on Rust 1.85 so Cargo uses the tested dependencies.

## Use

```bash
jan SOURCE DEST
```

Both directories must exist. Give Jan two separate trees with no overlap.

Useful flags:

```bash
-n          dry run (trust issues)
-d          delete files in DEST that aren't in SOURCE
-y          don't ask questions
-e PATTERN  skip junk matching a glob
-j N        threads (more threads, more fan noise)
-q          silence, including the confirmation prompt
-v          the opposite of silence
--quick     same size, mtime, and Unix permissions? case closed
--verify    read copies back and check hashes (paranoia mode)
```

Example:

```bash
jan ~/stuff /mnt/backup/stuff -qdy
```

Runs nightly, never speaks, never complains. A role model. Jealous yet?

Jan reads ignore files inside the sync roots, including `.git/info/exclude` in a regular checkout. Rules from parent folders, global Git config, and a linked worktree's shared Git directory need an explicit `-e PATTERN`.

Jan keeps modification times and Unix permissions on regular files. On Unix, `--links` keeps the symlinks and `--hard-links` keeps hard-link groups together. `--directory-times` keeps directory times and all those empty folders you were definitely going to use.

On Linux, `--directory-permissions` also keeps directory modes and POSIX ACLs. `--file-metadata` keeps regular-file POSIX ACLs and user xattrs.

## SSH

A backup can be an ocean away and still be your problem. Use the default BLAKE3 build on both Unix machines. Give the server a dedicated `backup` account with key-based login, write access to `/srv/backup`, and `jan` on its `PATH`.

The server gets the last word on where the files land. Set the account's forced command in `sshd_config`.

```sshconfig
Match User backup
    ForceCommand jan --receive-stdio /srv/backup --delta
```

Run Jan from the machine with the files.

```bash
jan ./stuff backup@backup-host --ssh --delta --yes
```

Three bytes changed in a disk image. The upload wants your entire evening. With `--delta` on both ends, Jan can reuse blocks from a large file already at the same path and send the rest.

Gigabytes of nothing travel surprisingly slowly. Set `--sparse` on both ends to keep holes on supported filesystems.

To remove destination-only files over SSH, put `--delete` on both ends.

The Wi-Fi waits until 99% to die. Run the same command. Jan keeps as much of the partial copy as it can verify and picks up from there.

## How it works

On a local sync, Jan compares files at matching paths. Rename `final.mov` to `FINAL-DO-NOT-TOUCH.mov` and the fingerprint still gives it away. Jan can clone the old copy under the new name on Linux if the filesystem supports it.

Jan stages copies in `.jan-tmp` and replaces each regular file atomically. Kill the process halfway through a local copy and the old file stays put. Run the same command to finish.

With `-d`, it removes destination-only files, including the old names of renamed files. Excluded source paths still protect their matches at the destination. If Jan can't finish the scan, it drops the plan. A read error is a poor excuse for an empty backup.

## Planned

* [x] **Atomic file replacement** (half a file is a whole problem)
* [x] **BLAKE3 verification** (trust, but *actually* verify)
* [ ] **Robust delta engine** (rsync-style rolling + content-defined chunking)
* [x] **OpenSSH transport** (no more mount workarounds)
* [x] **Resumable SSH transfers** (interruption is not failure)

## License

MIT. Do whatever. Couldn't care. Godspeed.
