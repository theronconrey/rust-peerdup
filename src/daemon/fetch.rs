// SPDX-License-Identifier: MIT
//! Fetching a remote version and committing it into the share root.

use super::*;

/// A fetch running in its own task. Dropping this aborts it.
pub(super) struct FetchTask {
    pub(super) generation: u64,
    pub(super) handle: tokio::task::JoinHandle<()>,
}

impl Drop for FetchTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(super) struct FetchDone {
    pub(super) generation: u64,
    pub(super) remote: RemoteVersion,
    pub(super) result: Result<transfer::StagedVersion>,
}

/// Fetch, verify and stage `remote` in a task of its own, with a copy of
/// the keyring (a read lock held across the fetch would block a rotation
/// from installing). The result comes back on `tx`, tagged with a fresh
/// generation.
/// `min_epoch` is the required epoch when the fetch starts; the loop
/// checks the staged version again at commit time against the required
/// epoch then.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_fetch(
    generation: &mut u64,
    remote: RemoteVersion,
    share_id: &str,
    transfer: &Arc<Transfer>,
    root: &Path,
    key: &Arc<RwLock<KeyRing>>,
    min_epoch: u64,
    tx: &mpsc::Sender<FetchDone>,
) -> FetchTask {
    *generation += 1;
    let generation = *generation;
    tracing::info!(
        share_id,
        remote_vhash = %remote.version_hash,
        manifest = %remote.manifest,
        provider = %remote.provider,
        remote_clock = ?remote.clock.0,
        "received remote announce; applying"
    );
    let transfer = transfer.clone();
    let root = root.to_path_buf();
    let key = key.read().await.clone();
    let tx = tx.clone();
    let handle = tokio::spawn(async move {
        let result = tokio::time::timeout(
            VERSION_FETCH_TIMEOUT,
            transfer.fetch(
                &remote.provider,
                &remote.manifest,
                &remote.version_hash,
                &root,
                &key,
                min_epoch,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!(
                "fetching the version took longer than {VERSION_FETCH_TIMEOUT:?}"
            ))
        });
        // If the share loop is gone, the staged files are removed when the
        // unsent result drops.
        let _ = tx
            .send(FetchDone {
                generation,
                remote,
                result,
            })
            .await;
    });
    FetchTask { generation, handle }
}

/// Apply a fetched, verified version to the share root and return the new
/// state, the version's blobs (manifest and files), and whether files of
/// ours were kept (so the caller publishes them as a newer version). Runs on the share loop, after `judge` said
/// the version still wins.
///
/// Local content is never silently lost. A file the new version would
/// overwrite or remove is moved to a conflict copy
/// (`name (conflict from <our id> <date>).ext`) when it holds changes the
/// other side hasn't seen:
/// - `concurrent: false` (the version descends from ours): the file
///   differs from what we last published or applied (`manifest`), i.e. an
///   edit not yet announced;
/// - `concurrent: true` (both sides changed; theirs won last-writer-wins):
///   the file differs from the last version both sides had (`base`). A
///   file we added that the other side never had is kept under its own
///   name; one unchanged since the base that they removed is removed.
///
/// Conflict copies and kept files are new local files: the watcher
/// publishes them as a version that dominates, so both sides converge
/// with one copy. Last-writer-wins only decides which content keeps the
/// original name.
pub(super) fn commit_remote(
    root: &Path,
    staged: transfer::StagedVersion,
    remote: &RemoteVersion,
    current: Option<&ShareState>,
    cache: &mut BlobCache,
    concurrent: bool,
    me_short: &str,
) -> Result<(ShareState, Vec<iroh_blobs::Hash>, bool)> {
    let incoming: FileMap = staged.files.iter().cloned().collect();
    let epoch = staged.epoch;
    let blobs = staged.blobs.clone();
    let empty = FileMap::new();
    let (recorded, base) = current
        .map(|s| (&s.manifest, &s.base))
        .unwrap_or((&empty, &empty));
    // Did we change this file, as far as the other side knows?
    let ours = |rel: &Path, disk: &[u8; 32]| {
        let known = if concurrent { base } else { recorded };
        known.get(rel) != Some(disk)
    };
    let now = Utc::now();
    // A path that changes kind comes first: until the file that is in a new
    // folder's place has gone, nothing under that folder can be looked at.
    let mut kept = clear_the_way(root, &incoming, recorded, &ours, me_short, now)?;

    for (rel, theirs) in &incoming {
        let Some(disk) = hash_existing_file(&root.join(rel))? else {
            continue;
        };
        if disk != *theirs && ours(rel.as_path(), &disk) {
            keep_as_conflict_copy(root, rel, me_short, now)?;
            kept = true;
        }
    }

    staged.apply_to_cache(cache);
    staged.commit(root)?;

    for rel in recorded.keys().filter(|p| !incoming.contains_key(*p)) {
        let disk = match hash_existing_file(&root.join(rel)) {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = ?e, path = %rel.display(), "could not check a removed file; keeping it");
                kept = true;
                continue;
            }
        };
        if concurrent && !base.contains_key(rel) {
            tracing::info!(path = %rel.display(), "kept a file the other side doesn't have");
            kept = true;
        } else if ours(rel.as_path(), &disk) {
            if let Err(e) = keep_as_conflict_copy(root, rel, me_short, now) {
                tracing::warn!(error = ?e, path = %rel.display(), "could not keep a conflict copy; leaving the file");
            }
            kept = true;
        } else {
            match std::fs::remove_file(root.join(rel)) {
                Ok(()) => tracing::info!(path = %rel.display(), "removed orphan"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(error = %e, path = %rel.display(), "failed to remove orphan")
                }
            }
        }
    }

    let mut clock = current.map(|s| s.clock.clone()).unwrap_or_default();
    clock.merge(&remote.clock);

    Ok((
        ShareState {
            version_hash: remote.version_hash.clone(),
            manifest_hash: remote.manifest.clone(),
            epoch,
            clock,
            timestamp: remote.timestamp,
            base: incoming.clone(),
            manifest: incoming,
        },
        blobs,
        kept,
    ))
}

/// blake3 of a regular file's contents, or `None` if nothing (or not a
/// regular file) is there.
/// Make room for a version in which a path changes kind: a file here where
/// the new version has a folder (`notes` becomes `notes/a.txt`), or a
/// folder here where it has a file. Without this the version could never
/// be applied: a folder can't be made where a file is, and a file can't be
/// renamed onto a folder. Returns whether anything of ours was kept.
///
/// Nothing is lost, by the same rule as everywhere in `commit_remote`
/// (`ours`): a file in the way that holds a change the other side hasn't
/// seen becomes a conflict copy, otherwise it is removed like any file the
/// new version dropped. In a folder in the way, files the other side knows
/// and we didn't change are removed; if anything is left (a change of ours,
/// or a file peerdup never recorded), the whole folder becomes the
/// conflict copy, with what is left inside.
pub(super) fn clear_the_way(
    root: &Path,
    incoming: &FileMap,
    recorded: &FileMap,
    ours: &dyn Fn(&Path, &[u8; 32]) -> bool,
    me_short: &str,
    now: DateTime<Utc>,
) -> Result<bool> {
    let mut kept = false;
    for rel in incoming.keys() {
        // A file where the new version needs a folder: the nearest one to
        // the root is the only one there can be.
        let folders: Vec<&Path> = rel
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        for &folder in folders.iter().rev() {
            let abs = root.join(folder);
            match std::fs::symlink_metadata(&abs) {
                Ok(m) if m.is_file() => {
                    let changed = match hash_existing_file(&abs)? {
                        Some(disk) => ours(folder, &disk),
                        None => true,
                    };
                    if changed {
                        keep_as_conflict_copy(root, folder, me_short, now)?;
                        kept = true;
                    } else {
                        std::fs::remove_file(&abs)
                            .with_context(|| format!("removing {abs:?}, now a folder"))?;
                        tracing::info!(path = %folder.display(), "removed a file that is now a folder");
                    }
                    break;
                }
                // A folder: go on down. A symlink: `StagedVersion::commit`
                // refuses to write through it.
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(anyhow!("checking {abs:?}: {e}")),
            }
        }

        // A folder where the new version has a file.
        let abs = root.join(rel);
        if !matches!(std::fs::symlink_metadata(&abs), Ok(m) if m.is_dir()) {
            continue;
        }
        for old in recorded.keys().filter(|p| p.starts_with(rel)) {
            let path = root.join(old);
            if let Ok(Some(disk)) = hash_existing_file(&path) {
                if !ours(old.as_path(), &disk) {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        remove_empty_folders(&abs);
        if std::fs::symlink_metadata(&abs).is_ok() {
            let copy = keep_as_conflict_copy(root, rel, me_short, now)?;
            tracing::warn!(path = %rel.display(), copy = %copy.display(),
                "a folder is now a file on the other side: kept what was ours in it as a conflict copy");
            kept = true;
        } else {
            tracing::info!(path = %rel.display(), "removed a folder that is now a file");
        }
    }
    Ok(kept)
}

/// Remove `dir` and the folders in it, as far as they are empty.
pub(super) fn remove_empty_folders(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                remove_empty_folders(&entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

pub(super) fn hash_existing_file(path: &Path) -> Result<Option<[u8; 32]>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(None),
        // Not there, or a folder on the way to it is now a file.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(anyhow!("checking {path:?}: {e}")),
    }
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {path:?}"))?;
    let mut h = blake3::Hasher::new();
    std::io::copy(&mut file, &mut h).with_context(|| format!("hashing {path:?}"))?;
    Ok(Some(*h.finalize().as_bytes()))
}

/// Move `rel` to a free conflict-copy name beside it.
pub(super) fn keep_as_conflict_copy(
    root: &Path,
    rel: &Path,
    me_short: &str,
    when: DateTime<Utc>,
) -> Result<PathBuf> {
    let copy = conflict_copy_name(rel, me_short, when, |p| {
        std::fs::symlink_metadata(root.join(p)).is_ok()
    });
    let (from, to) = (root.join(rel), root.join(&copy));
    std::fs::rename(&from, &to).with_context(|| format!("renaming {from:?} -> {to:?}"))?;
    tracing::warn!(path = %rel.display(), copy = %copy.display(),
        "concurrent change: kept our version as a conflict copy");
    Ok(copy)
}

/// `dir/name (conflict from <peer> <YYYY-MM-DD HHMMSS> UTC).ext`, with
/// `-2`, `-3`, ... before the extension if that is `taken`. The suffix goes
/// before the last extension; a dotfile (`.bashrc`) keeps its whole name
/// as the stem.
pub(super) fn conflict_copy_name(
    rel: &Path,
    me_short: &str,
    when: DateTime<Utc>,
    taken: impl Fn(&Path) -> bool,
) -> PathBuf {
    let name = rel
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name.as_str(), ""),
    };
    let tag = format!(
        "{stem} (conflict from {me_short} {})",
        when.format("%Y-%m-%d %H%M%S UTC")
    );
    let parent = rel.parent().unwrap_or(Path::new(""));
    let mut n = 1;
    loop {
        let candidate = if n == 1 {
            parent.join(format!("{tag}{ext}"))
        } else {
            parent.join(format!("{tag}-{n}{ext}"))
        };
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}
