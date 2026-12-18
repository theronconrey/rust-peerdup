// SPDX-License-Identifier: MIT
//! A share's version state and the decisions made about remote versions.

use super::*;

#[derive(Debug, Clone)]
pub(super) struct ShareState {
    /// Deterministic, content-derived. Same content → same hash on every peer.
    pub(super) version_hash: String,
    /// Hash of this version's encrypted manifest blob in our store; what we
    /// announce. Peers that fetched the version announce the same one.
    /// Empty while nothing is published (`epoch` 0).
    pub(super) manifest_hash: String,
    /// Key epoch the manifest (and every file blob) is encrypted under; 0
    /// if not published, which happens when the daemon starts while it
    /// waits for a revocation's rotated key. Only a version at or above
    /// the required epoch is announced (`epochs::announceable`).
    pub(super) epoch: u64,
    /// Per-peer counters. Identifies the logical version across peers.
    pub(super) clock: VectorClock,
    /// When this version was created. Tiebreaker for LWW conflict resolution.
    pub(super) timestamp: DateTime<Utc>,
    /// Files in this version, relative to the share root, with the
    /// plaintext hash we published or applied. Orphan deletion and
    /// conflict copies compare the disk against it.
    pub(super) manifest: FileMap,
    /// Files of the last version known to be shared with a peer: one we
    /// applied, or ours when a peer announced it back. A concurrent apply
    /// counts a file as changed by us if it differs from this.
    pub(super) base: FileMap,
}

/// Path (relative to the share root) to the blake3 of its plaintext.
pub(super) type FileMap = BTreeMap<PathBuf, [u8; 32]>;

pub(super) fn to_hex_map(m: &FileMap) -> BTreeMap<PathBuf, String> {
    m.iter()
        .map(|(p, h)| (p.clone(), blake3::Hash::from_bytes(*h).to_hex().to_string()))
        .collect()
}

pub(super) fn from_hex_map(m: &BTreeMap<PathBuf, String>) -> FileMap {
    m.iter()
        .filter_map(|(p, h)| Some((p.clone(), *blake3::Hash::from_hex(h).ok()?.as_bytes())))
        .collect()
}

pub(super) fn persist(data_dir: &Path, share_id: &str, s: &ShareState) -> Result<()> {
    share_state::save(
        data_dir,
        share_id,
        &PersistedState {
            format: share_state::STATE_FORMAT,
            version_hash: s.version_hash.clone(),
            clock: s.clock.clone(),
            timestamp: s.timestamp,
            manifest: s.manifest.keys().cloned().collect(),
            files: to_hex_map(&s.manifest),
            base: to_hex_map(&s.base),
        },
    )
}

/// Decide initial state at daemon start. Four cases over (persisted, on-disk):
/// - empty share, no persisted state → None (waits for content)
/// - content present, no persisted state → first run; clock = {our_peer: 1}
/// - content matches persisted vhash → resume cleanly at persisted clock
/// - content differs from persisted vhash → out-of-band edit; bump our counter
///
/// Every case with content (re)publishes it to the blob store, which is a
/// cache and may have been wiped, under the current key epoch.
///
/// While the keyring is below the required epoch (a revocation's rotated
/// key hasn't arrived), nothing is encrypted: the persisted version comes
/// back unpublished (`epoch` 0) and the share loop publishes it, and any
/// out-of-band edit, once the key is here (`epochs::needs_republish`).
/// The version this node last had, as recorded on disk, with nothing
/// published for it: no manifest in the blob store and no key epoch. What
/// a share has while it can't publish (its key hasn't arrived) or mustn't
/// (it is paused); `reconcile_on_start` makes it whole.
fn unpublished(p: PersistedState) -> ShareState {
    ShareState {
        version_hash: p.version_hash,
        manifest_hash: String::new(),
        epoch: 0,
        clock: p.clock,
        timestamp: p.timestamp,
        manifest: from_hex_map(&p.files),
        base: from_hex_map(&p.base),
    }
}

/// What a share that starts paused knows of its version: what is on
/// record, published nowhere and served to nobody.
pub(super) fn recorded_unpublished(ctx: &ShareCtx) -> Result<Option<ShareState>> {
    Ok(share_state::load(&ctx.data_dir, &ctx.config.id)?.map(unpublished))
}

pub(super) async fn reconcile_on_start(
    ctx: &ShareCtx,
    transfer: &Transfer,
    root: &Path,
    key: &KeyRing,
    required: u64,
    cache: &mut BlobCache,
) -> Result<Option<ShareState>> {
    let (config, data_dir, peer_id_hex) = (
        &ctx.config,
        ctx.data_dir.as_path(),
        ctx.peer_id_hex.as_str(),
    );
    let persisted = share_state::load(data_dir, &config.id)?;
    if !has_content(root)? {
        if persisted.is_some() {
            tracing::warn!(
                share_id = %config.id,
                "persisted state exists but share root is empty; waiting for content"
            );
        }
        return Ok(None);
    }

    let epoch = key.current_epoch();
    if !epochs::may_encrypt(epoch, required) {
        tracing::info!(
            share_id = %config.id,
            have = epoch,
            required,
            "this share had a revocation and its rotated key hasn't arrived; \
             nothing is published until it does"
        );
        return Ok(persisted.map(unpublished));
    }

    let (disk_vh, manifest, files) = snapshot_content(root)?;
    let manifest_hash = transfer
        .publish(&config.id, root, &files, key, cache)
        .await?;
    cache.save(data_dir, &config.id)?;

    let state = match persisted {
        Some(p) if p.version_hash == disk_vh => {
            tracing::info!(
                share_id = %config.id,
                clock = ?p.clock.0,
                version_hash = %disk_vh,
                epoch,
                "resumed at persisted clock"
            );
            return Ok(Some(ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock: p.clock,
                timestamp: p.timestamp,
                manifest,
                base: from_hex_map(&p.base),
            }));
        }
        Some(p) => {
            let mut clock = p.clock.clone();
            clock.increment(peer_id_hex);
            tracing::info!(share_id = %config.id, clock = ?clock.0, epoch,
                "out-of-band edit detected; bumped clock");
            ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock,
                timestamp: Utc::now(),
                manifest,
                base: from_hex_map(&p.base),
            }
        }
        None => {
            let mut clock = VectorClock::new();
            clock.increment(peer_id_hex);
            tracing::info!(share_id = %config.id, version_hash = %disk_vh, epoch,
                "first run: adopted local content");
            ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock,
                timestamp: Utc::now(),
                manifest,
                base: FileMap::new(),
            }
        }
    };
    persist(data_dir, &config.id, &state)?;
    Ok(Some(state))
}

/// What `publish_current` did.
#[derive(Debug)]
pub(super) enum Published {
    /// Nothing to do: no content, or the current version is on disk and
    /// already published under the current key.
    Unchanged,
    /// There is something to publish, but the keyring is below the
    /// required epoch: nothing was encrypted. The share loop tries again
    /// once the key arrives.
    Held { have: u64, required: u64 },
    /// A new version (local change): the clock was bumped.
    New(ShareState),
    /// The same version (same version hash, clock and timestamp)
    /// re-encrypted under the current key: a new manifest hash only.
    Republished(ShareState),
}

/// Publish what is on disk: a new version if the content changed, or the
/// current version again if it is encrypted under an older key epoch than
/// the keyring's (after a rotation). Nothing is encrypted while the
/// keyring is below `required`.
pub(super) async fn publish_current(
    ctx: &ShareCtx,
    transfer: &Transfer,
    root: &Path,
    key: &KeyRing,
    required: u64,
    current: Option<&ShareState>,
    cache: &mut BlobCache,
) -> Result<Published> {
    let (config, data_dir, peer_id_hex) = (
        &ctx.config,
        ctx.data_dir.as_path(),
        ctx.peer_id_hex.as_str(),
    );
    if !has_content(root)? {
        return Ok(Published::Unchanged);
    }
    let (new_vhash, new_manifest, files) = snapshot_content(root)?;
    tracing::debug!(share_id = %config.id, files = files.len(), "snapshot taken");
    let epoch = key.current_epoch();
    let changed = current.is_none_or(|s| s.version_hash != new_vhash);
    let stale = current.is_some_and(|s| s.epoch < epoch);
    if !changed && !stale {
        return Ok(Published::Unchanged);
    }
    if !epochs::may_encrypt(epoch, required) {
        return Ok(Published::Held {
            have: epoch,
            required,
        });
    }
    let manifest_hash = transfer
        .publish(&config.id, root, &files, key, cache)
        .await?;
    tracing::debug!(share_id = %config.id, epoch, "published to the blob store");
    cache.save(data_dir, &config.id)?;
    let next = next_state(
        current,
        new_vhash,
        new_manifest,
        manifest_hash,
        epoch,
        peer_id_hex,
        Utc::now(),
    );
    persist(data_dir, &config.id, &next)?;
    Ok(if changed {
        Published::New(next)
    } else {
        Published::Republished(next)
    })
}

/// The state after publishing `version_hash` as `manifest_hash` under
/// `epoch`. Only a content change is a new version and bumps our clock
/// counter; re-encrypting the same content keeps the clock and the
/// timestamp, so peers that have it compare `Equal` and fetch nothing.
pub(super) fn next_state(
    current: Option<&ShareState>,
    version_hash: String,
    manifest: FileMap,
    manifest_hash: String,
    epoch: u64,
    peer_id_hex: &str,
    now: DateTime<Utc>,
) -> ShareState {
    match current {
        Some(s) if s.version_hash == version_hash => ShareState {
            manifest_hash,
            epoch,
            manifest,
            ..s.clone()
        },
        _ => {
            let mut clock = current.map(|s| s.clock.clone()).unwrap_or_default();
            clock.increment(peer_id_hex);
            ShareState {
                version_hash,
                manifest_hash,
                epoch,
                clock,
                timestamp: now,
                manifest,
                base: current.map(|s| s.base.clone()).unwrap_or_default(),
            }
        }
    }
}

/// Snapshot a share's content: the version hash, the set of relative
/// paths, and each file's plaintext blake3. Every peer computes the same
/// values for the same content.
pub(super) fn snapshot_content(root: &Path) -> Result<(String, FileMap, Vec<FileHash>)> {
    let mut paths = Vec::new();
    collect_files(root, root, &mut paths)?;
    paths.sort();

    let mut files = Vec::with_capacity(paths.len());
    for rel in &paths {
        let abs = root.join(rel);
        let mut file = std::fs::File::open(&abs).with_context(|| format!("opening {abs:?}"))?;
        let mut content_hasher = blake3::Hasher::new();
        std::io::copy(&mut file, &mut content_hasher)
            .with_context(|| format!("hashing {abs:?}"))?;
        files.push((rel.clone(), *content_hasher.finalize().as_bytes()));
    }
    let manifest = files.iter().cloned().collect();
    Ok((transfer::version_hash_of(&files), manifest, files))
}

pub(super) fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read_dir {dir:?}"))? {
        let entry = entry?;
        let name = entry.file_name();
        if name == PEERDUP_DIR_NAME {
            // peerdup's own state, never user content (the watcher ignores
            // it at any depth too).
            continue;
        }
        if name.to_string_lossy().ends_with(OLD_STAGING_SUFFIX) {
            // A staged file left by a version that staged beside the
            // destination; manifests can't name these either.
            continue;
        }
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            out.push(path.strip_prefix(root)?.to_path_buf());
        }
    }
    Ok(())
}

pub(super) fn has_content(root: &Path) -> Result<bool> {
    let mut paths = Vec::new();
    collect_files(root, root, &mut paths)?;
    Ok(!paths.is_empty())
}

/// A verified remote version that may be fetched.
#[derive(Clone, Debug)]
pub(super) struct RemoteVersion {
    pub(super) manifest: String,
    pub(super) provider: String,
    pub(super) version_hash: String,
    pub(super) clock: VectorClock,
    pub(super) timestamp: DateTime<Utc>,
}

/// What to do with a remote version, given where the share is now.
pub(super) enum Verdict {
    /// Older than or equal to ours.
    Ignore,
    /// Concurrent, and ours wins last-writer-wins: keep our version as it
    /// is. Our clock is deliberately *not* merged with theirs: that would
    /// make our version dominate theirs without containing their changes,
    /// and the other side would then apply it as a fast-forward and lose
    /// those changes without a conflict copy. Instead the other side, which
    /// loses the same comparison, applies ours as a concurrent version
    /// (keeping conflict copies) and its merged result dominates both.
    LocalWins,
    /// Newer (`concurrent: false`), or concurrent and it wins: fetch and
    /// apply it.
    Fetch { concurrent: bool },
}

pub(super) fn judge(share_id: &str, state: Option<&ShareState>, remote: &RemoteVersion) -> Verdict {
    let Some(local) = state else {
        return Verdict::Fetch { concurrent: false };
    };
    match local.clock.compare(&remote.clock) {
        ClockOrdering::Equal => Verdict::Ignore,
        ClockOrdering::SelfDominates => {
            tracing::debug!(share_id, "ignoring older remote announce");
            Verdict::Ignore
        }
        ClockOrdering::OtherDominates => Verdict::Fetch { concurrent: false },
        ClockOrdering::Concurrent => {
            if lww_we_win(
                local.timestamp,
                &local.version_hash,
                remote.timestamp,
                &remote.version_hash,
            ) {
                tracing::warn!(
                    share_id,
                    local_ts = %local.timestamp,
                    remote_ts = %remote.timestamp,
                    "concurrent edits; LWW: local wins"
                );
                Verdict::LocalWins
            } else {
                tracing::warn!(
                    share_id,
                    local_ts = %local.timestamp,
                    remote_ts = %remote.timestamp,
                    "concurrent edits; LWW: remote wins, fetching"
                );
                Verdict::Fetch { concurrent: true }
            }
        }
    }
}

/// Bring `state`'s clock into the share's clock generation: if it is in an
/// earlier one, drop it and start a new clock for the files as they are,
/// with one edit by this node. Returns whether it did. The files, their
/// version hash and the time of the version stay as they were; only the
/// counting starts again (`clockgen.rs`).
pub(super) fn enter_generation(state: &mut ShareState, generation: u64, peer_id_hex: &str) -> bool {
    if state.clock.generation() >= generation {
        return false;
    }
    let mut clock = VectorClock::in_generation(generation);
    clock.increment(peer_id_hex);
    state.clock = clock;
    true
}

/// A remote version with exactly our files (the same version hash) whose
/// clock ours doesn't already cover: take its clock into ours and fetch
/// nothing, since there is nothing to get. Returns whether it did. The
/// other side now has what we have, so our files become the base that
/// later concurrent edits are measured against.
///
/// After a clock reset every member is here: each has a new clock with
/// only itself in it, concurrent with everyone else's. Without this each
/// pair would fetch the whole share from one another to find it unchanged.
pub(super) fn merge_same_files(state: &mut ShareState, remote: &RemoteVersion) -> bool {
    if !same_files_under_another_clock(state, remote) {
        return false;
    }
    state.clock.merge(&remote.clock);
    state.base = state.manifest.clone();
    true
}

/// `merge_same_files`' condition: the remote has our files, under a clock
/// ours doesn't cover.
pub(super) fn same_files_under_another_clock(state: &ShareState, remote: &RemoteVersion) -> bool {
    state.version_hash == remote.version_hash
        && matches!(
            state.clock.compare(&remote.clock),
            ClockOrdering::Concurrent | ClockOrdering::OtherDominates
        )
}

/// What a member's announce asks of this node. `announce_action` decides
/// it from what the share knows; `ShareLoop::on_announce` carries it out.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AnnounceAction {
    /// From another clock generation: clocks are only compared within one.
    /// An older one is from a member that hasn't heard of the reset yet (it
    /// gets the record on the next tick); a newer one we can't check until
    /// an Owner's record for it arrives.
    OtherGeneration,
    /// A version already refused for its key epoch, announced again.
    Refused,
    /// Exactly our version: the member has it. With `new_base` our files
    /// become the base later concurrent edits are measured against (they
    /// weren't already).
    Confirms { new_base: bool },
    /// Our files under a clock ours doesn't cover (after a reset every
    /// member is in that position): merge the clock, fetch nothing.
    SameFiles,
    /// Older than ours, or concurrent and ours wins: nothing to do.
    Keep,
    /// Worth fetching, and nothing is being fetched: start.
    Fetch,
    /// Worth fetching while a fetch runs (one per share at a time): it
    /// waits, in place of whatever waited.
    Queue,
    /// Worth fetching, but what already waits is newer: dropped.
    Superseded,
}

/// Decide what to do about a verified announce. Reads only: nothing is
/// changed, fetched or written here.
pub(super) fn announce_action(
    share_id: &str,
    state: Option<&ShareState>,
    remote: &RemoteVersion,
    clock_gen: u64,
    refused: &HashSet<String>,
    fetching: bool,
    waiting: Option<&RemoteVersion>,
) -> AnnounceAction {
    if remote.clock.generation() != clock_gen {
        return AnnounceAction::OtherGeneration;
    }
    if refused.contains(&remote.manifest) {
        return AnnounceAction::Refused;
    }
    if let Some(s) = state {
        if s.clock == remote.clock && s.version_hash == remote.version_hash {
            return AnnounceAction::Confirms {
                new_base: s.base != s.manifest,
            };
        }
        if same_files_under_another_clock(s, remote) {
            return AnnounceAction::SameFiles;
        }
    }
    match judge(share_id, state, remote) {
        Verdict::Ignore | Verdict::LocalWins => AnnounceAction::Keep,
        Verdict::Fetch { .. } if !fetching => AnnounceAction::Fetch,
        Verdict::Fetch { .. } => {
            // Keep the newest version that isn't older than the one waiting.
            let older = waiting
                .is_some_and(|w| w.clock.compare(&remote.clock) == ClockOrdering::SelfDominates);
            if older {
                AnnounceAction::Superseded
            } else {
                AnnounceAction::Queue
            }
        }
    }
}

/// Whether the announce that waited behind a fetch should be fetched now
/// that the fetch is over: still in the share's clock generation, still
/// worth having given what the share has now, and not refused meanwhile.
pub(super) fn fetch_waiting(
    share_id: &str,
    state: Option<&ShareState>,
    queued: &RemoteVersion,
    clock_gen: u64,
    refused: &HashSet<String>,
) -> bool {
    queued.clock.generation() == clock_gen
        && matches!(judge(share_id, state, queued), Verdict::Fetch { .. })
        && !refused.contains(&queued.manifest)
}

/// Remember a manifest refused for its key epochs, so its re-announces are
/// ignored. The memo is bounded: at `REFUSED_MEMO_CAP` it starts over.
pub(super) fn remember_refused(refused: &mut HashSet<String>, manifest: &str) {
    if refused.len() >= REFUSED_MEMO_CAP {
        refused.clear();
    }
    refused.insert(manifest.to_owned());
}

/// LWW tiebreak: later timestamp wins; on tie, lexicographically larger
/// version_hash wins (deterministic — both peers compute the same answer).
pub(super) fn lww_we_win(
    local_ts: DateTime<Utc>,
    local_vhash: &str,
    remote_ts: DateTime<Utc>,
    remote_vhash: &str,
) -> bool {
    match local_ts.cmp(&remote_ts) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => local_vhash > remote_vhash,
    }
}
