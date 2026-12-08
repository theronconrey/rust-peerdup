// SPDX-License-Identifier: MIT
//! File transfer over iroh-blobs, replacing librqbit.
//!
//! A version of a share is published as content-addressed blobs in a local
//! iroh-blobs store, served on the daemon's p2panda (iroh) endpoint:
//!
//! - one blob per file: the file's ciphertext (`crypto::encrypt`, so the
//!   epoch header and AEAD tag travel with it);
//! - one manifest blob: the encrypted JSON list of `(path, blake3 of the
//!   plaintext, hash of the ciphertext blob)`.
//!
//! Gossip announces only the manifest's hash and the provider's node id.
//! File names and sizes never leave the machine in the clear, and a
//! receiver fetches by node id, so iroh does the hole-punching and relaying
//! that BitTorrent's announced `127.0.0.1` endpoints never could.
//!
//! Unchanged files keep the same ciphertext (see `BlobCache`), so their
//! blobs keep the same hash and a receiver that already holds them fetches
//! nothing: `Remote::fetch` only requests what is missing locally.
//!
//! The store is a cache. The plaintext share root plus `state.json` stay the
//! source of truth; a damaged store can be deleted and is rebuilt from the
//! plaintext on the next publish.

use crate::access::Access;
use crate::crypto::{self, KeyRing};
use anyhow::{anyhow, Context, Result};
use iroh_blobs::api::blobs::BlobStatus;
use iroh_blobs::provider::events::{
    ConnectMode, EventMask, EventSender, ObserveMode, RequestMode, ThrottleMode,
};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{BlobsProtocol, Hash};
use p2panda_core::VerifyingKey;
use p2panda_net::Endpoint;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// Format version of the decrypted manifest.
const MANIFEST_VERSION: u32 = 1;

/// Upper bound for fetching one blob. A provider that stalls can't hold a
/// share's loop forever (review finding 1).
const FETCH_TIMEOUT: Duration = Duration::from_secs(300);

/// Upper bound for connecting to a provider.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest encrypted manifest we fetch. At about 200 bytes an entry this
/// is far above `MAX_MANIFEST_ENTRIES`.
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Largest file blob we fetch. A whole file is held in memory twice
/// (ciphertext, then plaintext) while it is decrypted and checked, and on
/// the sender while it is encrypted, until encryption is streamed. Larger
/// files are refused by the receiver.
pub const MAX_BLOB_BYTES: u64 = 1024 * 1024 * 1024;

/// Most files in one version.
pub const MAX_MANIFEST_ENTRIES: usize = 100_000;

/// Longest manifest path, in bytes (Linux's PATH_MAX).
pub const MAX_PATH_BYTES: usize = 4096;

/// Directory name inside the share root that holds peerdup's own files.
/// The plaintext walk skips it, and manifest paths may never start with it.
pub const PEERDUP_DIR_NAME: &str = ".peerdup";

/// Under `<root>/.peerdup`: one directory per fetch, holding the version's
/// files until they are committed. Inside the root so the final rename
/// stays on one file system, and inside `.peerdup` so the walk and the
/// watcher never see it and no manifest path can name it.
const STAGING_DIR: &str = "staging";

/// How staged files were named before they moved under `.peerdup/staging`:
/// `<name>.peerdup-tmp` beside the destination. The walk and the watcher
/// still skip such names (one may be left over from an older version), so a
/// manifest may not use them either: the file would arrive and then never be
/// seen again.
pub const OLD_STAGING_SUFFIX: &str = ".peerdup-tmp";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Path relative to the share root, `/`-separated.
    pub path: String,
    /// blake3 of the plaintext, hex.
    pub plain: String,
    /// iroh-blobs hash of the ciphertext blob, hex.
    pub blob: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct Manifest {
    version: u32,
    entries: Vec<ManifestEntry>,
}

/// One file of a version: relative path plus blake3 of its plaintext.
pub type FileHash = (PathBuf, [u8; 32]);

/// A version refused for the key epochs it is encrypted under (see
/// `epochs`). Distinct from "no key for epoch N" (we are behind; a retry
/// after the rotated key arrives succeeds): a refusal is permanent for
/// that manifest, since the required epoch only grows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochRefused {
    /// The manifest is under a key epoch older than the required one.
    Old { epoch: u64, required: u64 },
    /// A file blob's epoch differs from the manifest's: a version is
    /// encrypted under one key, so old ciphertext can't be slipped into a
    /// version whose manifest is under a current key.
    Mixed {
        manifest_epoch: u64,
        blob_epoch: u64,
    },
}

impl std::fmt::Display for EpochRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EpochRefused::Old { epoch, required } => write!(
                f,
                "version encrypted under epoch {epoch}; this share requires >= {required} \
                 after a revocation"
            ),
            EpochRefused::Mixed {
                manifest_epoch,
                blob_epoch,
            } => write!(
                f,
                "version mixes key epochs: manifest under epoch {manifest_epoch}, a file \
                 under epoch {blob_epoch}"
            ),
        }
    }
}

impl std::error::Error for EpochRefused {}

/// Decide whether a version may be applied on its key epochs: the
/// manifest's epoch must be at least `min_epoch` (the receiver's required
/// epoch), and every file blob must have the manifest's epoch.
pub fn check_version_epochs(
    manifest_epoch: u64,
    blob_epochs: impl IntoIterator<Item = u64>,
    min_epoch: u64,
) -> std::result::Result<(), EpochRefused> {
    if manifest_epoch < min_epoch {
        return Err(EpochRefused::Old {
            epoch: manifest_epoch,
            required: min_epoch,
        });
    }
    for blob_epoch in blob_epochs {
        if blob_epoch != manifest_epoch {
            return Err(EpochRefused::Mixed {
                manifest_epoch,
                blob_epoch,
            });
        }
    }
    Ok(())
}

/// A fetched, verified version, staged under `<root>/.peerdup/staging`.
/// Dropping it removes every staged file not yet committed and its staging
/// directory, so an error, a timeout or an aborted fetch task leaves
/// nothing behind.
pub struct StagedVersion {
    /// `(final path relative to the root, staged file holding the plaintext)`.
    staged: Vec<(PathBuf, PathBuf)>,
    /// This fetch's staging directory, removed on drop.
    stage: Option<PathBuf>,
    pub files: Vec<FileHash>,
    /// Key epoch of the manifest and of every file blob. The share loop
    /// checks it again against the required epoch before committing,
    /// since a revocation may have arrived while the fetch ran.
    pub epoch: u64,
    /// What the fetch learned for the `BlobCache`, applied by the share
    /// loop (which owns the cache) when it commits.
    cache_updates: Vec<(String, String, Hash, u64)>,
    /// The manifest and every file blob: once the share loop commits the
    /// version, it makes them fetchable from us by the share's members
    /// (`Access::record_version`).
    pub blobs: Vec<Hash>,
}

impl StagedVersion {
    fn new(files: Vec<FileHash>, epoch: u64, stage: Option<PathBuf>) -> Self {
        Self {
            staged: Vec::new(),
            stage,
            files,
            epoch,
            cache_updates: Vec::new(),
            blobs: Vec::new(),
        }
    }

    /// Move every staged file into place, making the directories it needs.
    /// A file that can't be moved stays staged and is removed when `self`
    /// drops. The caller has cleared the way first: a file where a
    /// directory is needed, or a directory where a file goes, stops this
    /// (`daemon::clear_the_way`).
    pub fn commit(mut self, root: &Path) -> Result<()> {
        while let Some((rel, tmp)) = self.staged.last().cloned() {
            check_parents(root, &rel, true)?;
            let dest = root.join(&rel);
            std::fs::rename(&tmp, &dest)
                .with_context(|| format!("renaming {tmp:?} -> {dest:?}"))?;
            self.staged.pop();
        }
        Ok(())
    }

    /// Record what this version's files are encrypted as, so re-announces
    /// and our own next publish reuse the blobs. Entries for other paths
    /// stay: a concurrent apply keeps files of ours the other side doesn't
    /// have (and conflict copies), and dropping their entries made the
    /// next publish re-encrypt them, a whole large file for nothing. The
    /// next `publish` prunes entries for files that are really gone.
    pub fn apply_to_cache(&self, cache: &mut BlobCache) {
        for (path, plain, blob, epoch) in &self.cache_updates {
            cache.remember(path.clone(), plain.clone(), *blob, *epoch);
        }
    }
}

impl Drop for StagedVersion {
    fn drop(&mut self) {
        for (_, tmp) in self.staged.drain(..) {
            let _ = std::fs::remove_file(tmp);
        }
        if let Some(stage) = self.stage.take() {
            let _ = std::fs::remove_dir_all(stage);
        }
    }
}

/// A fresh staging directory for one fetch, relative to the share root.
fn new_stage_dir() -> PathBuf {
    Path::new(PEERDUP_DIR_NAME)
        .join(STAGING_DIR)
        .join(format!("{:016x}", rand::random::<u64>()))
}

/// Write `bytes` as the staged copy of `rel` under `stage` (relative to
/// `root`), making its directories and refusing a symlink on the way.
fn stage_file(root: &Path, stage: &Path, rel: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let inside = stage.join(rel);
    check_parents(root, &inside, true)?;
    let tmp = root.join(inside);
    write_new(&tmp, bytes)?;
    Ok(tmp)
}

/// Per-share record of which ciphertext blob holds each file's current
/// plaintext, so unchanged files are not re-encrypted (fresh nonces would
/// give them new hashes and every receiver would fetch them again).
/// Kept in `<data_dir>/shares/<id>/blobs.json`.
#[derive(Serialize, Deserialize, Default, Debug)]
pub struct BlobCache {
    entries: BTreeMap<String, CacheEntry>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct CacheEntry {
    plain: String,
    blob: String,
    epoch: u64,
}

impl BlobCache {
    fn path(data_dir: &Path, share_id: &str) -> PathBuf {
        crate::data_dir::shares_dir(data_dir)
            .join(share_id)
            .join("blobs.json")
    }

    pub fn load(data_dir: &Path, share_id: &str) -> BlobCache {
        let path = Self::path(data_dir, share_id);
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::warn!(error = %e, ?path, "unreadable blob cache; starting empty");
                BlobCache::default()
            }),
            Err(_) => BlobCache::default(),
        }
    }

    pub fn save(&self, data_dir: &Path, share_id: &str) -> Result<()> {
        let path = Self::path(data_dir, share_id);
        let bytes = serde_json::to_vec(self)?;
        crate::data_dir::write_private_atomic(&path, &bytes)
            .with_context(|| format!("writing {path:?}"))
    }

    fn reuse(&self, path: &str, plain: &str, epoch: u64) -> Option<Hash> {
        let e = self.entries.get(path)?;
        if e.plain == plain && e.epoch == epoch {
            Hash::from_str(&e.blob).ok()
        } else {
            None
        }
    }

    fn remember(&mut self, path: String, plain: String, blob: Hash, epoch: u64) {
        self.entries.insert(
            path,
            CacheEntry {
                plain,
                blob: blob.to_hex().to_string(),
                epoch,
            },
        );
    }

    /// Forget files that are no longer in the share.
    fn retain_paths(&mut self, keep: &[String]) {
        self.entries.retain(|p, _| keep.contains(p));
    }
}

/// What the blob protocol asks us about (`Access::serve_blob_events`):
/// connects, to learn the node id behind each connection, and every get
/// request, to check it against the share's members. Get-many, push and
/// observe are refused outright; the daemon's own fetches only send gets.
pub const BLOB_EVENTS: EventMask = EventMask {
    connected: ConnectMode::Intercept,
    get: RequestMode::Intercept,
    get_many: RequestMode::Disabled,
    push: RequestMode::Disabled,
    observe: ObserveMode::Disabled,
    throttle: ThrottleMode::None,
};

/// The daemon's blob store, served on its endpoint under iroh-blobs' ALPN.
pub struct Transfer {
    store: FsStore,
    endpoint: Endpoint,
    access: Arc<Access>,
}

impl Transfer {
    /// Open the store and serve it. Every request goes through the
    /// per-share blob gate in `access`.
    pub async fn start(data_dir: &Path, endpoint: Endpoint, access: Arc<Access>) -> Result<Self> {
        let dir = data_dir.join("blobs");
        std::fs::create_dir_all(&dir).with_context(|| format!("create_dir_all {dir:?}"))?;
        let store = FsStore::load(&dir)
            .await
            .map_err(|e| anyhow!("opening blob store {dir:?}: {e:?}"))?;
        let (events, rx) = EventSender::channel(64, BLOB_EVENTS);
        tokio::spawn(access.clone().serve_blob_events(rx));
        let blobs = BlobsProtocol::new(&store, Some(events));
        endpoint
            .accept(iroh_blobs::ALPN, blobs)
            .await
            .map_err(|e| anyhow!("registering the blobs protocol: {e:?}"))?;
        Ok(Self {
            store,
            endpoint,
            access,
        })
    }

    /// Flush and close the store. Without this the last writes can be lost.
    pub async fn shutdown(&self) {
        if let Err(e) = self.store.shutdown().await {
            tracing::warn!(error = ?e, "blob store shutdown failed");
        }
    }

    async fn add(&self, bytes: &[u8]) -> Result<Hash> {
        let tag = self
            .store
            .blobs()
            .add_slice(bytes)
            .await
            .map_err(|e| anyhow!("adding blob: {e:?}"))?;
        Ok(tag.hash)
    }

    async fn read(&self, hash: Hash) -> Result<Vec<u8>> {
        let bytes = self
            .store
            .blobs()
            .get_bytes(hash)
            .await
            .map_err(|e| anyhow!("reading blob {}: {e:?}", hash.to_hex()))?;
        Ok(bytes.to_vec())
    }

    /// Publish the share's current plaintext as a version. Returns the
    /// manifest blob's hash (hex), which is what gets announced. The
    /// version's blobs are fetchable by `share_id`'s members from the
    /// moment this returns (`Access::record_version`), before any
    /// announce.
    pub async fn publish(
        &self,
        share_id: &str,
        root: &Path,
        files: &[FileHash],
        key: &KeyRing,
        cache: &mut BlobCache,
    ) -> Result<String> {
        let epoch = key.current_epoch();
        let mut entries = Vec::with_capacity(files.len());
        let mut blobs = Vec::with_capacity(files.len() + 1);
        for (rel, plain) in files {
            let path = rel_to_manifest_path(rel)?;
            let plain_hex = hex32(plain);
            let blob = match cache.reuse(&path, &plain_hex, epoch) {
                Some(h) => h,
                None => {
                    let abs = root.join(rel);
                    let pt = std::fs::read(&abs).with_context(|| format!("reading {abs:?}"))?;
                    let ct =
                        crypto::encrypt(key, &pt).with_context(|| format!("encrypting {rel:?}"))?;
                    let h = self.add(&ct).await?;
                    cache.remember(path.clone(), plain_hex.clone(), h, epoch);
                    h
                }
            };
            entries.push(ManifestEntry {
                path,
                plain: plain_hex,
                blob: blob.to_hex().to_string(),
            });
            blobs.push(blob);
        }
        let keep: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
        cache.retain_paths(&keep);

        let manifest = Manifest {
            version: MANIFEST_VERSION,
            entries,
        };
        let ct =
            crypto::encrypt(key, &serde_json::to_vec(&manifest)?).context("encrypting manifest")?;
        let manifest_hash = self.add(&ct).await?;
        blobs.push(manifest_hash);
        self.access.record_version(share_id, blobs);
        Ok(manifest_hash.to_hex().to_string())
    }

    /// Fetch the version `manifest_hex` from `provider_hex`, check it
    /// against `version_hash`, decrypt and verify every file, and stage the
    /// plaintext under `<root>/.peerdup/staging`. Nothing else in the share
    /// root changes until the caller commits the result; if this fails or
    /// is cancelled, the staged files are removed.
    ///
    /// A version whose manifest is under a key epoch below `min_epoch`, or
    /// that has a file blob under any other epoch than its manifest's, is
    /// refused with an [`EpochRefused`] error (`check_version_epochs`),
    /// before the manifest is decrypted or a blob is staged.
    pub async fn fetch(
        &self,
        provider_hex: &str,
        manifest_hex: &str,
        version_hash: &str,
        root: &Path,
        key: &KeyRing,
        min_epoch: u64,
    ) -> Result<StagedVersion> {
        let provider = VerifyingKey::from_str(provider_hex)
            .map_err(|e| anyhow!("bad provider id {provider_hex:?}: {e:?}"))?;
        let manifest_hash =
            Hash::from_str(manifest_hex).map_err(|e| anyhow!("bad manifest hash: {e:?}"))?;

        let conn = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(provider, iroh_blobs::ALPN),
        )
        .await
        .map_err(|_| anyhow!("timed out connecting to {provider_hex}"))?
        .map_err(|e| anyhow!("connecting to {provider_hex}: {e:?}"))?;

        self.fetch_blob(&conn, manifest_hash, MAX_MANIFEST_BYTES)
            .await?;
        let manifest_ct = self.read(manifest_hash).await?;
        let manifest_epoch = crypto::epoch_of(&manifest_ct).context("reading the manifest")?;
        check_version_epochs(manifest_epoch, std::iter::empty::<u64>(), min_epoch)?;
        let manifest_pt = crypto::decrypt(key, &manifest_ct).context("decrypting manifest")?;
        let manifest: Manifest =
            serde_json::from_slice(&manifest_pt).context("parsing manifest")?;
        if manifest.version != MANIFEST_VERSION {
            return Err(anyhow!("unsupported manifest version {}", manifest.version));
        }

        // Check the manifest, and it against the announced version hash,
        // before fetching anything else.
        let mut files = validate_manifest(&manifest.entries)?;
        files.sort();
        let computed = version_hash_of(&files);
        if computed != version_hash {
            return Err(anyhow!(
                "manifest version hash {computed} != announced {version_hash}"
            ));
        }

        let stage = new_stage_dir();
        let mut staged = StagedVersion::new(files, manifest_epoch, Some(root.join(&stage)));
        staged.blobs.push(manifest_hash);
        for e in &manifest.entries {
            let rel = manifest_path_to_rel(&e.path)?;
            let blob = Hash::from_str(&e.blob).map_err(|err| anyhow!("bad blob hash: {err:?}"))?;
            self.fetch_blob(&conn, blob, MAX_BLOB_BYTES).await?;
            let ct = self.read(blob).await?;
            let blob_epoch =
                crypto::epoch_of(&ct).with_context(|| format!("reading {}", e.path))?;
            check_version_epochs(manifest_epoch, [blob_epoch], min_epoch)?;
            let pt = crypto::decrypt(key, &ct).with_context(|| format!("decrypting {}", e.path))?;
            if blake3::hash(&pt).to_hex().as_str() != e.plain {
                return Err(anyhow!("{} does not match its manifest hash", e.path));
            }
            // Staged outside the tree it will land in, so a path that is a
            // file here and a folder in the new version (or the reverse)
            // can be staged at all. A failed write is cleaned up with the
            // staging directory.
            let tmp = stage_file(root, &stage, &rel, &pt)?;
            staged.staged.push((rel, tmp));
            staged
                .cache_updates
                .push((e.path.clone(), e.plain.clone(), blob, blob_epoch));
            staged.blobs.push(blob);
        }
        Ok(staged)
    }

    /// Fetch `hash` unless the store already has it, refusing a blob over
    /// `max` bytes before transferring it: the provider must prove the
    /// size (`get_verified_size` checks the last chunk against the hash).
    async fn fetch_blob(
        &self,
        conn: &iroh::endpoint::Connection,
        hash: Hash,
        max: u64,
    ) -> Result<()> {
        if let Ok(BlobStatus::Complete { size }) = self.store.blobs().status(hash).await {
            if size > max {
                return Err(anyhow!(
                    "blob {} is {size} bytes, over the {max}-byte limit",
                    hash.to_hex()
                ));
            }
            return Ok(());
        }
        let (size, _) = tokio::time::timeout(
            CONNECT_TIMEOUT,
            iroh_blobs::get::request::get_verified_size(conn, &hash),
        )
        .await
        .map_err(|_| anyhow!("timed out asking for the size of blob {}", hash.to_hex()))?
        .map_err(|e| anyhow!("asking for the size of blob {}: {e:?}", hash.to_hex()))?;
        if size > max {
            return Err(anyhow!(
                "blob {} is {size} bytes, over the {max}-byte limit",
                hash.to_hex()
            ));
        }
        if size >= LARGE_BLOB_BYTES {
            tracing::info!(blob = %hash.to_hex(), size, "fetching a large file");
        }
        let progress = self.store.remote().fetch(conn.clone(), hash);
        tokio::time::timeout(FETCH_TIMEOUT, async move { progress.await })
            .await
            .map_err(|_| anyhow!("timed out fetching blob {}", hash.to_hex()))?
            .map_err(|e| anyhow!("fetching blob {}: {e:?}", hash.to_hex()))?;
        Ok(())
    }
}

/// A staged version of `files` (path, plaintext) under `root`, for tests
/// of what the share loop does with one.
#[cfg(test)]
pub(crate) fn staged_for_test(root: &Path, files: &[(&str, &[u8])]) -> StagedVersion {
    let stage = new_stage_dir();
    let mut staged = StagedVersion::new(
        files
            .iter()
            .map(|(p, b)| (PathBuf::from(p), *blake3::hash(b).as_bytes()))
            .collect(),
        1,
        Some(root.join(&stage)),
    );
    for (p, b) in files {
        let rel = PathBuf::from(p);
        let tmp = stage_file(root, &stage, &rel, b).unwrap();
        staged.staged.push((rel, tmp));
    }
    staged
}

/// Blobs at least this big get an info line when their fetch starts.
const LARGE_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Check a peer's manifest entries and turn them into relative paths:
/// at most `MAX_MANIFEST_ENTRIES`, every path safe
/// (`manifest_path_to_rel`) and at most `MAX_PATH_BYTES`, no path twice,
/// and no path that is both a file and a directory of another path
/// (`a` and `a/b`), which could never be applied.
pub fn validate_manifest(entries: &[ManifestEntry]) -> Result<Vec<FileHash>> {
    if entries.len() > MAX_MANIFEST_ENTRIES {
        return Err(anyhow!(
            "manifest has {} entries (limit {MAX_MANIFEST_ENTRIES})",
            entries.len()
        ));
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(entries.len());
    for e in entries {
        if e.path.len() > MAX_PATH_BYTES {
            return Err(anyhow!(
                "manifest path of {} bytes (limit {MAX_PATH_BYTES})",
                e.path.len()
            ));
        }
        if !seen.insert(e.path.as_str()) {
            return Err(anyhow!("manifest lists {:?} twice", e.path));
        }
    }
    let mut files = Vec::with_capacity(entries.len());
    for e in entries {
        let rel = manifest_path_to_rel(&e.path)?;
        // Every ancestor must be a directory, not another entry's file.
        let mut prefix = e.path.as_str();
        while let Some(i) = prefix.rfind('/') {
            prefix = &prefix[..i];
            if seen.contains(prefix) {
                return Err(anyhow!(
                    "manifest has {prefix:?} both as a file and as a directory of {:?}",
                    e.path
                ));
            }
        }
        files.push((rel, parse_hex32(&e.plain)?));
    }
    Ok(files)
}

/// Walk the directories between `root` and the file `rel`, refusing a
/// symlink or a non-directory on the way, so nothing is written outside
/// the root through a symlinked directory. With `create`, missing
/// directories are made.
fn check_parents(root: &Path, rel: &Path, create: bool) -> Result<()> {
    let mut dir = root.to_path_buf();
    let parents: Vec<_> = rel
        .parent()
        .into_iter()
        .flat_map(|p| p.components())
        .collect();
    for c in parents {
        dir.push(c);
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(anyhow!("refusing to write through the symlink {dir:?}"));
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(anyhow!("{dir:?} is in the way: not a directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                std::fs::create_dir(&dir).with_context(|| format!("create_dir {dir:?}"))?;
            }
            Err(e) => return Err(anyhow!("checking {dir:?}: {e}")),
        }
    }
    Ok(())
}

/// Write `bytes` to a new file at `path`, replacing whatever was there
/// (a stale temp file) without following a symlink.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow!("removing stale {path:?}: {e}")),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {path:?}"))?;
    f.write_all(bytes)
        .with_context(|| format!("writing {path:?}"))?;
    Ok(())
}

/// blake3 over sorted `(len(path), path, blake3(content))`, the same value
/// the daemon has always called the version hash.
pub fn version_hash_of(files: &[FileHash]) -> String {
    let mut top = blake3::Hasher::new();
    for (rel, plain) in files {
        let path_bytes = rel.to_string_lossy();
        top.update(&(path_bytes.len() as u64).to_le_bytes());
        top.update(path_bytes.as_bytes());
        top.update(plain);
    }
    top.finalize().to_hex().to_string()
}

fn hex32(b: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*b).to_hex().to_string()
}

fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let h = blake3::Hash::from_hex(s).map_err(|e| anyhow!("bad hash {s:?}: {e}"))?;
    Ok(*h.as_bytes())
}

/// Plaintext relative path to the manifest's `/`-separated form.
fn rel_to_manifest_path(rel: &Path) -> Result<String> {
    let parts: Vec<&str> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => s
                .to_str()
                .ok_or_else(|| anyhow!("file name is not UTF-8: {rel:?}")),
            _ => Err(anyhow!("unexpected path component in {rel:?}")),
        })
        .collect::<Result<_>>()?;
    Ok(parts.join("/"))
}

/// A manifest path from a peer becomes a path under the share root only if
/// it is relative, has no `..`, `.` or root components, and has no
/// `.peerdup` component (path traversal), and no component the walk would
/// skip (`OLD_STAGING_SUFFIX`). Anything else is refused.
pub fn manifest_path_to_rel(path: &str) -> Result<PathBuf> {
    if path.is_empty() || path.contains('\\') || path.contains('\0') {
        return Err(anyhow!("refusing manifest path {path:?}"));
    }
    let mut out = PathBuf::new();
    for part in path.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part == PEERDUP_DIR_NAME
            || part.ends_with(OLD_STAGING_SUFFIX)
        {
            return Err(anyhow!("refusing manifest path {path:?}"));
        }
        out.push(part);
    }
    if out.is_absolute() {
        return Err(anyhow!("refusing manifest path {path:?}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_paths_cannot_escape_the_root() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            ".peerdup/keys",
            "a\\b",
            // Names the walk skips: the file would arrive and vanish from view.
            "a.peerdup-tmp",
            "dir.peerdup-tmp/x",
            "dir/.peerdup-tmp",
        ] {
            assert!(manifest_path_to_rel(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(
            manifest_path_to_rel("docs/notes.txt").unwrap(),
            PathBuf::from("docs").join("notes.txt")
        );
        // .peerdup is peerdup's own at any depth; the walk skips it too.
        assert!(manifest_path_to_rel("a/.peerdup/x").is_err());
    }

    #[test]
    fn manifest_paths_round_trip() {
        let rel = PathBuf::from("dir").join("sub").join("f.bin");
        let s = rel_to_manifest_path(&rel).unwrap();
        assert_eq!(s, "dir/sub/f.bin");
        assert_eq!(manifest_path_to_rel(&s).unwrap(), rel);
    }

    #[test]
    fn version_hash_matches_the_original_algorithm() {
        let files = vec![
            (PathBuf::from("a.txt"), *blake3::hash(b"hello").as_bytes()),
            (PathBuf::from("b/c.txt"), *blake3::hash(b"world").as_bytes()),
        ];
        let mut top = blake3::Hasher::new();
        for (p, content) in [("a.txt", &b"hello"[..]), ("b/c.txt", &b"world"[..])] {
            top.update(&(p.len() as u64).to_le_bytes());
            top.update(p.as_bytes());
            top.update(blake3::hash(content).as_bytes());
        }
        assert_eq!(version_hash_of(&files), top.finalize().to_hex().to_string());
    }

    fn entry(path: &str) -> ManifestEntry {
        ManifestEntry {
            path: path.to_string(),
            plain: hex32(blake3::hash(path.as_bytes()).as_bytes()),
            blob: hex32(&[0u8; 32]),
        }
    }

    fn scratch(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "peerdup-transfer-{label}-{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn manifest_validation_accepts_a_normal_tree() {
        let files =
            validate_manifest(&[entry("a.txt"), entry("dir/b.txt"), entry("dir/sub/c")]).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[1].0, PathBuf::from("dir").join("b.txt"));
    }

    #[test]
    fn manifest_validation_refuses_duplicates() {
        let err = validate_manifest(&[entry("a"), entry("b"), entry("a")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn manifest_validation_refuses_a_file_that_is_also_a_directory() {
        for entries in [
            vec![entry("a"), entry("a/b")],
            vec![entry("x/y/z"), entry("x/y")],
            vec![entry("d/e/f/g"), entry("d")],
        ] {
            let err = validate_manifest(&entries).unwrap_err().to_string();
            assert!(err.contains("both as a file and as a directory"), "{err}");
        }
        // Sharing a name prefix is fine.
        validate_manifest(&[entry("a"), entry("ab/c"), entry("a-b")]).unwrap();
    }

    #[test]
    fn manifest_validation_refuses_oversize_input() {
        let long = "x".repeat(MAX_PATH_BYTES + 1);
        let err = validate_manifest(&[entry(&long)]).unwrap_err().to_string();
        assert!(err.contains("limit"), "{err}");
        let many: Vec<ManifestEntry> = (0..=MAX_MANIFEST_ENTRIES)
            .map(|i| ManifestEntry {
                path: format!("f{i}"),
                plain: String::new(),
                blob: String::new(),
            })
            .collect();
        let err = validate_manifest(&many).unwrap_err().to_string();
        assert!(err.contains("entries"), "{err}");
        // Unsafe paths are still refused.
        assert!(validate_manifest(&[entry("../x")]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn writes_never_go_through_a_symlinked_directory() {
        let root = scratch("symlink");
        let outside = scratch("outside");
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let err = check_parents(&root, Path::new("link/x.txt"), true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        // A file where a directory should be.
        std::fs::write(root.join("file"), b"x").unwrap();
        assert!(check_parents(&root, Path::new("file/x.txt"), true).is_err());
        // Missing directories are made.
        check_parents(&root, Path::new("new/deeper/x.txt"), true).unwrap();
        assert!(root.join("new/deeper").is_dir());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn staged_files_are_removed_unless_committed() {
        let root = scratch("staged");
        let staged = staged_for_test(&root, &[("a.txt", b"hello"), ("dir/b.txt", b"b")]);
        let stage = staged.stage.clone().unwrap();
        assert!(stage.starts_with(root.join(PEERDUP_DIR_NAME)));
        assert!(stage.join("a.txt").is_file() && stage.join("dir/b.txt").is_file());
        // Nothing is in the tree itself until the commit, not even a directory.
        assert!(!root.join("a.txt").exists() && !root.join("dir").exists());
        drop(staged);
        assert!(!stage.exists(), "dropping a staged version must clean up");

        let staged = staged_for_test(&root, &[("a.txt", b"hello"), ("dir/b.txt", b"b")]);
        let stage = staged.stage.clone().unwrap();
        staged.commit(&root).unwrap();
        assert!(!stage.exists());
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(root.join("dir/b.txt")).unwrap(), b"b");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn applying_a_version_keeps_cache_entries_for_files_we_kept() {
        let mut cache = BlobCache::default();
        let ours = Hash::new(b"big");
        cache.remember("big.bin".into(), "p-big".into(), ours, 1);
        let mut staged = StagedVersion::new(vec![(PathBuf::from("a.txt"), [1u8; 32])], 1, None);
        let theirs = Hash::new(b"a");
        staged
            .cache_updates
            .push(("a.txt".into(), "p-a".into(), theirs, 1));
        staged.apply_to_cache(&mut cache);
        assert_eq!(cache.reuse("a.txt", "p-a", 1), Some(theirs));
        assert_eq!(
            cache.reuse("big.bin", "p-big", 1),
            Some(ours),
            "a file kept from our side must not be re-encrypted"
        );
    }

    #[test]
    fn version_epochs_equal_and_current_are_accepted() {
        assert_eq!(check_version_epochs(2, [2, 2, 2], 2), Ok(()));
        assert_eq!(
            check_version_epochs(1, std::iter::empty::<u64>(), 1),
            Ok(())
        );
    }

    #[test]
    fn version_epochs_above_the_minimum_are_accepted() {
        // A manual rotation can put a version ahead of the required epoch.
        assert_eq!(check_version_epochs(3, [3, 3], 2), Ok(()));
    }

    #[test]
    fn a_manifest_below_the_minimum_is_refused() {
        let err = check_version_epochs(1, [1], 2).unwrap_err();
        assert_eq!(
            err,
            EpochRefused::Old {
                epoch: 1,
                required: 2
            }
        );
        assert_eq!(
            err.to_string(),
            "version encrypted under epoch 1; this share requires >= 2 after a revocation"
        );
    }

    #[test]
    fn old_blobs_under_a_current_manifest_are_refused() {
        // The manifest is under the current key but a file is old
        // ciphertext, which the revoked member could read.
        assert_eq!(
            check_version_epochs(2, [2, 1, 2], 2),
            Err(EpochRefused::Mixed {
                manifest_epoch: 2,
                blob_epoch: 1
            })
        );
        // Mixed epochs are refused even with no revocation at all.
        assert!(check_version_epochs(2, [3], 1).is_err());
    }

    #[test]
    fn an_epoch_refusal_is_distinguishable_from_a_missing_key() {
        let refused: anyhow::Error = check_version_epochs(1, std::iter::empty::<u64>(), 2)
            .unwrap_err()
            .into();
        assert!(refused.downcast_ref::<EpochRefused>().is_some());
        let ring = {
            let td =
                std::env::temp_dir().join(format!("peerdup-ep-{:016x}", rand::random::<u64>()));
            let r = crypto::load_or_create_keyring(&td, "s").unwrap();
            std::fs::remove_dir_all(&td).unwrap();
            r
        };
        let mut blob = crypto::encrypt(&ring, b"x").unwrap();
        blob[..8].copy_from_slice(&7u64.to_le_bytes());
        let missing = crypto::decrypt(&ring, &blob).unwrap_err();
        assert!(missing.downcast_ref::<EpochRefused>().is_none());
    }

    #[test]
    fn blob_cache_reuses_only_same_content_and_epoch() {
        let mut c = BlobCache::default();
        let h = Hash::new(b"ct");
        c.remember("a".into(), "p1".into(), h, 1);
        assert_eq!(c.reuse("a", "p1", 1), Some(h));
        assert_eq!(c.reuse("a", "p2", 1), None);
        // A rotation means re-encrypting: epoch-1 ciphertext is never
        // reused for a version published under epoch 2.
        assert_eq!(c.reuse("a", "p1", 2), None);
        let h2 = Hash::new(b"ct2");
        c.remember("a".into(), "p1".into(), h2, 2);
        assert_eq!(c.reuse("a", "p1", 2), Some(h2));
        assert_eq!(c.reuse("a", "p1", 1), None);
        c.retain_paths(&["b".to_string()]);
        assert_eq!(c.reuse("a", "p1", 1), None);
    }

    /// Manifest paths come from a peer. Any path `manifest_path_to_rel`
    /// accepts is made of plain names only (nothing that climbs, restarts
    /// at the root or stands for the current directory), never names
    /// `.peerdup`, and is the path we would send for the same file.
    #[test]
    fn any_accepted_manifest_path_stays_inside_the_root() {
        use crate::testrand::Rng;
        const PARTS: &[&str] = &[
            "a",
            "b.txt",
            "dir",
            "..",
            ".",
            "",
            ".peerdup",
            ".peerdup2",
            "x y",
            "\u{e9}",
            "\\",
            "\0",
            "/",
            "c:",
        ];
        let mut accepted = 0;
        for seed in 1..=5000u64 {
            let mut rng = Rng::new(seed);
            let parts = 1 + rng.below(5);
            let mut path = String::new();
            for i in 0..parts {
                if i > 0 && rng.below(8) != 0 {
                    path.push('/');
                }
                let part: &str = rng.pick(PARTS);
                path.push_str(part);
            }
            let Ok(rel) = manifest_path_to_rel(&path) else {
                continue;
            };
            accepted += 1;
            assert!(!rel.as_os_str().is_empty(), "seed {seed}: {path:?}");
            for c in rel.components() {
                match c {
                    Component::Normal(name) => assert!(
                        name.to_str() != Some(PEERDUP_DIR_NAME),
                        "seed {seed}: {path:?} names {PEERDUP_DIR_NAME}"
                    ),
                    other => panic!("seed {seed}: {path:?} has the component {other:?}"),
                }
            }
            assert_eq!(rel_to_manifest_path(&rel).unwrap(), path, "seed {seed}");
        }
        assert!(
            accepted > 100,
            "only {accepted} generated paths were accepted"
        );
    }

    /// A receiver sorts a manifest's files before hashing them
    /// (`Transfer::fetch`), so the order a peer lists them in can't change
    /// the version hash.
    #[test]
    fn the_version_hash_does_not_depend_on_manifest_order() {
        use crate::testrand::Rng;
        let names = ["a.txt", "b.txt", "dir/c", "dir/d", "dir/sub/e", "z"];
        for seed in 1..=200u64 {
            let mut rng = Rng::new(seed);
            let mut entries = Vec::new();
            for name in names {
                if rng.below(3) != 0 {
                    entries.push(entry(name));
                }
            }
            let mut in_order = validate_manifest(&entries).unwrap();
            in_order.sort();

            // Fisher-Yates.
            for i in (1..entries.len()).rev() {
                let j = rng.below(i + 1);
                entries.swap(i, j);
            }
            let mut shuffled = validate_manifest(&entries).unwrap();
            shuffled.sort();
            assert_eq!(
                version_hash_of(&shuffled),
                version_hash_of(&in_order),
                "seed {seed}"
            );
        }
    }
}
