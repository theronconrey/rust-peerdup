# History

Notes about code that is no longer in this repository. **Not required
reading**: nothing here describes how rust-peerdup works today, and
`tests/check-notes.sh` does not check this file. It is kept because the
reasons a design was dropped are still reasons.

A note moves here, in the same pull request, when the code it describes is
removed or replaced (CONTRIBUTING.md, section 7). Each part says where it
came from in `INTEGRATION_NOTES.md`.

Until the move to iroh-blobs (ROADMAP phase 6a; see "Transport: iroh-blobs"
in `INTEGRATION_NOTES.md`), files travelled as BitTorrent through librqbit,
and each share kept a ciphertext copy of its files inside the share root
for librqbit to seed. Most of what follows is from that time.

## From "Encryption (Phase 4) design notes"

### Layout
```
<root>/file1.txt                          plaintext, user-visible
<root>/.peerdup/encrypted/file1.txt.bin   ciphertext, what librqbit sees
<data_dir>/shares/<id>/keys.bin           per-share keyring (0600)
```

### Watcher and walker filters
Because the shadow lives inside the share root, both `notify` watcher
events and `collect_files` walks must skip any path containing `.peerdup`.
Without this, peerdup's own writes to the shadow trigger watcher events
that look like local edits, and `compute_version_hash` would hash
ciphertext alongside plaintext (breaking version equality across peers).

## From "Things that look wrong but aren't"

### `disable_dht: true` in `SessionOptions`
Looks like we crippled BitTorrent's peer discovery. We didn't — for this demo
the leecher gets the seeder's address out of the gossip announcement and
passes it via `AddTorrentOptions.initial_peers`, so DHT is unused. The reason
to disable it is that librqbit persists its DHT UDP port to disk and re-uses
it on next start; running seed and leech on the same machine then collides
on that port and the second process fails to bind. See "librqbit DHT port
collision" below.

### Session output folder is the seed source folder itself
Looks like a typo — surely the output folder should be the *parent* of the
source, so librqbit places files at `<parent>/<torrent_name>/...`. Not for
single-file torrents: librqbit only auto-appends the torrent name as a
subfolder when there are 2+ files (`session.rs:997-999`). For our 1-file
demo, librqbit looks for `<output_folder>/<filename>` directly, so the
output folder *must* be the directory containing the file. See "Single-file
vs multi-file torrents" below.

### No `Arc::new(...)` around `Session::new(...).await?`
Looks like we forgot to wrap the session for sharing. We didn't — `Session::new`
already returns `Arc<Session>`, and `add_torrent` is defined on `&Arc<Self>`.
Wrapping it again gives `Arc<Arc<Session>>` and the call won't typecheck.
See "Session" below.

## librqbit

### `create_torrent`
- Lives in `librqbit::create_torrent_file` and is **re-exported from the crate
  root** (`librqbit/src/lib.rs` line 79: `pub use create_torrent_file::{create_torrent, CreateTorrentOptions};`).
  `use librqbit::create_torrent;` works.
- Signature:
  ```rust
  pub async fn create_torrent<'a>(
      path: &'a Path,
      options: CreateTorrentOptions<'a>,
  ) -> anyhow::Result<CreateTorrentResult>
  ```

### `CreateTorrentResult`
- `info_hash() -> Id20` (`Id20` is `Id<20>` from `librqbit_core::hash_id`).
- `as_bytes() -> anyhow::Result<Bytes>` returns the bencoded torrent file.
- `as_info() -> &TorrentMetaV1Owned`.

### `Id20`
- **Does NOT implement `Display`.** Use `info_hash.as_string()` to get the
  40-char hex string. Tuple access `info_hash.0` works but is fragile and
  emits raw bytes via `Debug`, not hex.

### `Session`
- `Session::new(default_output_folder)` returns `BoxFuture<Result<Arc<Self>>>`
  — i.e. **`Session::new(...).await?` already gives you `Arc<Session>`.**
  Wrapping it in `Arc::new(...)` again is a type error.
- `Session::new_with_opts(folder, SessionOptions { ... })` for custom config.
- `add_torrent` is defined on `&Arc<Self>`:
  ```rust
  pub fn add_torrent<'a>(
      self: &'a Arc<Self>,
      add: AddTorrent<'a>,
      opts: Option<AddTorrentOptions>,
  ) -> BoxFuture<'a, anyhow::Result<AddTorrentResponse>>
  ```
- `tcp_listen_port(&self) -> Option<u16>`. Critically, this returns `None`
  unless `SessionOptions.listen_port_range` was set at construction time.
  `Session::new` (default) does **not** bind a TCP listener at all. For the
  seed/leech demo you must use `Session::new_with_opts` with
  `listen_port_range: Some(port..port + 1)`.

### `SessionOptions`
- `listen_port_range: Option<std::ops::Range<u16>>` — half-open range, e.g.
  `41000..41001` to bind exactly one port.
- `disable_dht: bool`, `enable_upnp_port_forwarding: bool`, `peer_id`, etc.

### `AddTorrent`
- Two constructors: `AddTorrent::from_bytes(impl Into<Bytes>)` and
  `AddTorrent::from_url(impl Into<Cow<'a, str>>)`. The latter accepts a magnet
  URI.

### `AddTorrentOptions`
- `Default` impl exists.
- **Peer injection happens here, not via a method on the handle.** Set
  `initial_peers: Option<Vec<SocketAddr>>` at add time. There is no public
  `add_peer` / `add_peers` / `connect_to_peer` on `ManagedTorrent` or its
  handle in 8.1 — the only public path to inject peers is at `add_torrent`
  time.
- For overwriting a previously-downloaded file (or one that exists in the
  output dir), set `overwrite: true`.

### Torrent immutability (Phase 3 prep)
librqbit has **no public API for mutating an existing torrent's content.**
The only public mutation methods on `Session` are:

- `pause(&handle)` / `unpause(&handle)` — lifecycle, not content
- `update_only_files(...)` — change which files are downloaded; content fixed
- `delete(id, delete_files: bool)` — remove from session
- `stop()` — stop the whole session

There is no `add_file`, `update_torrent`, or "patch piece" API. This is by
design: a BitTorrent info-hash is a SHA1 over the metadata (file paths +
piece hashes), so any content change implies a new info-hash. Phase 3's
multi-master sync will need to **call `create_torrent` again on every
content change** and announce the new info-hash — there is no in-place
update path.

`AddTorrentResponse::AlreadyManaged` is returned when re-adding an
info-hash the session has already seen. So idempotent re-adds
(after restart, or after a no-op rewrite) are cheap and safe — useful
for Phase 3's "re-create torrent on watcher event" loop, where many
debounced events may resolve to the same info-hash.

### Reading a torrent's file manifest (3.4 orphan deletion)
After `add_torrent` and `wait_until_completed`, the file list is reachable via:
```rust
let manifest: BTreeSet<PathBuf> = handle
    .with_metadata(|md| {
        md.file_infos.iter().map(|fi| fi.relative_filename.clone()).collect()
    })?;
```
`with_metadata` is on `ManagedTorrentHandle`; `TorrentMetadata.file_infos`
is `Vec<FileInfo>`; `FileInfo.relative_filename` is the per-file path from
the share root. Returns an error if metadata isn't resolved yet — for
magnet adds this means after at least `wait_until_initialized()`.

Phase 3.4 uses this to compute the new manifest at apply time. Orphans
are computed as `old_manifest.difference(&new_manifest)` (set difference)
so files the user added between snapshots — which aren't in the old
manifest — are preserved through a concurrent apply.

### LWW conflict resolution: timestamp source
(Since Phase 3.5 the losing side's changes are kept as conflict copies;
see "Deferred work". The timestamp still decides which version wins.)
Phase 3.4's LWW uses `Utc::now()` at the moment the daemon **notices** a
local change (either the watcher debounce fires, or restart reconciliation
detects out-of-band edits). It does *not* read the file's mtime.

This is good enough for the 3.4 done criterion but two known weaknesses:

1. **Out-of-band edits get a "noticed" timestamp.** Edits made while the
   daemon is offline take their timestamp from when the daemon next starts,
   not from when the user actually edited. Two peers that both had edits
   while down, then start, will rank by daemon-start order, not edit order.
2. **Wall-clock skew between peers.** Standard LWW caveat. If peer A's
   clock is fast, A wins more conflicts than it deserves.

Tiebreak on equal timestamps: lexicographically larger `version_hash`
wins. Deterministic — both peers compute the same answer without any
extra coordination. (We considered tiebreak by `peer_id` but `version_hash`
avoids needing to put the peer id in announces.)

### librqbit's `create_torrent` info-hash is **not** content-deterministic
`librqbit::create_torrent` uses `walkdir::WalkDir::new(...)` without sorting,
so the file order in the resulting torrent metadata depends on filesystem
dir-entry order. Two peers with byte-identical content can compute different
info-hashes (verified empirically: peer A's tmpfs returned `[file2, file1]`,
peer B's returned `[file1, file2]`, yielding different info-hashes despite
identical content).

This breaks any "peer A and peer B agree on what version they have" check
that uses info-hash directly. Phase 3 sidesteps this by carrying a
peerdup-side `version_hash` (`blake3` over sorted `(rel_path, blake3(content))`
pairs) in announces; info-hash is used only as the BitTorrent magnet for
fetching the bytes. Two peers with identical content always compute the
same `version_hash`, even if their librqbit info-hashes differ.

If `create_torrent`'s file order ever needs to be deterministic at the
librqbit level, the fix is upstream — sort the `walkdir` iterator before
building file entries — or fork the function locally. Not needed for
Phase 3.

### Built-in folder watcher (`librqbit::watch`)
librqbit has a `watch.rs` module that watches a folder for **`.torrent`
and `.magnet` files** to be dropped in, then auto-imports them. It is
*not* a content watcher; it does not help Phase 3's "watch the share
folder for content changes." Phase 3 will need its own watcher built on
the `notify` crate (which librqbit pulls in transitively, so it's already
in the dep graph).

### State observation: notify-based, with polling fallback
For Phase 7's D-Bus signals that need real-time per-torrent state events:

- `ManagedTorrentHandle::stats() -> TorrentStats` is the polling-based API.
  Returns state (`Initializing | Paused | Live | Error | None`),
  `progress_bytes`, `uploaded_bytes`, `finished`, per-file progress.
- `wait_until_initialized()` and `wait_until_completed()` are
  one-shot transition awaits. Both are `BoxFuture<Result<()>>`.
- The internal `state_change_notify: tokio::sync::Notify` exists on each
  `ManagedTorrent` but is `pub(crate)` — not externally accessible. Even
  librqbit's own `wait_until_*` implementations have a `// TODO: rewrite,
  this polling is horrible` comment, polling at 1Hz with the Notify as a
  hint.
- There is **no public broadcast channel** for state changes. Options
  for Phase 7:
  1. Poll `stats()` from peerdup at e.g. 1Hz per active share, emit our
     own events. Simple; adds latency proportional to poll period.
  2. Spawn one task per share that awaits `wait_until_*` for the specific
     transitions we care about, forwards them to a peerdup broadcast.
     Loses intermediate progress but catches the named transitions.
  3. Upstream PR to librqbit exposing a real event channel. Cleanest;
     coordinate with ikatson during Phase 4–5 if it becomes important.

### Resume across restarts (verified)
Adding the same torrent again against an output folder that already contains
the matching files is the resume path. librqbit's `initial_checksum_validation`
(`torrent_state::initializing`) hashes the existing on-disk content against
the torrent's piece hashes; matching pieces are reported as "have", missing
pieces as "needed". On a clean re-add of fully-downloaded content the log
line is `Initial check results: have 14, needed 0, total selected 14` and
`wait_until_completed` fires immediately with no bytes over the wire.

Implication for the daemon: peerdup does **not** need its own state tracker
for resume. The daemon's per-share state on disk only needs to hold the
ShareConfig (topic, root_path, role); on restart the daemon re-runs
`create_torrent` (for seed) or re-`add_torrent` from the cached magnet (for
leech) and librqbit verifies the existing files in-place. We have not yet
tested partial-download resume mid-transfer; that's a separate verification
when it becomes load-bearing.

This means we don't need `SessionPersistenceConfig` either, at least for
Phase 2.

### `AddTorrentResponse` / `ManagedTorrentHandle`
- `add_torrent(...).await?.into_handle()` returns `Option<ManagedTorrentHandle>`.
  Returns `None` for list-only adds; otherwise `Some(handle)`.
- Useful methods on the handle: `info_hash() -> Id20`, `stats() -> TorrentStats`,
  `wait_until_initialized()`, `wait_until_completed()`. The completion future
  has signature `pub fn wait_until_completed(&self) -> BoxFuture<'_, anyhow::Result<()>>`
  so it must be awaited and `?`'d.

## From "p2panda-net"

### `PrivateKey` (`p2panda_core::identity::PrivateKey`)
- Constants live in the same module:
  `PRIVATE_KEY_LEN = 32`, `PUBLIC_KEY_LEN = 32`, `SIGNATURE_LEN = 64`.
- Construction:
  - `PrivateKey::new()` — generates from `OsRng`.
  - `PrivateKey::from_bytes(&[u8; 32]) -> Self` — **infallible**, takes a
    fixed-size array reference (not a slice).
  - `impl From<[u8; 32]>` and `impl From<&[u8; 32]>` exist.
  - `impl TryFrom<&[u8]> for PrivateKey` exists for slice input that needs
    length validation.
- Serialization:
  - `as_bytes(&self) -> &[u8; 32]` — borrowed reference to raw bytes.
  - `to_hex(&self) -> String` — 64-char hex string.
- `PrivateKey` derives `Clone` and is also `Default` (calls `new()`).
- For on-disk persistence, the round-trip is:
  ```rust
  // write
  std::fs::write(path, key.as_bytes())?;
  // read
  let bytes: [u8; PRIVATE_KEY_LEN] = std::fs::read(path)?
      .try_into()
      .map_err(|v: Vec<u8>| anyhow!("identity key wrong length: {}", v.len()))?;
  let key = PrivateKey::from_bytes(&bytes);
  ```
  Set 0600 perms via `std::fs::set_permissions(path, Permissions::from_mode(0o600))`
  on Unix after writing.

## From "Application-level gotchas"

### Announce a reachable address
The previous handoff flagged this. `0.0.0.0` is a wildcard *bind* address;
peers cannot connect to it. For one-machine testing, announce `127.0.0.1`.
For LAN testing, enumerate non-loopback IPv4 interfaces (e.g. via
`local-ip-address`) and announce all of them.

### Two-instance port handling on one machine
Mandatory because `Session::new` doesn't bind a TCP listener at all and
`Session::new_with_opts(..., listen_port_range: Some(p..p+1))` binds exactly
the given port. If two instances on one machine are configured for the same
port, the second one fails to bind. The CLI exposes `--bt-port` to make this
explicit.

### librqbit DHT port collision on one machine
Default `SessionOptions` runs the DHT and persists its UDP port to disk
(`~/.local/share/librqbit/dht.json`). Two instances on one machine pick the
same port from the persisted state and the second one fails to bind:
`error binding socket, address 0.0.0.0:35525 / Address already in use`.
For the LAN/initial-peers demo, set `disable_dht: true` in `SessionOptions`.
For real-world use across machines, leave DHT on.

### Single-file vs multi-file torrents change the on-disk layout
`Session.add_torrent` resolves the on-disk root differently depending on
file count (`session.rs:988-999`):

- Multi-file torrent (≥ 2 files): the resolved root is
  `default_output_folder / <torrent_name>`. The torrent name is auto-appended
  as a subfolder.
- Single-file torrent (= 1 file): the subfolder is **not** added. The file
  lands directly under `default_output_folder`.

For seeding, this means: if `create_torrent` is called on a directory
containing a single file (e.g. `fixtures/test/hello.txt`), the seeder's
`default_output_folder` must be set to the **inner directory** (the one
holding the file, `fixtures/test`), not its parent. The naive
"output_folder = parent of source" works for multi-file torrents but
silently fails the initial checksum on single-file ones — librqbit looks
for `<parent>/<filename>` and finds nothing, then advertises the torrent as
"have 0".

The current seed implementation canonicalizes the source folder and uses it
directly as the session's default output folder, which works for both file
counts.
