// SPDX-License-Identifier: MIT
//! Per-share IPC handler tests. Each test builds a tempdir, creates a
//! fresh share with this peer as Owner, then exercises the
//! `handle_invite`/`handle_revoke`/`handle_rotate_key` functions
//! directly (no D-Bus, no JoinSet) so we can assert on the on-disk
//! and in-memory side-effects.

use super::*;
use crate::auth::{group_id_for, AuthRole, AuthState, MemberId};
use crate::crypto;
use crate::share::{ShareConfig, ShareRole};

struct TmpDir(PathBuf);
impl TmpDir {
    fn new(label: &str) -> Self {
        let nonce: u64 = rand::random();
        let p = std::env::temp_dir().join(format!("peerdup-ipc-{label}-{nonce:016x}"));
        std::fs::create_dir_all(&p).unwrap();
        TmpDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The share context a running share would have, from the pieces the
/// tests keep hold of (the keyring is shared, not copied).
fn ctx(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
) -> ShareCtx {
    ShareCtx {
        config: config.clone(),
        data_dir: data_dir.to_path_buf(),
        identity: identity.clone(),
        key: key.clone(),
        peer_id_hex: identity.verifying_key().to_hex(),
        group_id: group_id_for(&config.id),
        me: me_of(identity),
    }
}

fn me_of(k: &SigningKey) -> MemberId {
    MemberId(*k.verifying_key().as_bytes())
}

fn bootstrap(
    label: &str,
) -> (
    TmpDir,
    ShareConfig,
    SigningKey,
    AuthState,
    Arc<RwLock<KeyRing>>,
) {
    let td = TmpDir::new(label);
    let identity = SigningKey::generate();
    let config = ShareConfig::create(
        format!("share-{label}"),
        td.path().join("share-root"),
        ShareRole::Sync,
    )
    .unwrap();
    config.save(td.path()).unwrap();
    let group = group_id_for(&config.id);
    let mut auth_state = AuthState::empty_for(group);
    auth_state.create_group(&identity, group).unwrap();
    auth::save(td.path(), &config.id, &auth_state).unwrap();
    let ring = crypto::load_or_create_keyring(td.path(), &config.id).unwrap();
    (
        td,
        config,
        identity,
        auth_state,
        Arc::new(RwLock::new(ring)),
    )
}

#[tokio::test]
async fn invite_handler_appends_op_and_returns_ticket() {
    let (td, config, identity, mut auth_state, key) = bootstrap("invite-1");
    let bob = SigningKey::generate();
    let ticket = handle_invite(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        me_of(&bob),
        AuthRole::Writer,
        ShareRole::Sync,
        0,
        &mut None,
    )
    .await
    .unwrap();
    assert!(!ticket.is_empty(), "ticket must not be empty");

    // Auth log on disk should now contain Create + Add.
    let reloaded = auth::load(td.path(), &config.id).unwrap();
    assert_eq!(reloaded.ops().len(), 2);
    let group = group_id_for(&config.id);
    assert!(reloaded.is_member(group, me_of(&bob)));
}

#[tokio::test]
async fn revoke_handler_rotates_keyring_and_writes_pending() {
    let (td, config, identity, mut auth_state, key) = bootstrap("revoke-1");
    let bob = SigningKey::generate();
    // First add bob.
    handle_invite(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        me_of(&bob),
        AuthRole::Writer,
        ShareRole::Sync,
        0,
        &mut None,
    )
    .await
    .unwrap();

    let mut pending = Vec::new();
    let new_epoch = handle_revoke(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        me_of(&bob),
        0,
    )
    .await
    .unwrap();
    assert_eq!(new_epoch, 2);

    // Pending in-memory queue should have one chunk; on disk too.
    assert_eq!(pending.len(), 1);
    let on_disk = rotation::load_pending(td.path(), &config.id).unwrap();
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].epoch, 2);

    // Keyring on disk must have grown.
    let ring = crypto::load_or_create_keyring(td.path(), &config.id).unwrap();
    assert_eq!(ring.current_epoch(), 2);

    // The in-memory keyring (held via Arc<RwLock<...>>) must have the
    // new epoch too.
    assert_eq!(key.read().await.current_epoch(), 2);
}

const ME: &str = "abcd1234";

fn at() -> DateTime<Utc> {
    "2026-11-26T01:38:00Z".parse().unwrap()
}

#[test]
fn the_lww_winner_keeps_its_clock_so_the_loser_applies_concurrently() {
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let mut base = VectorClock::new();
    base.increment(&a);
    let mut ours = base.clone();
    ours.increment(&b);
    let mut theirs = base.clone();
    theirs.increment(&a);
    let mut local = state(FileMap::new(), FileMap::new());
    local.clock = ours.clone();
    local.timestamp = at() + chrono::TimeDelta::seconds(1);
    let theirs_remote = RemoteVersion {
        clock: theirs.clone(),
        ..remote()
    };
    // We are later: we win and change nothing.
    assert!(matches!(
        judge("s", Some(&local), &theirs_remote),
        Verdict::LocalWins
    ));
    // The other side, earlier, sees our version as concurrent (not
    // dominating), so its apply keeps conflict copies.
    let mut other = state(FileMap::new(), FileMap::new());
    other.clock = theirs;
    let ours_remote = RemoteVersion {
        clock: ours,
        timestamp: local.timestamp,
        ..remote()
    };
    assert!(matches!(
        judge("s", Some(&other), &ours_remote),
        Verdict::Fetch { concurrent: true }
    ));
}

#[test]
fn conflict_copy_names() {
    let free = |_: &Path| false;
    let name = |p: &str| conflict_copy_name(Path::new(p), ME, at(), free);
    let tag = "(conflict from abcd1234 2026-11-26 013800 UTC)";
    assert_eq!(name("notes.txt"), PathBuf::from(format!("notes {tag}.txt")));
    assert_eq!(name("Makefile"), PathBuf::from(format!("Makefile {tag}")));
    assert_eq!(name(".bashrc"), PathBuf::from(format!(".bashrc {tag}")));
    assert_eq!(
        name("dir/archive.tar.gz"),
        PathBuf::from(format!("dir/archive.tar {tag}.gz"))
    );
    // Taken names get a counter before the extension.
    let first = PathBuf::from(format!("notes {tag}.txt"));
    let second = PathBuf::from(format!("notes {tag}-2.txt"));
    let taken = |p: &Path| p == first.as_path() || p == second.as_path();
    assert_eq!(
        conflict_copy_name(Path::new("notes.txt"), ME, at(), taken),
        PathBuf::from(format!("notes {tag}-3.txt"))
    );
    // Every generated name is a valid manifest path.
    for p in [
        "notes.txt",
        "Makefile",
        ".bashrc",
        "dir/archive.tar.gz",
        "a/b/.env",
    ] {
        let copy = name(p);
        let s = copy.to_str().unwrap();
        assert_eq!(transfer::manifest_path_to_rel(s).unwrap(), copy, "{s}");
    }
}

fn h(b: &[u8]) -> [u8; 32] {
    *blake3::hash(b).as_bytes()
}

fn files(entries: &[(&str, &[u8])]) -> FileMap {
    entries
        .iter()
        .map(|(p, b)| (PathBuf::from(p), h(b)))
        .collect()
}

fn remote() -> RemoteVersion {
    let mut clock = VectorClock::new();
    clock.increment(&"ee".repeat(32));
    RemoteVersion {
        manifest: "aa".repeat(32),
        provider: "ee".repeat(32),
        version_hash: "bb".repeat(32),
        clock,
        timestamp: at(),
    }
}

fn state(manifest: FileMap, base: FileMap) -> ShareState {
    ShareState {
        version_hash: "cc".repeat(32),
        manifest_hash: "dd".repeat(32),
        epoch: 1,
        clock: VectorClock::new(),
        timestamp: at(),
        manifest,
        base,
    }
}

fn write(root: &Path, rel: &str, b: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b).unwrap();
}

fn copies(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_name().to_string_lossy().contains("(conflict from "))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn fast_forward_keeps_unannounced_edits_as_conflict_copies() {
    let td = TmpDir::new("ff");
    let root = td.path();
    // We last had a=v1, b=v1, c=v1; a and c were edited since,
    // without being announced.
    write(root, "a.txt", b"local edit");
    write(root, "b.txt", b"v1");
    write(root, "c.txt", b"local edit of c");
    let current = state(
        files(&[("a.txt", b"v1"), ("b.txt", b"v1"), ("c.txt", b"v1")]),
        FileMap::new(),
    );
    // Their newer version changes a and drops b and c.
    let staged = transfer::staged_for_test(root, &[("a.txt", b"theirs")]);
    let mut cache = BlobCache::default();
    let (next, _, kept) = commit_remote(
        root,
        staged,
        &remote(),
        Some(&current),
        &mut cache,
        false,
        ME,
    )
    .unwrap();
    assert!(kept);
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"theirs");
    assert!(!root.join("b.txt").exists(), "unchanged orphan is removed");
    assert!(!root.join("c.txt").exists());
    let c = copies(root);
    assert_eq!(c.len(), 2, "{c:?}");
    assert!(c
        .iter()
        .any(|(n, b)| n.starts_with("a ") && b == b"local edit"));
    assert!(c
        .iter()
        .any(|(n, b)| n.starts_with("c ") && b == b"local edit of c"));
    assert_eq!(next.manifest, files(&[("a.txt", b"theirs")]));
    assert_eq!(next.base, next.manifest);
}

#[test]
fn fast_forward_overwrites_files_we_did_not_change() {
    let td = TmpDir::new("ff-clean");
    let root = td.path();
    write(root, "a.txt", b"v1");
    let current = state(files(&[("a.txt", b"v1")]), FileMap::new());
    let staged = transfer::staged_for_test(root, &[("a.txt", b"v2")]);
    let (_, _, kept) = commit_remote(
        root,
        staged,
        &remote(),
        Some(&current),
        &mut BlobCache::default(),
        false,
        ME,
    )
    .unwrap();
    assert!(!kept);
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"v2");
    assert!(copies(root).is_empty());
}

/// Run `commit_remote` as a fast-forward of `staged` over `current`.
fn fast_forward(
    root: &Path,
    staged: transfer::StagedVersion,
    current: &ShareState,
) -> (ShareState, bool) {
    let (next, _, kept) = commit_remote(
        root,
        staged,
        &remote(),
        Some(current),
        &mut BlobCache::default(),
        false,
        ME,
    )
    .unwrap();
    (next, kept)
}

/// Entries of `root` whose name marks a conflict copy.
fn copy_names(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("(conflict from "))
        .collect();
    out.sort();
    out
}

#[test]
fn a_file_that_became_a_folder_is_replaced() {
    let td = TmpDir::new("file-to-folder");
    let root = td.path();
    write(root, "notes", b"v1");
    write(root, "keep.txt", b"v1");
    let current = state(
        files(&[("notes", b"v1"), ("keep.txt", b"v1")]),
        FileMap::new(),
    );
    let staged = transfer::staged_for_test(
        root,
        &[
            ("notes/a.txt", b"a"),
            ("notes/sub/b.txt", b"b"),
            ("keep.txt", b"v1"),
        ],
    );
    let (next, kept) = fast_forward(root, staged, &current);
    assert!(!kept);
    assert_eq!(std::fs::read(root.join("notes/a.txt")).unwrap(), b"a");
    assert_eq!(std::fs::read(root.join("notes/sub/b.txt")).unwrap(), b"b");
    assert!(copy_names(root).is_empty(), "{:?}", copy_names(root));
    assert_eq!(next.manifest.len(), 3);
}

#[test]
fn a_changed_file_that_became_a_folder_is_kept_as_a_copy() {
    let td = TmpDir::new("file-to-folder-edit");
    let root = td.path();
    write(root, "notes", b"edited here, not announced");
    let current = state(files(&[("notes", b"v1")]), FileMap::new());
    let staged = transfer::staged_for_test(root, &[("notes/a.txt", b"a")]);
    let (_, kept) = fast_forward(root, staged, &current);
    assert!(kept);
    assert_eq!(std::fs::read(root.join("notes/a.txt")).unwrap(), b"a");
    let c = copies(root);
    assert_eq!(c.len(), 1, "{c:?}");
    assert!(c[0].0.starts_with("notes (conflict from ") && c[0].1 == b"edited here, not announced");
}

#[test]
fn a_folder_that_became_a_file_is_replaced() {
    let td = TmpDir::new("folder-to-file");
    let root = td.path();
    write(root, "notes/a.txt", b"a");
    write(root, "notes/sub/b.txt", b"b");
    let current = state(
        files(&[("notes/a.txt", b"a"), ("notes/sub/b.txt", b"b")]),
        FileMap::new(),
    );
    let staged = transfer::staged_for_test(root, &[("notes", b"now a file")]);
    let (next, kept) = fast_forward(root, staged, &current);
    assert!(!kept);
    assert_eq!(std::fs::read(root.join("notes")).unwrap(), b"now a file");
    assert!(copy_names(root).is_empty(), "{:?}", copy_names(root));
    assert_eq!(next.manifest, files(&[("notes", b"now a file")]));
}

#[test]
fn what_was_ours_in_a_folder_that_became_a_file_is_kept() {
    let td = TmpDir::new("folder-to-file-keep");
    let root = td.path();
    write(root, "notes/a.txt", b"a");
    write(root, "notes/edited.txt", b"edited here");
    write(root, "notes/never-recorded.txt", b"mine");
    let current = state(
        files(&[("notes/a.txt", b"a"), ("notes/edited.txt", b"v1")]),
        FileMap::new(),
    );
    let staged = transfer::staged_for_test(root, &[("notes", b"now a file")]);
    let (_, kept) = fast_forward(root, staged, &current);
    assert!(kept);
    assert_eq!(std::fs::read(root.join("notes")).unwrap(), b"now a file");
    // The folder itself is the conflict copy, holding only what was ours.
    let names = copy_names(root);
    assert_eq!(names.len(), 1, "{names:?}");
    let copy = root.join(&names[0]);
    assert!(copy.is_dir() && names[0].starts_with("notes (conflict from "));
    assert!(!copy.join("a.txt").exists(), "an unchanged file goes");
    assert_eq!(
        std::fs::read(copy.join("edited.txt")).unwrap(),
        b"edited here"
    );
    assert_eq!(
        std::fs::read(copy.join("never-recorded.txt")).unwrap(),
        b"mine"
    );
}

#[test]
fn a_reset_starts_a_new_clock_for_the_same_files() {
    let me = "cc".repeat(32);
    let mut s = state(files(&[("a.txt", b"v1")]), FileMap::new());
    s.clock.increment(&"aa".repeat(32));
    s.clock.increment(&"bb".repeat(32));
    let before = (s.version_hash.clone(), s.timestamp, s.manifest.clone());
    // Generation 0 is where every clock starts: nothing to do.
    assert!(!enter_generation(&mut s, 0, &me));
    assert_eq!(s.clock.0.len(), 2);

    assert!(enter_generation(&mut s, 2, &me));
    assert_eq!(s.clock.generation(), 2);
    // The generation and this node's one edit; the old counts are gone.
    assert_eq!(s.clock.0.len(), 2);
    assert_eq!(s.clock.0.get(&me), Some(&1));
    // The files and when they were made are what they were.
    assert_eq!(
        (s.version_hash.clone(), s.timestamp, s.manifest.clone()),
        before
    );
    // Already there, or past it: left alone.
    assert!(!enter_generation(&mut s, 2, &me));
    assert!(!enter_generation(&mut s, 1, &me));
    assert_eq!(s.clock.generation(), 2);
}

#[test]
fn members_with_the_same_files_merge_their_clocks_without_a_fetch() {
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let mut ours = state(files(&[("a.txt", b"v1")]), FileMap::new());
    ours.clock = VectorClock::in_generation(1);
    ours.clock.increment(&a);
    // After a reset the other member has the same files and a clock
    // with only itself in it.
    let mut theirs = remote();
    theirs.version_hash = ours.version_hash.clone();
    theirs.clock = VectorClock::in_generation(1);
    theirs.clock.increment(&b);
    assert_eq!(ours.clock.compare(&theirs.clock), ClockOrdering::Concurrent);

    assert!(merge_same_files(&mut ours, &theirs));
    assert_eq!(
        ours.clock.compare(&theirs.clock),
        ClockOrdering::SelfDominates
    );
    assert_eq!(ours.clock.generation(), 1);
    assert_eq!(ours.base, ours.manifest);
    // The same announce again has nothing more to give.
    assert!(!merge_same_files(&mut ours, &theirs));

    // Different files are not merged: the usual rules decide.
    let mut other = remote();
    other.clock = VectorClock::in_generation(1);
    other.clock.increment(&b);
    other.clock.increment(&b);
    assert_ne!(other.version_hash, ours.version_hash);
    let clock_before = ours.clock.clone();
    assert!(!merge_same_files(&mut ours, &other));
    assert_eq!(ours.clock, clock_before);
}

#[test]
fn concurrent_apply_measures_against_the_shared_base() {
    let td = TmpDir::new("concurrent");
    let root = td.path();
    // Both sides had a=v0, b=v0, gone=v0. We changed a and added
    // new; they changed b, and removed gone. Their version won.
    write(root, "a.txt", b"ours");
    write(root, "b.txt", b"v0");
    write(root, "gone.txt", b"v0");
    write(root, "new.txt", b"added by us");
    let base = files(&[("a.txt", b"v0"), ("b.txt", b"v0"), ("gone.txt", b"v0")]);
    let current = state(
        files(&[
            ("a.txt", b"ours"),
            ("b.txt", b"v0"),
            ("gone.txt", b"v0"),
            ("new.txt", b"added by us"),
        ]),
        base,
    );
    let staged = transfer::staged_for_test(root, &[("a.txt", b"v0"), ("b.txt", b"theirs")]);
    let (_, _, kept) = commit_remote(
        root,
        staged,
        &remote(),
        Some(&current),
        &mut BlobCache::default(),
        true,
        ME,
    )
    .unwrap();
    assert!(kept);
    // Our edit to a survives as a copy; theirs keeps the name.
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"v0");
    let c = copies(root);
    assert_eq!(c.len(), 1, "{c:?}");
    assert!(c[0].0.starts_with("a (conflict from abcd1234 ") && c[0].1 == b"ours");
    // Only they changed b: no copy, their content.
    assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"theirs");
    // Unchanged since the base and dropped by them: removed.
    assert!(!root.join("gone.txt").exists());
    // Added by us, unknown to them: kept under its own name.
    assert_eq!(std::fs::read(root.join("new.txt")).unwrap(), b"added by us");
}

#[tokio::test]
async fn rotate_key_handler_appends_epoch_and_sends_it_to_the_members() {
    let (td, config, identity, mut auth_state, key) = bootstrap("rotate-1");
    let bob = SigningKey::generate();
    handle_invite(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        me_of(&bob),
        AuthRole::Reader,
        ShareRole::Sync,
        0,
        &mut None,
    )
    .await
    .unwrap();
    assert_eq!(key.read().await.current_epoch(), 1);
    let mut pending = Vec::new();
    let new_epoch = handle_rotate_key(
        &ctx(&config, td.path(), &identity, &key),
        &auth_state,
        &mut pending,
        0,
    )
    .await
    .unwrap();
    assert_eq!(new_epoch, 2);
    assert_eq!(key.read().await.current_epoch(), 2);
    // Bob gets the new key; it is queued on disk and in memory.
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].epoch, 2);
    let group = group_id_for(&config.id);
    match rotation::verify_and_decrypt(&pending[0], &auth_state, group, &bob) {
        VerifyOutcome::OkForUs(k) => {
            assert_eq!(&k, key.read().await.key_for_epoch(2).unwrap())
        }
        other => panic!("expected OkForUs, got {other:?}"),
    }
    assert_eq!(
        rotation::load_pending(td.path(), &config.id).unwrap().len(),
        1
    );
    // A rotation is not a removal.
    assert_eq!(auth_state.required_epoch(), 1);
}

#[tokio::test]
async fn only_owners_rotate() {
    let (td, config, identity, mut auth_state, key) = bootstrap("rotate-owner");
    let bob = SigningKey::generate();
    let group = group_id_for(&config.id);
    auth_state
        .add_member(&identity, group, me_of(&bob), AuthRole::Writer)
        .unwrap();
    let err = handle_rotate_key(
        &ctx(&config, td.path(), &bob, &key),
        &auth_state,
        &mut Vec::new(),
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("Owner"), "{err}");
    assert_eq!(key.read().await.current_epoch(), 1);
}

/// An Owner that knows of a removal but hasn't got its rotated key
/// must not revoke, rotate or invite: a revocation would mint a second
/// epoch-2 key, and nothing may be authored without its rotation.
#[tokio::test]
async fn an_owner_behind_on_keys_refuses_to_mint_or_invite() {
    let (td, config, identity, mut auth_state, key) = bootstrap("behind");
    let group = group_id_for(&config.id);
    let (bob, carol, dave) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    for m in [&bob, &carol] {
        auth_state
            .add_member(&identity, group, me_of(m), AuthRole::Writer)
            .unwrap();
    }
    // Another Owner's removal arrived; its key (epoch 2) didn't.
    auth_state
        .remove_member(&identity, group, me_of(&bob))
        .unwrap();
    assert_eq!(auth_state.required_epoch(), 2);
    let ops_before = auth_state.ops().len();

    let err = handle_revoke(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut Vec::new(),
        me_of(&carol),
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("fork"), "{err}");
    assert_eq!(
        auth_state.ops().len(),
        ops_before,
        "no Remove without a rotation"
    );
    assert!(auth_state.is_member(group, me_of(&carol)));
    assert_eq!(key.read().await.current_epoch(), 1);

    let err = handle_invite(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        me_of(&dave),
        AuthRole::Writer,
        ShareRole::Sync,
        0,
        &mut None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("epoch 2"), "{err}");
    assert!(!auth_state.is_member(group, me_of(&dave)));

    // A rotation to epoch 2 is allowed: it is what heals a fork, and
    // here it gives this node the epoch the removal requires.
    let epoch = handle_rotate_key(
        &ctx(&config, td.path(), &identity, &key),
        &auth_state,
        &mut Vec::new(),
        0,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 2);
    // A fork floor of 4 still refuses a revocation from epoch 2.
    assert!(handle_revoke(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut Vec::new(),
        me_of(&carol),
        4,
    )
    .await
    .is_err());
}

fn add(state: &mut AuthState, owner: &SigningKey, group: MemberId, m: &SigningKey, r: AuthRole) {
    state.add_member(owner, group, me_of(m), r).unwrap();
}

/// A Reader leaves: the Owner mints epoch 2 for the remaining members
/// (not the leaver), and then has nothing left to do. Two more leaves
/// before a rotation need two more epochs.
#[tokio::test]
async fn an_owner_rotates_once_a_member_leaves() {
    let (td, config, identity, mut auth_state, key) = bootstrap("leave-rotate");
    let group = group_id_for(&config.id);
    let (writer, reader) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
    auth_state.leave(&reader, group).unwrap();
    assert_eq!(auth_state.required_epoch(), 2);
    let me = me_of(&identity);
    assert_eq!(
        auto_rotation(&auth_state, group, me, 1, false, Duration::ZERO),
        AutoRotate::Now
    );

    let mut pending = Vec::new();
    let epoch = auto_rotate(
        &ctx(&config, td.path(), &identity, &key),
        &auth_state,
        &mut pending,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 2);
    assert_eq!(key.read().await.current_epoch(), 2);
    assert_eq!(pending.len(), 1);
    match rotation::verify_and_decrypt(&pending[0], &auth_state, group, &writer) {
        VerifyOutcome::OkForUs(k) => {
            assert_eq!(&k, key.read().await.key_for_epoch(2).unwrap())
        }
        other => panic!("expected OkForUs, got {other:?}"),
    }
    assert!(matches!(
        rotation::verify_and_decrypt(&pending[0], &auth_state, group, &reader),
        VerifyOutcome::NotForUs
    ));
    assert_eq!(
        auto_rotation(&auth_state, group, me, 2, false, Duration::ZERO),
        AutoRotate::Nothing
    );

    let (r2, r3) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
    add(&mut auth_state, &identity, group, &r3, AuthRole::Reader);
    auth_state.leave(&r2, group).unwrap();
    auth_state.leave(&r3, group).unwrap();
    assert_eq!(
        auto_rotation(&auth_state, group, me, 2, false, Duration::ZERO),
        AutoRotate::Now
    );
    let epoch = auto_rotate(
        &ctx(&config, td.path(), &identity, &key),
        &auth_state,
        &mut pending,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 4);
    assert_eq!(pending.len(), 3);
    assert_eq!(
        rotation::load_pending(td.path(), &config.id).unwrap().len(),
        3
    );
}

#[test]
fn a_non_owner_never_rotates_for_a_leave() {
    let (_td, config, identity, mut auth_state, _key) = bootstrap("leave-writer");
    let group = group_id_for(&config.id);
    let (writer, reader) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
    auth_state.leave(&reader, group).unwrap();
    for age in [Duration::ZERO, LEAVE_ROTATE_GRACE * 10] {
        for m in [&writer, &reader] {
            assert_eq!(
                auto_rotation(&auth_state, group, me_of(m), 1, false, age),
                AutoRotate::Nothing
            );
        }
    }
}

/// Two Owners: the one with the lower id rotates at once, the other
/// only after the grace period. Neither mints while a rotation for a
/// later epoch is buffered (the missing one is on its way).
#[test]
fn the_lowest_owner_rotates_first_and_the_others_wait() {
    let (_td, config, identity, mut auth_state, _key) = bootstrap("leave-order");
    let group = group_id_for(&config.id);
    let (owner2, reader) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
    add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
    auth_state.leave(&reader, group).unwrap();
    let (low, high) = {
        let (a, b) = (me_of(&identity), me_of(&owner2));
        (a.min(b), a.max(b))
    };
    let decide = |m, buffered, age| auto_rotation(&auth_state, group, m, 1, buffered, age);
    assert_eq!(decide(low, false, Duration::ZERO), AutoRotate::Now);
    assert_eq!(decide(high, false, Duration::ZERO), AutoRotate::Wait);
    assert_eq!(
        decide(high, false, LEAVE_ROTATE_GRACE - Duration::from_secs(1)),
        AutoRotate::Wait
    );
    assert_eq!(decide(high, false, LEAVE_ROTATE_GRACE), AutoRotate::Now);
    assert_eq!(decide(low, true, Duration::ZERO), AutoRotate::Wait);
    assert_eq!(decide(high, true, LEAVE_ROTATE_GRACE * 2), AutoRotate::Wait);

    // The designated rotator itself leaves: the other Owner is now
    // the lowest, and rotates at once.
    let leaver = if low == me_of(&identity) {
        &identity
    } else {
        &owner2
    };
    auth_state.leave(leaver, group).unwrap();
    assert_eq!(auth_state.required_epoch(), 3);
    assert_eq!(
        auto_rotation(&auth_state, group, high, 1, false, Duration::ZERO),
        AutoRotate::Now
    );
}

/// A revocation rotates synchronously, so the revoking Owner has no
/// gap left to fill; and a gap from another Owner's revocation is
/// that Owner's to fill (its key comes with the Remove), so nobody
/// auto-rotates for it.
#[tokio::test]
async fn no_auto_rotation_for_a_revocation() {
    let (td, config, identity, mut auth_state, key) = bootstrap("leave-revoke");
    let group = group_id_for(&config.id);
    let (owner2, writer, reader) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
    let me = me_of(&identity);

    let epoch = handle_revoke(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut Vec::new(),
        me_of(&writer),
        0,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 2);
    assert_eq!(
        auto_rotation(&auth_state, group, me, 2, false, LEAVE_ROTATE_GRACE * 2),
        AutoRotate::Nothing
    );

    // The other Owner revokes the reader; its epoch-3 key hasn't
    // arrived here yet.
    auth_state
        .remove_member(&owner2, group, me_of(&reader))
        .unwrap();
    assert_eq!(auth_state.required_epoch(), 3);
    for m in [me, me_of(&owner2)] {
        assert_eq!(
            auto_rotation(&auth_state, group, m, 2, false, LEAVE_ROTATE_GRACE * 2),
            AutoRotate::Nothing
        );
    }
}

#[tokio::test]
async fn revoking_yourself_points_to_share_leave() {
    let (td, config, identity, mut auth_state, key) = bootstrap("revoke-self");
    let group = group_id_for(&config.id);
    let owner2 = SigningKey::generate();
    add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
    let err = handle_revoke(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut Vec::new(),
        me_of(&identity),
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("share-leave"), "{err}");
    assert!(auth_state.is_member(group, me_of(&identity)));
}

/// Leaving keeps only a tombstone: the share's directory and shadow go,
/// its files stay, and the only Owner is refused before anything is
/// written.
#[test]
fn leaving_replaces_the_share_with_a_tombstone() {
    let (td, config, identity, mut auth_state, _key) = bootstrap("leave-tomb");
    let group = group_id_for(&config.id);
    let share_dir = crate::data_dir::shares_dir(td.path()).join(&config.id);
    std::fs::create_dir_all(config.root_path.join(PEERDUP_DIR_NAME)).unwrap();
    std::fs::write(config.root_path.join("notes.txt"), b"mine").unwrap();

    let err = leave_share(td.path(), &config, &identity, &mut auth_state).unwrap_err();
    assert!(format!("{err:#}").contains("only Owner"), "{err:#}");
    assert!(share_dir.exists());
    assert!(!tombstone::exists(td.path(), &config.id));

    let bob = SigningKey::generate();
    add(&mut auth_state, &identity, group, &bob, AuthRole::Writer);
    // Bob's own copy of the log, on Bob's machine.
    let mut bobs = AuthState::empty_for(group);
    for op in auth_state.ops() {
        bobs.apply_remote(op.clone()).unwrap();
    }
    let tomb = leave_share(td.path(), &config, &bob, &mut bobs).unwrap();
    assert_eq!(tomb.member_ids(), vec![me_of(&identity)]);
    assert!(!share_dir.exists(), "config, keys and caches are gone");
    assert!(!config.root_path.join(PEERDUP_DIR_NAME).exists());
    assert_eq!(
        std::fs::read(config.root_path.join("notes.txt")).unwrap(),
        b"mine"
    );
    let (back, ops) = tombstone::load(td.path(), &config.id).unwrap();
    assert_eq!(back.share.topic, config.topic);
    assert!(ops.has_left(group, me_of(&bob)));
    assert!(share::load_all(td.path()).unwrap().is_empty());
    // The leave arrives at the Owner, which then names the share when
    // it refuses or closes Bob's connections.
    let mut owners = auth_state;
    for op in ops.ops() {
        let _ = owners.apply_remote(op.clone()).unwrap();
    }
    assert_eq!(owners.departed(group), vec![me_of(&bob)]);
    assert_eq!(owners.designated_owner(group), Some(me_of(&identity)));
}

/// An auth.log that no longer replays (here the only Owner's
/// self-removal, which an older version accepted) stops only its own
/// share, with one error that names it and says what to do; another
/// share in the same data dir loads as usual.
#[test]
fn a_log_that_no_longer_replays_breaks_only_its_share() {
    use p2panda_auth::group::{GroupAction, GroupMember};
    use p2panda_auth::traits::Operation;
    let (td, config, identity, auth_state, _key) = bootstrap("broken-log");
    let fine = ShareConfig::create("fine".into(), td.path().join("fine"), ShareRole::Sync).unwrap();
    fine.save(td.path()).unwrap();
    let g2 = group_id_for(&fine.id);
    let mut s2 = AuthState::empty_for(g2);
    s2.create_group(&identity, g2).unwrap();
    auth::save(td.path(), &fine.id, &s2).unwrap();

    let group = group_id_for(&config.id);
    let heads = auth_state.ops().iter().map(|o| o.id()).collect();
    let leave = auth::sign_op(
        &identity,
        heads,
        GroupAction::Remove {
            member: GroupMember::Individual(me_of(&identity)),
        },
        group,
    );
    let mut ops = auth_state.ops().to_vec();
    ops.push(leave);
    auth::save_ops_to(&auth::auth_log_path(td.path(), &config.id), &ops).unwrap();

    let Err(err) = load_share_auth(td.path(), &config) else {
        panic!("a log that doesn't replay loaded");
    };
    let err = format!("{err:#}");
    assert!(err.contains(&config.id), "{err}");
    assert!(err.contains("only Owner"), "{err}");
    assert!(err.contains("share-remove"), "{err}");
    assert!(share_problem(td.path(), &config).is_some());
    assert!(share_problem(td.path(), &fine).is_none());
    load_share_auth(td.path(), &fine).unwrap();
}

fn shared_state(epoch: u64) -> ShareState {
    let mut s = state(files(&[("a.txt", b"v1")]), FileMap::new());
    s.clock.increment(&"aa".repeat(32));
    s.epoch = epoch;
    s
}

#[test]
fn republishing_unchanged_content_keeps_the_clock() {
    let current = shared_state(1);
    let later = at() + chrono::TimeDelta::hours(1);
    let next = next_state(
        Some(&current),
        current.version_hash.clone(),
        current.manifest.clone(),
        "ee".repeat(32),
        2,
        &"bb".repeat(32),
        later,
    );
    assert_eq!(next.clock, current.clock, "no clock bump");
    assert_eq!(
        next.timestamp, current.timestamp,
        "same version, same timestamp"
    );
    assert_eq!(next.version_hash, current.version_hash);
    assert_eq!(next.base, current.base);
    assert_eq!(next.epoch, 2);
    assert_eq!(next.manifest_hash, "ee".repeat(32));
    // Peers that have the version compare it Equal: nothing to fetch.
    let as_remote = RemoteVersion {
        manifest: next.manifest_hash.clone(),
        provider: "bb".repeat(32),
        version_hash: next.version_hash.clone(),
        clock: next.clock.clone(),
        timestamp: next.timestamp,
    };
    assert!(matches!(
        judge("s", Some(&current), &as_remote),
        Verdict::Ignore
    ));
}

#[test]
fn a_content_change_is_a_new_version() {
    let current = shared_state(1);
    let me = "bb".repeat(32);
    let later = at() + chrono::TimeDelta::hours(1);
    let next = next_state(
        Some(&current),
        "ff".repeat(32),
        files(&[("a.txt", b"v2")]),
        "ee".repeat(32),
        2,
        &me,
        later,
    );
    assert_eq!(next.clock.0.get(&me), Some(&1));
    assert_eq!(
        current.clock.compare(&next.clock),
        ClockOrdering::OtherDominates
    );
    assert_eq!(next.timestamp, later);
    // First publish ever.
    let first = next_state(
        None,
        "ff".repeat(32),
        FileMap::new(),
        "ee".repeat(32),
        1,
        &me,
        later,
    );
    assert_eq!(first.clock.0.get(&me), Some(&1));
}

fn seen_with(members: &[MemberId], added: i64) -> LastSeen {
    let mut seen = LastSeen::default();
    seen.sync_members(members, added);
    seen
}

/// Two idle Readers go in one batch: one Remove each, then the two
/// epochs those removals need, both minted after both Removes, so no
/// key reaches either removed Reader. Nothing is left for the
/// leave-only auto-rotation to do.
#[tokio::test]
async fn a_batch_removal_rotates_once_for_the_members_that_remain() {
    let (td, config, identity, mut auth_state, key) = bootstrap("idle-batch");
    let group = group_id_for(&config.id);
    let (writer, r1, r2) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
    add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
    let ops_before = auth_state.ops().len();

    let mut pending = Vec::new();
    let epoch = remove_members_live(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &[me_of(&r2), me_of(&r1), me_of(&r1)],
        0,
    )
    .await
    .unwrap();
    assert_eq!(auth_state.ops().len(), ops_before + 2, "one Remove each");
    assert_eq!(auth_state.required_epoch(), 3);
    assert_eq!(epoch, 3);
    assert_eq!(key.read().await.current_epoch(), 3);
    assert_eq!(pending.len(), 2, "one chunk per epoch, nothing else");
    for chunk in &pending {
        match rotation::verify_and_decrypt(chunk, &auth_state, group, &writer) {
            VerifyOutcome::OkForUs(k) => {
                assert_eq!(&k, key.read().await.key_for_epoch(chunk.epoch).unwrap())
            }
            other => panic!("expected OkForUs, got {other:?}"),
        }
        for removed in [&r1, &r2] {
            assert!(matches!(
                rotation::verify_and_decrypt(chunk, &auth_state, group, removed),
                VerifyOutcome::NotForUs
            ));
        }
    }
    assert_eq!(
        rotation::load_pending(td.path(), &config.id).unwrap().len(),
        2
    );
    assert_eq!(
        auto_rotation(
            &auth_state,
            group,
            me_of(&identity),
            3,
            false,
            LEAVE_ROTATE_GRACE * 2
        ),
        AutoRotate::Nothing
    );
    // Owners and this node are never part of a batch.
    let me = me_of(&identity);
    assert!(remove_members(
        td.path(),
        &config.id,
        &identity,
        &mut auth_state,
        &[me],
        3,
        0
    )
    .is_err());
    assert!(remove_members(
        td.path(),
        &config.id,
        &identity,
        &mut auth_state,
        &[me_of(&r1)],
        3,
        0
    )
    .is_err());
    assert!(remove_members(
        td.path(),
        &config.id,
        &writer,
        &mut auth_state,
        &[me_of(&writer)],
        3,
        0
    )
    .is_err());
}

#[test]
fn a_non_designated_owner_waits_for_the_grace() {
    let (_td, config, identity, mut auth_state, _key) = bootstrap("idle-grace");
    let group = group_id_for(&config.id);
    let (owner2, reader) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
    add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
    let (low, high) = {
        let (a, b) = (me_of(&identity), me_of(&owner2));
        (a.min(b), a.max(b))
    };
    let t = settings::PRODUCTION;
    let timeout = 30 * settings::DAY;
    let now = 1_800_000_000i64;
    let all = member_ids(&auth_state, group);
    let mut seen = seen_with(&all, now - 400 * 86_400);
    seen.observe(me_of(&reader), now - timeout as i64 - 3600, now);
    let due = |m, seen: &LastSeen| -> Vec<MemberId> {
        idle_due(&auth_state, group, m, seen, timeout, now, 0, &t)
            .into_iter()
            .map(|d| d.member)
            .collect()
    };
    assert_eq!(due(low, &seen), vec![me_of(&reader)]);
    assert!(due(high, &seen).is_empty(), "within the grace");
    seen = seen_with(&all, now - 400 * 86_400);
    seen.observe(
        me_of(&reader),
        now - (timeout + t.owner_grace) as i64 - 1,
        now,
    );
    assert_eq!(due(high, &seen), vec![me_of(&reader)]);
    // A member never seen counts from when it was added.
    let fresh = seen_with(&all, now - 3600);
    assert!(due(low, &fresh).is_empty());
}

/// While a leave's key (or another Owner's revocation's) hasn't
/// arrived, the idle check holds and a batch is refused before any
/// Remove is signed; minting would fork that epoch.
#[tokio::test]
async fn no_batch_removal_while_a_rotation_is_in_flight() {
    let (td, config, identity, mut auth_state, key) = bootstrap("idle-inflight");
    let group = group_id_for(&config.id);
    let (owner2, writer, r1, r2) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
    add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
    let situation = |current, required| idle::Situation {
        timeout: Some(30 * settings::DAY),
        is_owner: true,
        uptime: Duration::from_secs(3600),
        away: None,
        fresh_view: true,
        current_epoch: current,
        required_epoch: required,
        rotation_buffered: false,
        clock: Estimate::Within {
            offset: 0,
            peers: 2,
        },
    };

    // r1 leaves: epoch 2 is needed and nobody has minted it yet.
    auth_state.leave(&r1, group).unwrap();
    assert_eq!(
        idle::may_enforce(
            &situation(1, auth_state.required_epoch()),
            &settings::PRODUCTION
        ),
        Err(idle::Hold::KeyInFlight)
    );
    let ops = auth_state.ops().len();
    let mut pending = Vec::new();
    assert!(remove_members_live(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &[me_of(&writer)],
        0
    )
    .await
    .is_err());
    assert_eq!(auth_state.ops().len(), ops, "nothing signed");
    assert!(pending.is_empty());
    assert_eq!(key.read().await.current_epoch(), 1);

    // The leave's rotation runs; now a batch may go, and it mints only
    // its own epoch.
    auto_rotate(
        &ctx(&config, td.path(), &identity, &key),
        &auth_state,
        &mut pending,
    )
    .await
    .unwrap();
    assert_eq!(key.read().await.current_epoch(), 2);
    let epoch = remove_members_live(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &[me_of(&writer)],
        0,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 3);

    // Another Owner revokes r2; its key hasn't arrived here.
    auth_state
        .remove_member(&owner2, group, me_of(&r2))
        .unwrap();
    assert_eq!(
        idle::may_enforce(
            &situation(3, auth_state.required_epoch()),
            &settings::PRODUCTION
        ),
        Err(idle::Hold::KeyInFlight)
    );
    assert!(remove_members(
        td.path(),
        &config.id,
        &identity,
        &mut auth_state,
        &[me_of(&owner2)],
        3,
        0
    )
    .is_err());
    // And it isn't a leave, so nobody auto-rotates for it.
    assert_eq!(
        auto_rotation(
            &auth_state,
            group,
            me_of(&identity),
            3,
            false,
            LEAVE_ROTATE_GRACE * 2
        ),
        AutoRotate::Nothing
    );
}

/// share-prune removes only members still idle in this node's view.
#[tokio::test]
async fn prune_refuses_a_member_that_is_not_idle() {
    let (td, config, identity, mut auth_state, key) = bootstrap("idle-prune");
    let group = group_id_for(&config.id);
    let (active, gone) = (SigningKey::generate(), SigningKey::generate());
    add(&mut auth_state, &identity, group, &active, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &gone, AuthRole::Reader);
    let now = Utc::now().timestamp();
    let mut seen = seen_with(&member_ids(&auth_state, group), now - 90 * 86_400);
    seen.observe(me_of(&active), now - 60, now);
    let mut pending = Vec::new();
    let limit = 30 * settings::DAY;
    let err = handle_prune(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &seen,
        limit,
        &[me_of(&active), me_of(&gone)],
        in_step(now),
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("not idle"), "{err}");
    assert!(auth_state.is_member(group, me_of(&gone)), "nothing removed");
    let epoch = handle_prune(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &seen,
        limit,
        &[me_of(&gone)],
        in_step(now),
        0,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 2);
    assert!(!auth_state.is_member(group, me_of(&gone)));
    assert!(auth_state.is_member(group, me_of(&active)));
}

fn in_step(now: i64) -> PruneClock {
    PruneClock {
        estimate: Estimate::Within {
            offset: 0,
            peers: 2,
        },
        ignore: false,
        now,
    }
}

/// An Owner whose clock runs a year fast sees every member as idle by
/// its own clock. The members' presence messages say its clock is
/// wrong, so it removes nobody, by the idle timeout or share-prune
/// (unless told to ignore the clock); with the clock right, only the
/// member that really is idle goes.
#[tokio::test]
async fn a_fast_clock_owner_removes_nobody() {
    let (td, config, identity, mut auth_state, key) = bootstrap("idle-fast-clock");
    let group = group_id_for(&config.id);
    let (writer, r1, r2) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
    add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
    add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
    let me = me_of(&identity);
    let t = settings::PRODUCTION;
    let timeout = 30 * settings::DAY;
    let real = 1_800_000_000i64;
    let fast = real + 365 * 86_400;
    let all = member_ids(&auth_state, group);
    let others: Vec<MemberId> = all.iter().copied().filter(|m| *m != me).collect();

    // Everyone was added long ago; the writer and r1 are online now,
    // r2 was last seen 90 days ago (real time).
    let mut seen = seen_with(&all, real - 400 * 86_400);
    seen.observe(me_of(&writer), real - 60, fast);
    seen.observe(me_of(&r1), real - 60, fast);
    seen.observe(me_of(&r2), real - 90 * 86_400, fast);

    // Their presence messages, signed at the real time, arrive 1000 s
    // into this run (monotonic).
    let mono = Duration::from_secs(1000);
    let mut samples = ClockSamples::default();
    for k in [&writer, &r1] {
        let p = Presence::sign(k, group, real, vec![]);
        p.verify_sender(&auth_state, group).unwrap();
        samples.record(p.sender, p.sent_at, mono);
    }
    // A stranger's presence never gets this far.
    let stranger = Presence::sign(&SigningKey::generate(), group, fast, vec![]);
    assert!(stranger.verify_sender(&auth_state, group).is_err());

    // By its own clock all three members look idle.
    assert_eq!(
        idle_due(&auth_state, group, me, &seen, timeout, fast, 0, &t).len(),
        3
    );

    let estimate = samples.estimate(&others, fast, mono);
    assert_eq!(
        estimate,
        Estimate::Skewed {
            offset: -365 * 86_400,
            peers: 2
        }
    );
    let situation = |clock| idle::Situation {
        timeout: Some(timeout),
        is_owner: true,
        uptime: Duration::from_secs(3600),
        away: None,
        fresh_view: true,
        current_epoch: 1,
        required_epoch: 1,
        rotation_buffered: false,
        clock,
    };
    assert_eq!(
        idle::may_enforce(&situation(estimate), &t),
        Err(idle::Hold::ClockSkewed)
    );
    // With only the writer's sample, three others need two: unchecked.
    let mut one = ClockSamples::default();
    one.record(me_of(&writer), real, mono);
    assert_eq!(
        idle::may_enforce(&situation(one.estimate(&others, fast, mono)), &t),
        Err(idle::Hold::ClockUnchecked)
    );

    // share-prune refuses too, before anything is signed.
    let ops = auth_state.ops().len();
    let mut pending = Vec::new();
    let skewed = PruneClock {
        estimate,
        ignore: false,
        now: fast,
    };
    let err = handle_prune(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &seen,
        timeout,
        &[me_of(&r2)],
        skewed,
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("ahead of") && err.contains("--ignore-clock"),
        "{err}"
    );
    assert_eq!(auth_state.ops().len(), ops, "nothing signed");
    assert!(pending.is_empty());
    // So does a clock it can't check.
    let err = handle_prune(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &seen,
        timeout,
        &[me_of(&r2)],
        PruneClock {
            estimate: Estimate::TooFew { peers: 1, need: 2 },
            ignore: false,
            now: real,
        },
        0,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("can't be checked") && err.contains("--ignore-clock"),
        "{err}"
    );
    assert_eq!(auth_state.ops().len(), ops, "nothing signed");

    // With the clock right, only r2 is due, by both clocks.
    let right = samples.estimate(&others, real, mono);
    assert_eq!(right.offset(), Some(0));
    let enforce = idle::may_enforce(&situation(right), &t).unwrap();
    let due: Vec<MemberId> = idle_due(
        &auth_state,
        group,
        me,
        &seen,
        enforce.timeout,
        real,
        enforce.offset,
        &t,
    )
    .into_iter()
    .map(|d| d.member)
    .collect();
    assert_eq!(due, vec![me_of(&r2)]);

    // share-prune --yes --ignore-clock goes ahead on the local clock.
    let epoch = handle_prune(
        &ctx(&config, td.path(), &identity, &key),
        &mut auth_state,
        &mut pending,
        &seen,
        timeout,
        &[me_of(&r2)],
        PruneClock {
            ignore: true,
            ..skewed
        },
        0,
    )
    .await
    .unwrap();
    assert_eq!(epoch, 2);
    assert!(!auth_state.is_member(group, me_of(&r2)));
    assert!(auth_state.is_member(group, me_of(&r1)));
}

/// Both sides of a concurrent pair run `lww_we_win` with the arguments
/// swapped. Exactly one of them must win, or both would keep their own
/// version (or both fetch the other's) and never converge.
#[test]
fn last_writer_wins_picks_exactly_one_side() {
    use crate::testrand::Rng;
    let base = Utc::now();
    let hashes = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)];
    for seed in 1..=500u64 {
        let mut rng = Rng::new(seed);
        let ta = base + chrono::TimeDelta::seconds(rng.below(3) as i64);
        let tb = base + chrono::TimeDelta::seconds(rng.below(3) as i64);
        let ha = rng.pick(&hashes).clone();
        let hb = rng.pick(&hashes).clone();

        let a_wins = lww_we_win(ta, &ha, tb, &hb);
        let b_wins = lww_we_win(tb, &hb, ta, &ha);
        if ta == tb && ha == hb {
            // The same version on both sides: nobody "wins".
            assert!(!a_wins, "seed {seed}");
            assert!(!b_wins, "seed {seed}");
        } else {
            assert!(a_wins != b_wins, "seed {seed}: a {a_wins}, b {b_wins}");
        }
    }
}

#[test]
fn an_announce_is_decided_from_what_the_share_knows() {
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let none = HashSet::new();
    let mut ours = state(files(&[("a.txt", b"v1")]), FileMap::new());
    ours.clock.increment(&a);
    let decide = |state: Option<&ShareState>, remote: &RemoteVersion| {
        announce_action("s", state, remote, 0, &none, false, None)
    };

    // Nothing here yet: whatever is announced is worth fetching.
    assert_eq!(decide(None, &remote()), AnnounceAction::Fetch);

    // Another clock generation, older or newer, is not compared at all.
    assert_eq!(
        announce_action("s", Some(&ours), &remote(), 1, &none, false, None),
        AnnounceAction::OtherGeneration
    );
    let mut ahead = remote();
    ahead.clock = VectorClock::in_generation(2);
    ahead.clock.increment(&b);
    assert_eq!(decide(Some(&ours), &ahead), AnnounceAction::OtherGeneration);

    // A version refused for its key epoch stays refused when re-announced.
    let refused = HashSet::from([remote().manifest]);
    assert_eq!(
        announce_action("s", Some(&ours), &remote(), 0, &refused, false, None),
        AnnounceAction::Refused
    );

    // Exactly our version: the member has it, and our files become the
    // base once.
    let mut same = remote();
    same.clock = ours.clock.clone();
    same.version_hash = ours.version_hash.clone();
    assert_eq!(
        decide(Some(&ours), &same),
        AnnounceAction::Confirms { new_base: true }
    );
    let mut settled = ours.clone();
    settled.base = settled.manifest.clone();
    assert_eq!(
        decide(Some(&settled), &same),
        AnnounceAction::Confirms { new_base: false }
    );

    // Our files under a clock ours doesn't cover: nothing to fetch.
    let mut after_reset = remote();
    after_reset.version_hash = ours.version_hash.clone();
    assert_eq!(
        ours.clock.compare(&after_reset.clock),
        ClockOrdering::Concurrent
    );
    assert_eq!(decide(Some(&ours), &after_reset), AnnounceAction::SameFiles);

    // Older than ours: nothing to do.
    let mut older = remote();
    older.clock = VectorClock::new();
    assert_eq!(decide(Some(&ours), &older), AnnounceAction::Keep);

    // Concurrent with other files: last writer wins. On equal times the
    // larger version hash wins, and ours ("cc…") is larger than "bb…".
    let concurrent = remote();
    assert_eq!(decide(Some(&ours), &concurrent), AnnounceAction::Keep);
    let mut later = remote();
    later.timestamp = at() + chrono::TimeDelta::seconds(1);
    assert_eq!(decide(Some(&ours), &later), AnnounceAction::Fetch);

    // Newer than ours: fetch it, or, while a fetch runs, let it wait.
    let mut newer = remote();
    newer.clock = ours.clock.clone();
    newer.clock.increment(&b);
    assert_eq!(decide(Some(&ours), &newer), AnnounceAction::Fetch);
    assert_eq!(
        announce_action("s", Some(&ours), &newer, 0, &none, true, None),
        AnnounceAction::Queue
    );
    // What waits is replaced by anything that isn't older than it.
    let mut newest = newer.clone();
    newest.clock.increment(&b);
    assert_eq!(
        announce_action("s", Some(&ours), &newest, 0, &none, true, Some(&newer)),
        AnnounceAction::Queue
    );
    assert_eq!(
        announce_action("s", Some(&ours), &newer, 0, &none, true, Some(&newest)),
        AnnounceAction::Superseded
    );
    assert_eq!(
        announce_action("s", Some(&ours), &newer, 0, &none, true, Some(&newer)),
        AnnounceAction::Queue
    );
}

#[test]
fn what_waited_behind_a_fetch_is_fetched_only_if_still_wanted() {
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let none = HashSet::new();
    let mut ours = state(files(&[("a.txt", b"v1")]), FileMap::new());
    ours.clock.increment(&a);
    let mut newer = remote();
    newer.clock = ours.clock.clone();
    newer.clock.increment(&b);

    assert!(fetch_waiting("s", Some(&ours), &newer, 0, &none));
    // The share's clocks were reset while it waited.
    assert!(!fetch_waiting("s", Some(&ours), &newer, 1, &none));
    // It was refused for its key epoch meanwhile.
    let refused = HashSet::from([newer.manifest.clone()]);
    assert!(!fetch_waiting("s", Some(&ours), &newer, 0, &refused));
    // The fetch that just ended brought the same version.
    let mut caught_up = ours.clone();
    caught_up.clock = newer.clock.clone();
    assert!(!fetch_waiting("s", Some(&caught_up), &newer, 0, &none));
}

#[test]
fn the_memo_of_refused_versions_is_bounded() {
    let mut memo = HashSet::new();
    for i in 0..REFUSED_MEMO_CAP {
        remember_refused(&mut memo, &format!("manifest {i}"));
    }
    assert_eq!(memo.len(), REFUSED_MEMO_CAP);
    // Full: it starts over with the newest.
    remember_refused(&mut memo, "one more");
    assert_eq!(memo.len(), 1);
    assert!(memo.contains("one more"));
    remember_refused(&mut memo, "one more");
    assert_eq!(memo.len(), 1);
}

#[test]
fn a_share_says_in_a_word_what_it_is_doing() {
    use SyncState::*;
    // (paused, fetching, publish waits, key ok, key gap)
    assert_eq!(sync_state(false, false, false, true, false), Synced);
    // Files are moving: syncing, whatever else is true.
    assert_eq!(sync_state(false, true, false, true, false), Syncing);
    assert_eq!(sync_state(false, true, true, false, true), Syncing);
    // A local change is about to go out.
    assert_eq!(sync_state(false, false, true, true, false), Syncing);
    // It can't: the key that follows a removal isn't here.
    assert_eq!(sync_state(false, false, true, false, false), WaitingForKey);
    // A member left and nobody has made the next key yet.
    assert_eq!(sync_state(false, false, false, true, true), WaitingForKey);
    // Behind on keys with nothing of our own to publish is not a wait.
    assert_eq!(sync_state(false, false, false, false, false), Synced);

    // Paused: nothing else is happening, whatever was before.
    assert_eq!(sync_state(true, false, false, true, false), Paused);
    assert_eq!(sync_state(true, true, true, false, true), Paused);

    assert_eq!(Paused.as_str(), "paused");
    assert_eq!(Synced.as_str(), "synced");
    assert_eq!(Syncing.as_str(), "syncing");
    assert_eq!(WaitingForKey.as_str(), "waiting for a key");
}

#[test]
fn the_others_online_are_members_with_a_connection_who_are_not_us() {
    let (me, b, c, stranger) = (
        MemberId([1; 32]),
        MemberId([2; 32]),
        MemberId([3; 32]),
        MemberId([9; 32]),
    );
    assert_eq!(others_online(&[me], &[], me), (0, 0));
    assert_eq!(others_online(&[me, b, c], &[], me), (2, 0));
    assert_eq!(others_online(&[me, b, c], &[c], me), (2, 1));
    // A connection through another share's gate, or our own, isn't a
    // member of this share being online.
    assert_eq!(
        others_online(&[me, b, c], &[stranger, me, b, c], me),
        (2, 2)
    );
}

#[test]
fn watchers_hear_who_joined_and_who_went() {
    let (a, b, c) = (MemberId([1; 32]), MemberId([2; 32]), MemberId([3; 32]));
    assert!(member_changes(&[a, b], &[a, b]).is_empty());
    assert_eq!(member_changes(&[a], &[a, b]), [(b, true)]);
    assert_eq!(member_changes(&[a, b], &[a]), [(b, false)]);
    // Both at once, in the order of the keys.
    assert_eq!(member_changes(&[a, b], &[a, c]), [(b, false), (c, true)]);
    assert_eq!(member_changes(&[], &[b, a]), [(a, true), (b, true)]);
}

#[test]
fn a_conflict_copy_is_known_by_the_name_it_was_given() {
    // What `conflict_copy_name` writes is what `is_conflict_copy` reads.
    for rel in ["notes.txt", "a/b/notes.txt", ".bashrc", "no-extension"] {
        let copy = conflict_copy_name(Path::new(rel), "abababab", at(), |_| false);
        assert!(is_conflict_copy(&copy), "{copy:?}");
        assert!(!is_conflict_copy(Path::new(rel)), "{rel}");
    }
    // A folder with such a name doesn't make its files conflict copies.
    assert!(!is_conflict_copy(Path::new(
        "old (conflict from abababab 2026-01-01 000000 UTC)/notes.txt"
    )));

    let mut v1 = files(&[("a.txt", b"1"), ("b.txt", b"2")]);
    assert!(conflict_copies(&v1).is_empty());
    let copy = conflict_copy_name(Path::new("a.txt"), "abababab", at(), |_| false);
    v1.insert(copy.clone(), *blake3::hash(b"ours").as_bytes());
    assert_eq!(conflict_copies(&v1), BTreeSet::from([copy.clone()]));

    // A share that starts with a conflict copy has nothing to say about
    // it; one that appears later is new.
    let mut ours = state(v1.clone(), FileMap::new());
    let told = Told::starting(Vec::new(), 0, Some(&ours));
    assert_eq!(told.version.as_deref(), Some(ours.version_hash.as_str()));
    assert!(told.state.is_none());
    let second = conflict_copy_name(Path::new("b.txt"), "abababab", at(), |_| false);
    ours.manifest
        .insert(second.clone(), *blake3::hash(b"ours too").as_bytes());
    let now = conflict_copies(&ours.manifest);
    let new: Vec<&PathBuf> = now.difference(&told.conflicts).collect();
    assert_eq!(new, [&second]);
}
