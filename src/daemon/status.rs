// SPDX-License-Identifier: MIT
//! What a person is told about a share (`rust-peerdup status`, D-Bus
//! `Status`): its state in a word, how many of the other members are
//! online, and when its files last changed.

use super::*;

/// The state of a running share, as shown to a person. The strings are
/// part of the D-Bus interface (decided Dec 15, 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    /// Nothing is being fetched and nothing waits to be published.
    Synced,
    /// A version is being fetched, or a local change is about to be
    /// published.
    Syncing,
    /// A member was removed and the key that follows hasn't arrived (or
    /// been made) yet: local changes wait for it.
    WaitingForKey,
    /// Paused by its owner on this machine (`pause.rs`): no files are
    /// sent, fetched or served until it is resumed.
    Paused,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncState::Synced => "synced",
            SyncState::Syncing => "syncing",
            SyncState::WaitingForKey => "waiting for a key",
            SyncState::Paused => "paused",
        }
    }
}

/// The state of a share that isn't running, with the reason beside it.
pub const PROBLEM: &str = "problem";

/// One share's status, from its loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareStatus {
    pub state: SyncState,
    /// The share's other members, and how many of them have a connection
    /// open to this node now.
    pub others: u32,
    pub online: u32,
    /// When the version this node has was made (Unix seconds); `None`
    /// before there is one.
    pub changed_at: Option<i64>,
}

/// D-Bus `Status`, one per share: id, name, folder, state, the reason for
/// a `problem` (else empty), other members, how many are online, and when
/// the files last changed (Unix seconds; 0: never).
pub type StatusRow = (String, String, String, String, String, u32, u32, i64);

/// A running share's state in a word. Paused comes first: nothing else
/// is happening then. Fetching shows as syncing whatever else is true,
/// since files are moving. Otherwise a share whose local changes can't be
/// published for want of a key says so; one that is only about to publish
/// is syncing.
pub(super) fn sync_state(
    paused: bool,
    fetching: bool,
    publish_waits: bool,
    key_ok: bool,
    key_gap: bool,
) -> SyncState {
    if paused {
        SyncState::Paused
    } else if fetching {
        SyncState::Syncing
    } else if key_gap || (publish_waits && !key_ok) {
        SyncState::WaitingForKey
    } else if publish_waits {
        SyncState::Syncing
    } else {
        SyncState::Synced
    }
}

/// How many of `members` are other nodes, and how many of those are among
/// `connected`.
pub(super) fn others_online(
    members: &[MemberId],
    connected: &[MemberId],
    me: MemberId,
) -> (u32, u32) {
    let others = members.iter().filter(|m| **m != me);
    let online = others.clone().filter(|m| connected.contains(*m)).count();
    (others.count() as u32, online as u32)
}

/// Something a person watching a share would want to hear about: the
/// D-Bus signals `ShareStateChanged`, `MemberChanged` and `Conflict`, and
/// `rust-peerdup watch`. `id` and `name` say which share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareEvent {
    /// The share's state in a word changed. Also sent when it starts.
    State {
        id: String,
        name: String,
        state: SyncState,
    },
    /// `member` (its key in hex) joined the share, or is no longer in it.
    Member {
        id: String,
        name: String,
        member: String,
        joined: bool,
    },
    /// A conflict copy appeared in the share: two sides changed the same
    /// file, and this is the side that lost the name. `path` is relative
    /// to the share's folder.
    Conflict {
        id: String,
        name: String,
        path: String,
    },
}

/// Where share loops put events. Nobody may be listening (no session
/// bus): sending is never an error worth acting on, and a slow listener
/// loses the oldest events, not the daemon its memory.
pub type Events = tokio::sync::broadcast::Sender<ShareEvent>;

/// How many events a listener may fall behind before it loses some.
pub const EVENTS_KEPT: usize = 256;

/// The part of a conflict copy's name that says it is one
/// (`conflict_copy_name` writes it).
pub(super) const CONFLICT_MARK: &str = " (conflict from ";

pub(super) fn is_conflict_copy(rel: &Path) -> bool {
    rel.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.contains(CONFLICT_MARK))
}

/// The conflict copies among a version's files.
pub(super) fn conflict_copies(files: &FileMap) -> BTreeSet<PathBuf> {
    files
        .keys()
        .filter(|p| is_conflict_copy(p))
        .cloned()
        .collect()
}

/// Who joined (`true`) and who went (`false`) between two member lists,
/// in the order of their keys.
pub(super) fn member_changes(before: &[MemberId], after: &[MemberId]) -> Vec<(MemberId, bool)> {
    let mut out: Vec<(MemberId, bool)> = before
        .iter()
        .filter(|m| !after.contains(m))
        .map(|m| (*m, false))
        .chain(
            after
                .iter()
                .filter(|m| !before.contains(m))
                .map(|m| (*m, true)),
        )
        .collect();
    out.sort();
    out
}

/// What a share's loop has already told its watchers, so that it only
/// speaks of what changed.
pub(super) struct Told {
    pub(super) state: Option<SyncState>,
    /// The members, and the length of the membership log they were read
    /// at (reading them again is only worth it when that grows).
    pub(super) members: Vec<MemberId>,
    pub(super) auth_ops: usize,
    /// The conflict copies in the version with this hash.
    pub(super) version: Option<String>,
    pub(super) conflicts: BTreeSet<PathBuf>,
}

impl Told {
    /// A share that is starting has told nothing of its state, and has
    /// nothing to say about the members and conflict copies it already
    /// had.
    pub(super) fn starting(
        members: Vec<MemberId>,
        auth_ops: usize,
        state: Option<&ShareState>,
    ) -> Self {
        Told {
            state: None,
            members,
            auth_ops,
            version: state.map(|s| s.version_hash.clone()),
            conflicts: state
                .map(|s| conflict_copies(&s.manifest))
                .unwrap_or_default(),
        }
    }
}
