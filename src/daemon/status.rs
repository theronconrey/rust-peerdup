// SPDX-License-Identifier: MIT
//! What a person is told about a share (`rust-peerdup status`, D-Bus
//! `Status`): its state in a word, how many of the other members are
//! online, and when its files last changed.

use super::*;

/// The state of a running share, as shown to a person. The strings are
/// part of the D-Bus interface (decided Dec 15, 2026); `paused` joins them
/// with pause and resume.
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
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncState::Synced => "synced",
            SyncState::Syncing => "syncing",
            SyncState::WaitingForKey => "waiting for a key",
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

/// A running share's state in a word. Fetching shows as syncing whatever
/// else is true, since files are moving. Otherwise a share whose local
/// changes can't be published for want of a key says so; one that is only
/// about to publish is syncing.
pub(super) fn sync_state(
    fetching: bool,
    publish_waits: bool,
    key_ok: bool,
    key_gap: bool,
) -> SyncState {
    if fetching {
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
