// SPDX-License-Identifier: MIT
//! Removing idle members: who is idle, and when an Owner's daemon may
//! remove them. Pure functions; the share loop (`daemon.rs`) supplies the
//! last-seen times (`lastseen.rs`) and the timeout (`settings.rs`).
//!
//! Rules (INTEGRATION_NOTES.md, "Idle members"):
//! - a member is idle once it hasn't been seen for longer than the limit,
//!   counted from its last-seen time, or from when this node first knew it
//!   as a member if that is later (a member never seen counts from there);
//! - Owners are never removed for being idle, nor is the node itself;
//! - only an Owner acts, the designated Owner (lowest `MemberId`) at the
//!   timeout, any other Owner only `Timing::owner_grace` later;
//! - nobody acts before `Timing::warmup` has passed since the daemon
//!   started, nor after an absence longer than the timeout until it has
//!   heard a fresh view from another member (or has itself watched for a
//!   whole timeout), nor while a key rotation is still on its way.

use crate::auth::{AuthRole, MemberId};
use crate::lastseen::{LastSeen, Ts};
use crate::settings::Timing;
use anyhow::{anyhow, Result};
use std::time::Duration;

/// A member's activity as one node knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberActivity {
    pub member: MemberId,
    pub role: AuthRole,
    /// Last time this member was seen (merged from every member's view).
    pub last_seen: Option<Ts>,
    /// When this node first knew it as a member.
    pub added: Option<Ts>,
}

/// The rows for `members`, from `seen`, ordered by member id.
pub fn activity(mut members: Vec<(MemberId, AuthRole)>, seen: &LastSeen) -> Vec<MemberActivity> {
    members.sort_by_key(|(m, _)| *m);
    members
        .into_iter()
        .map(|(member, role)| MemberActivity {
            member,
            role,
            last_seen: seen.last_seen(member),
            added: seen.added_at(member),
        })
        .collect()
}

/// A member idle for longer than the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Idle {
    pub member: MemberId,
    pub last_seen: Option<Ts>,
    /// The time its idleness is counted from.
    pub since: Ts,
}

/// Members idle for longer than `limit` seconds at `now`. Owners and `me`
/// are never listed. A member's idleness counts from its last-seen time
/// or the time this node first knew it as a member, whichever is later
/// (`now` if neither is known).
pub fn idle_members(rows: &[MemberActivity], me: MemberId, limit: u64, now: Ts) -> Vec<Idle> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    rows.iter()
        .filter(|r| r.member != me && r.role != AuthRole::Owner)
        .filter_map(|r| {
            let added = r.added.unwrap_or(now);
            let since = r.last_seen.map_or(added, |l| l.max(added));
            (now.saturating_sub(since) > limit).then_some(Idle {
                member: r.member,
                last_seen: r.last_seen,
                since,
            })
        })
        .collect()
}

/// The limit this node applies: the timeout for the designated Owner,
/// the timeout plus `owner_grace` for any other Owner, so the designated
/// one acts first and the others only step in when it is gone.
pub fn limit_for(timeout: u64, designated: bool, t: &Timing) -> u64 {
    if designated {
        timeout
    } else {
        timeout.saturating_add(t.owner_grace)
    }
}

/// Why a node doesn't remove idle members right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// The share has no idle timeout.
    NoTimeout,
    /// Only Owners remove members.
    NotOwner,
    /// The daemon started less than `Timing::warmup` ago: it hasn't heard
    /// from the members online yet.
    WarmingUp,
    /// This node was away for longer than the timeout and hasn't heard a
    /// fresh view from another member since; its own times are stale.
    BackFromAbsence,
    /// The keyring is behind the required epoch, or a rotation for a later
    /// epoch is buffered: a leave's or another Owner's revocation's key is
    /// on its way. Minting now would fork it.
    KeyInFlight,
}

/// What `may_enforce` looks at.
#[derive(Debug, Clone, Copy)]
pub struct Situation {
    pub timeout: Option<u64>,
    pub is_owner: bool,
    /// How long the share loop has been running.
    pub uptime: Duration,
    /// How long this node was away before this run (from the saved
    /// heartbeat), in seconds; `None` if it never ran the share before.
    pub away: Option<u64>,
    /// A presence from another current member arrived during this run.
    pub fresh_view: bool,
    pub current_epoch: u64,
    pub required_epoch: u64,
    pub rotation_buffered: bool,
}

/// The timeout to enforce now, or why not.
pub fn may_enforce(s: &Situation, t: &Timing) -> Result<u64, Hold> {
    let Some(timeout) = s.timeout else {
        return Err(Hold::NoTimeout);
    };
    if !s.is_owner {
        return Err(Hold::NotOwner);
    }
    if s.uptime < t.warmup {
        return Err(Hold::WarmingUp);
    }
    let long_absence = s.away.is_some_and(|a| a > timeout);
    if long_absence && !s.fresh_view && s.uptime < Duration::from_secs(timeout) {
        return Err(Hold::BackFromAbsence);
    }
    if s.current_epoch < s.required_epoch || s.rotation_buffered {
        return Err(Hold::KeyInFlight);
    }
    Ok(timeout)
}

/// A row for D-Bus: `(member hex, role, last seen or -1, added or -1)`.
pub type WireRow = (String, String, i64, i64);

pub fn to_wire(r: &MemberActivity) -> WireRow {
    (
        r.member.to_hex(),
        r.role.to_string(),
        r.last_seen.unwrap_or(-1),
        r.added.unwrap_or(-1),
    )
}

pub fn from_wire(r: &WireRow) -> Result<MemberActivity> {
    let role = match r.1.as_str() {
        "owner" => AuthRole::Owner,
        "writer" => AuthRole::Writer,
        "reader" => AuthRole::Reader,
        other => return Err(anyhow!("unknown role {other:?}")),
    };
    Ok(MemberActivity {
        member: MemberId::from_hex(&r.0)?,
        role,
        last_seen: (r.2 >= 0).then_some(r.2),
        added: (r.3 >= 0).then_some(r.3),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::PRODUCTION;

    const NOW: Ts = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn id(n: u8) -> MemberId {
        MemberId([n; 32])
    }

    fn row(n: u8, role: AuthRole, last_seen: Option<Ts>, added: Option<Ts>) -> MemberActivity {
        MemberActivity {
            member: id(n),
            role,
            last_seen,
            added,
        }
    }

    fn ids(v: Vec<Idle>) -> Vec<MemberId> {
        v.into_iter().map(|i| i.member).collect()
    }

    #[test]
    fn owners_and_self_are_never_idle() {
        let long_ago = Some(NOW - 400 * DAY);
        let rows = [
            row(1, AuthRole::Owner, long_ago, long_ago),
            row(2, AuthRole::Writer, long_ago, long_ago),
            row(3, AuthRole::Reader, long_ago, long_ago),
            row(4, AuthRole::Owner, None, long_ago),
        ];
        assert_eq!(
            ids(idle_members(&rows, id(2), 30 * 86_400, NOW)),
            vec![id(3)]
        );
        assert_eq!(
            ids(idle_members(&rows, id(1), 30 * 86_400, NOW)),
            vec![id(2), id(3)]
        );
    }

    #[test]
    fn a_member_never_seen_counts_from_when_it_was_added() {
        let rows = [
            row(2, AuthRole::Reader, None, Some(NOW - 31 * DAY)),
            row(3, AuthRole::Reader, None, Some(NOW - 29 * DAY)),
            row(4, AuthRole::Reader, None, None),
        ];
        let due = idle_members(&rows, id(1), 30 * 86_400, NOW);
        assert_eq!(ids(due.clone()), vec![id(2)]);
        assert_eq!(due[0].last_seen, None);
        assert_eq!(due[0].since, NOW - 31 * DAY);
    }

    #[test]
    fn idleness_counts_from_the_later_of_last_seen_and_added() {
        let rows = [
            // Seen recently.
            row(2, AuthRole::Writer, Some(NOW - DAY), Some(NOW - 90 * DAY)),
            // Seen long ago, then removed and added again recently.
            row(3, AuthRole::Writer, Some(NOW - 90 * DAY), Some(NOW - DAY)),
            // Seen long ago.
            row(
                4,
                AuthRole::Writer,
                Some(NOW - 31 * DAY),
                Some(NOW - 90 * DAY),
            ),
            // Exactly at the limit is not over it.
            row(
                5,
                AuthRole::Writer,
                Some(NOW - 30 * DAY),
                Some(NOW - 90 * DAY),
            ),
        ];
        assert_eq!(
            ids(idle_members(&rows, id(1), 30 * 86_400, NOW)),
            vec![id(4)]
        );
    }

    #[test]
    fn other_owners_wait_a_grace_period() {
        let t = PRODUCTION;
        let timeout = 30 * 86_400;
        assert_eq!(limit_for(timeout, true, &t), timeout);
        assert_eq!(limit_for(timeout, false, &t), timeout + t.owner_grace);
        let rows = [row(
            2,
            AuthRole::Reader,
            Some(NOW - 30 * DAY - 3600),
            Some(NOW - 90 * DAY),
        )];
        assert_eq!(
            idle_members(&rows, id(1), limit_for(timeout, true, &t), NOW).len(),
            1
        );
        assert!(idle_members(&rows, id(1), limit_for(timeout, false, &t), NOW).is_empty());
    }

    fn situation() -> Situation {
        Situation {
            timeout: Some(30 * 86_400),
            is_owner: true,
            uptime: Duration::from_secs(3600),
            away: Some(60),
            fresh_view: false,
            current_epoch: 3,
            required_epoch: 3,
            rotation_buffered: false,
        }
    }

    #[test]
    fn an_owner_acts_after_the_warmup_with_its_keys_current() {
        let t = PRODUCTION;
        assert_eq!(may_enforce(&situation(), &t), Ok(30 * 86_400));
        let s = Situation {
            timeout: None,
            ..situation()
        };
        assert_eq!(may_enforce(&s, &t), Err(Hold::NoTimeout));
        let s = Situation {
            is_owner: false,
            ..situation()
        };
        assert_eq!(may_enforce(&s, &t), Err(Hold::NotOwner));
        let s = Situation {
            uptime: t.warmup - Duration::from_secs(1),
            ..situation()
        };
        assert_eq!(may_enforce(&s, &t), Err(Hold::WarmingUp));
        let s = Situation {
            current_epoch: 2,
            ..situation()
        };
        assert_eq!(may_enforce(&s, &t), Err(Hold::KeyInFlight));
        let s = Situation {
            rotation_buffered: true,
            ..situation()
        };
        assert_eq!(may_enforce(&s, &t), Err(Hold::KeyInFlight));
    }

    #[test]
    fn an_owner_back_from_a_long_trip_waits_for_fresh_views() {
        let t = PRODUCTION;
        let timeout = 30 * 86_400u64;
        let back = Situation {
            away: Some(timeout + 1),
            ..situation()
        };
        assert_eq!(may_enforce(&back, &t), Err(Hold::BackFromAbsence));
        // A presence from another member brings its view.
        let heard = Situation {
            fresh_view: true,
            ..back
        };
        assert_eq!(may_enforce(&heard, &t), Ok(timeout));
        // Or it has watched for a whole timeout itself.
        let watched = Situation {
            uptime: Duration::from_secs(timeout),
            ..back
        };
        assert_eq!(may_enforce(&watched, &t), Ok(timeout));
        // A shorter absence only needs the warm-up; so does a first run.
        let short = Situation {
            away: Some(timeout - 1),
            ..situation()
        };
        assert_eq!(may_enforce(&short, &t), Ok(timeout));
        let first = Situation {
            away: None,
            ..situation()
        };
        assert_eq!(may_enforce(&first, &t), Ok(timeout));
    }

    #[test]
    fn rows_survive_the_wire() {
        let r = row(7, AuthRole::Writer, Some(NOW), None);
        assert_eq!(from_wire(&to_wire(&r)).unwrap(), r);
        let o = row(8, AuthRole::Owner, None, Some(NOW - 5));
        assert_eq!(from_wire(&to_wire(&o)).unwrap(), o);
        let mut bad = to_wire(&r);
        bad.1 = "admin".into();
        assert!(from_wire(&bad).is_err());
    }
}
