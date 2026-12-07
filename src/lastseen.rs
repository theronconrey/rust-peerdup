// SPDX-License-Identifier: MIT
//! When each member of a share was last seen, and the signed presence
//! message that carries a node's view of it (wire v5).
//!
//! A node sees a member when it gets that member's signed activity: a
//! presence message (sent by every member, Readers included, every
//! `Timing::presence_every`), a valid signed announce (at the announced
//! version's time), an auth op the member authored (when first applied
//! here), or an open connection the members-only gate let in. Each
//! presence message also carries the sender's whole view, rounded down to
//! the hour, and a receiver merges it by taking the later time per member.
//! Only views signed by a current member count, only entries about current
//! members are kept, and no time is taken past the receiver's own clock,
//! so a member can make someone look *more* recently seen (up to now) but
//! never less: one member can keep another alive, never get it removed
//! (INTEGRATION_NOTES.md, "Idle members").
//!
//! Persisted per share in `last_seen.json` with the time this node first
//! knew each member (the idle clock of a member never seen starts there)
//! and a heartbeat, the last time the daemon saved it: how long this node
//! itself was away.

use crate::announce::MAX_CLOCK_SKEW_MINUTES;
use crate::auth::{AuthState, MemberId, SIGNATURE_LEN};
use anyhow::{anyhow, Context, Result};
use p2panda_core::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Unix time in seconds.
pub type Ts = i64;

/// Most entries a presence message carries (about 42 KiB, inside
/// `wire::CHUNK_BUDGET`). A larger share sends its most recently seen
/// members; the others are the idle ones anyway.
pub const MAX_VIEW: usize = 1024;

/// Domain tag of a presence message's signed bytes.
const PRESENCE_DOMAIN: &[u8] = b"peerdup-presence-v1";

const FILE_FORMAT: u32 = 1;

/// Largest `last_seen.json` read.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize, Default)]
struct OnDisk {
    format: u32,
    #[serde(default)]
    heartbeat: Option<Ts>,
    #[serde(default)]
    seen: BTreeMap<String, Ts>,
    #[serde(default)]
    added: BTreeMap<String, Ts>,
}

/// One share's last-seen times, as this node knows them.
#[derive(Debug, Default, Clone)]
pub struct LastSeen {
    seen: BTreeMap<MemberId, Ts>,
    added: BTreeMap<MemberId, Ts>,
    heartbeat: Option<Ts>,
}

pub fn path(data_dir: &Path, share_id: &str) -> PathBuf {
    crate::data_dir::shares_dir(data_dir)
        .join(share_id)
        .join("last_seen.json")
}

fn from_hex_map(m: BTreeMap<String, Ts>) -> BTreeMap<MemberId, Ts> {
    m.into_iter()
        .filter_map(|(k, v)| Some((MemberId::from_hex(&k).ok()?, v)))
        .collect()
}

fn to_hex_map(m: &BTreeMap<MemberId, Ts>) -> BTreeMap<String, Ts> {
    m.iter().map(|(k, v)| (k.to_hex(), *v)).collect()
}

impl LastSeen {
    /// The saved times, or none at all if the share has no file yet.
    pub fn load(data_dir: &Path, share_id: &str) -> Result<Self> {
        let p = path(data_dir, share_id);
        if !p.exists() {
            return Ok(Self::default());
        }
        let len = std::fs::metadata(&p)
            .with_context(|| format!("reading {p:?}"))?
            .len();
        if len > MAX_FILE_BYTES {
            return Err(anyhow!("{p:?} is {len} bytes, too large"));
        }
        let bytes = std::fs::read(&p).with_context(|| format!("reading {p:?}"))?;
        let disk: OnDisk =
            serde_json::from_slice(&bytes).with_context(|| format!("decoding {p:?}"))?;
        Ok(Self {
            seen: from_hex_map(disk.seen),
            added: from_hex_map(disk.added),
            heartbeat: disk.heartbeat,
        })
    }

    /// Write the times (atomically, 0600) with `now` as the heartbeat.
    pub fn save(&mut self, data_dir: &Path, share_id: &str, now: Ts) -> Result<()> {
        self.heartbeat = Some(now);
        let disk = OnDisk {
            format: FILE_FORMAT,
            heartbeat: self.heartbeat,
            seen: to_hex_map(&self.seen),
            added: to_hex_map(&self.added),
        };
        let bytes = serde_json::to_vec_pretty(&disk).context("encoding last-seen times")?;
        let p = path(data_dir, share_id);
        crate::data_dir::write_private_atomic(&p, &bytes)
            .with_context(|| format!("writing {p:?}"))?;
        Ok(())
    }

    /// The last time a daemon saved these times: when this node last ran
    /// the share.
    pub fn heartbeat(&self) -> Option<Ts> {
        self.heartbeat
    }

    pub fn last_seen(&self, m: MemberId) -> Option<Ts> {
        self.seen.get(&m).copied()
    }

    /// When this node first knew `m` as a member.
    pub fn added_at(&self, m: MemberId) -> Option<Ts> {
        self.added.get(&m).copied()
    }

    /// `m` was seen at `at`, taken no later than `now`. Never moves a
    /// time back. The caller checks that `m` is a current member.
    pub fn observe(&mut self, m: MemberId, at: Ts, now: Ts) {
        let at = at.min(now);
        let entry = self.seen.entry(m).or_insert(at);
        if at > *entry {
            *entry = at;
        }
    }

    /// Follow the membership: a member not known yet is noted as added
    /// `now`; times of anyone no longer a member are dropped.
    pub fn sync_members(&mut self, members: &[MemberId], now: Ts) {
        self.seen.retain(|m, _| members.contains(m));
        self.added.retain(|m, _| members.contains(m));
        for m in members {
            self.added.entry(*m).or_insert(now);
        }
    }

    /// Merge another member's view: the later time per member, for
    /// current members only, none past `now`.
    pub fn merge_view(
        &mut self,
        view: &[(MemberId, Ts)],
        is_member: impl Fn(MemberId) -> bool,
        now: Ts,
    ) {
        for (m, at) in view {
            if is_member(*m) {
                self.observe(*m, *at, now);
            }
        }
    }

    /// The view to send: every member's last-seen time rounded down to
    /// `granularity` seconds, most recent first, at most `MAX_VIEW`.
    pub fn view(&self, granularity: Ts) -> Vec<(MemberId, Ts)> {
        let g = granularity.max(1);
        let mut v: Vec<(MemberId, Ts)> = self
            .seen
            .iter()
            .map(|(m, t)| (*m, t - t.rem_euclid(g)))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(MAX_VIEW);
        v
    }
}

/// "now", "5m ago", "3h ago", "2d ago" or "never".
pub fn describe_ago(at: Option<Ts>, now: Ts) -> String {
    let Some(at) = at else {
        return "never".to_string();
    };
    let ago = now.saturating_sub(at).max(0);
    if ago < 5 * 60 {
        "now".to_string()
    } else if ago < 60 * 60 {
        format!("{}m ago", ago / 60)
    } else if ago < 24 * 60 * 60 {
        format!("{}h ago", ago / 3600)
    } else {
        format!("{}d ago", ago / 86_400)
    }
}

/// An RFC 3339 time, or "never".
pub fn describe_time(at: Option<Ts>) -> String {
    at.and_then(|t| chrono::DateTime::<chrono::Utc>::from_timestamp(t, 0))
        .map_or_else(|| "never".to_string(), |d| d.to_rfc3339())
}

/// "This member is online, and here is who it has seen": signed by the
/// sender over the share's group id.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    pub sender: MemberId,
    /// When it was sent (the sender's clock).
    pub sent_at: Ts,
    /// The sender's last-seen view (`LastSeen::view`).
    pub view: Vec<(MemberId, Ts)>,
    #[serde(with = "crate::auth::serde_bytes_64")]
    pub signature: [u8; SIGNATURE_LEN],
}

fn presence_bytes(
    group: &MemberId,
    sender: &MemberId,
    sent_at: Ts,
    view: &[(MemberId, Ts)],
) -> Vec<u8> {
    bincode::serde::encode_to_vec(
        (PRESENCE_DOMAIN, group, sender, sent_at, view),
        bincode::config::standard(),
    )
    .expect("encoding an in-memory presence never fails")
}

impl Presence {
    pub fn sign(
        identity: &SigningKey,
        group: MemberId,
        sent_at: Ts,
        mut view: Vec<(MemberId, Ts)>,
    ) -> Self {
        view.truncate(MAX_VIEW);
        let sender = MemberId(*identity.verifying_key().as_bytes());
        let signature = identity
            .sign(&presence_bytes(&group, &sender, sent_at, &view))
            .to_bytes();
        Presence {
            sender,
            sent_at,
            view,
            signature,
        }
    }

    /// Accept only a presence signed for this share by a current member
    /// (any role), with at most `MAX_VIEW` entries and a send time no
    /// later than the announce bound (`announce::MAX_CLOCK_SKEW_MINUTES`).
    /// The share loop runs the two halves itself, taking a clock sample in
    /// between.
    #[cfg(test)]
    pub fn verify(&self, auth: &AuthState, group: MemberId, now: Ts) -> Result<()> {
        self.verify_sender(auth, group)?;
        self.check_sent_at(now)
    }

    /// The signature and the sender only: a current member signed this for
    /// this share. Enough to take its send time as a clock sample
    /// (`skew.rs`), even one too far ahead to count as activity.
    pub fn verify_sender(&self, auth: &AuthState, group: MemberId) -> Result<()> {
        if self.view.len() > MAX_VIEW {
            return Err(anyhow!(
                "presence view has {} entries (limit {MAX_VIEW})",
                self.view.len()
            ));
        }
        let key = VerifyingKey::from_bytes(&self.sender.0)
            .map_err(|e| anyhow!("bad presence sender key: {e:?}"))?;
        let signature = Signature::from_bytes(&self.signature);
        let bytes = presence_bytes(&group, &self.sender, self.sent_at, &self.view);
        if !key.verify(&bytes, &signature) {
            return Err(anyhow!("presence signature does not verify"));
        }
        if !auth.is_member(group, self.sender) {
            return Err(anyhow!("presence from a non-member"));
        }
        Ok(())
    }

    /// A send time no later than the announce bound.
    pub fn check_sent_at(&self, now: Ts) -> Result<()> {
        if self.sent_at > now + MAX_CLOCK_SKEW_MINUTES * 60 {
            return Err(anyhow!(
                "presence sent more than {MAX_CLOCK_SKEW_MINUTES} minutes in the future"
            ));
        }
        Ok(())
    }

    /// Apply a verified presence: the sender was seen when it sent it, and
    /// its view merges into `seen`.
    pub fn apply(&self, seen: &mut LastSeen, auth: &AuthState, group: MemberId, now: Ts) {
        seen.observe(self.sender, self.sent_at, now);
        seen.merge_view(&self.view, |m| auth.is_member(group, m), now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{group_id_for, AuthRole};

    fn me(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    const NOW: Ts = 1_800_000_000;

    struct Share {
        group: MemberId,
        state: AuthState,
        owner: SigningKey,
        b: SigningKey,
        c: SigningKey,
    }

    fn share() -> Share {
        let (owner, b, c) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        let group = group_id_for("lastseen-test");
        let mut state = AuthState::empty_for(group);
        state.create_group(&owner, group).unwrap();
        state
            .add_member(&owner, group, me(&b), AuthRole::Writer)
            .unwrap();
        state
            .add_member(&owner, group, me(&c), AuthRole::Reader)
            .unwrap();
        Share {
            group,
            state,
            owner,
            b,
            c,
        }
    }

    #[test]
    fn merging_keeps_the_latest_time_and_never_goes_back() {
        let s = share();
        let (b, c) = (me(&s.b), me(&s.c));
        let mut seen = LastSeen::default();
        seen.observe(b, NOW - 100, NOW);
        seen.observe(b, NOW - 500, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW - 100));
        seen.merge_view(&[(b, NOW - 50), (c, NOW - 900)], |_| true, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW - 50));
        assert_eq!(seen.last_seen(c), Some(NOW - 900));
        seen.merge_view(&[(b, NOW - 9000), (c, NOW - 9000)], |_| true, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW - 50));
        assert_eq!(seen.last_seen(c), Some(NOW - 900));
    }

    #[test]
    fn future_times_are_clamped_to_now() {
        let s = share();
        let b = me(&s.b);
        let mut seen = LastSeen::default();
        seen.merge_view(&[(b, NOW + 365 * 86_400)], |_| true, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW));
        seen.observe(b, NOW + 60, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW));
    }

    #[test]
    fn non_members_and_removed_members_are_ignored() {
        let mut s = share();
        let (b, c) = (me(&s.b), me(&s.c));
        let stranger = me(&SigningKey::generate());
        let mut seen = LastSeen::default();
        let members: Vec<MemberId> = s
            .state
            .members(s.group)
            .into_iter()
            .map(|(m, _)| m)
            .collect();
        seen.sync_members(&members, NOW - 1000);
        assert_eq!(seen.added_at(c), Some(NOW - 1000));
        seen.merge_view(
            &[(stranger, NOW), (c, NOW - 10)],
            |m| s.state.is_member(s.group, m),
            NOW,
        );
        assert_eq!(seen.last_seen(stranger), None);
        assert_eq!(seen.last_seen(c), Some(NOW - 10));

        // C is removed: its times go, and views mentioning it are ignored.
        s.state.remove_member(&s.owner, s.group, c).unwrap();
        let members: Vec<MemberId> = s
            .state
            .members(s.group)
            .into_iter()
            .map(|(m, _)| m)
            .collect();
        seen.sync_members(&members, NOW);
        assert_eq!(seen.last_seen(c), None);
        assert_eq!(seen.added_at(c), None);
        seen.merge_view(&[(c, NOW)], |m| s.state.is_member(s.group, m), NOW);
        assert_eq!(seen.last_seen(c), None);
        // B was there all along: its added time doesn't move.
        assert_eq!(seen.added_at(b), Some(NOW - 1000));
    }

    #[test]
    fn the_view_is_rounded_down_and_newest_first() {
        let s = share();
        let (b, c) = (me(&s.b), me(&s.c));
        let mut seen = LastSeen::default();
        seen.observe(b, 7200 + 3599, NOW);
        seen.observe(c, 10_800 + 1, NOW);
        assert_eq!(seen.view(3600), vec![(c, 10_800), (b, 7200)]);
        assert_eq!(seen.view(1), vec![(c, 10_801), (b, 10_799)]);
    }

    #[test]
    fn presence_verifies_only_from_a_current_member() {
        let s = share();
        let view = vec![(me(&s.c), NOW - 3600)];
        let p = Presence::sign(&s.b, s.group, NOW, view.clone());
        p.verify(&s.state, s.group, NOW).unwrap();
        // Readers send presence too.
        Presence::sign(&s.c, s.group, NOW, vec![])
            .verify(&s.state, s.group, NOW)
            .unwrap();

        let stranger = SigningKey::generate();
        let err = Presence::sign(&stranger, s.group, NOW, view.clone())
            .verify(&s.state, s.group, NOW)
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-member"), "{err}");

        let mut forged = p.clone();
        forged.view = vec![(me(&s.c), NOW)];
        assert!(forged.verify(&s.state, s.group, NOW).is_err());
        assert!(p
            .verify(&s.state, group_id_for("another-share"), NOW)
            .is_err());

        let late = Presence::sign(&s.b, s.group, NOW + 11 * 60, vec![]);
        assert!(late.verify(&s.state, s.group, NOW).is_err());
        // Still a member's signed send time: a clock sample, not activity.
        late.verify_sender(&s.state, s.group).unwrap();
        let soon = Presence::sign(&s.b, s.group, NOW + 9 * 60, vec![]);
        soon.verify(&s.state, s.group, NOW).unwrap();

        let big: Vec<(MemberId, Ts)> = (0..=MAX_VIEW)
            .map(|i| (MemberId([(i % 251) as u8; 32]), i as Ts))
            .collect();
        let mut over = Presence::sign(&s.b, s.group, NOW, vec![]);
        over.view = big;
        assert!(over.verify(&s.state, s.group, NOW).is_err());
    }

    #[test]
    fn applying_a_presence_records_the_sender_and_merges_its_view() {
        let s = share();
        let (b, c) = (me(&s.b), me(&s.c));
        let stranger = me(&SigningKey::generate());
        let p = Presence::sign(
            &s.b,
            s.group,
            NOW + 120,
            vec![(c, NOW - 3600), (stranger, NOW)],
        );
        p.verify(&s.state, s.group, NOW).unwrap();
        let mut seen = LastSeen::default();
        p.apply(&mut seen, &s.state, s.group, NOW);
        assert_eq!(seen.last_seen(b), Some(NOW), "clamped to now");
        assert_eq!(seen.last_seen(c), Some(NOW - 3600));
        assert_eq!(seen.last_seen(stranger), None);
    }

    #[test]
    fn times_persist_with_a_heartbeat() {
        let dir = std::env::temp_dir().join(format!("peerdup-ls-{:016x}", rand::random::<u64>()));
        let id = "0123456789abcdef";
        std::fs::create_dir_all(crate::data_dir::shares_dir(&dir).join(id)).unwrap();
        let s = share();
        let mut seen = LastSeen::load(&dir, id).unwrap();
        assert_eq!(seen.heartbeat(), None);
        seen.sync_members(&[me(&s.b)], NOW - 50);
        seen.observe(me(&s.b), NOW - 10, NOW);
        seen.save(&dir, id, NOW).unwrap();
        let back = LastSeen::load(&dir, id).unwrap();
        assert_eq!(back.heartbeat(), Some(NOW));
        assert_eq!(back.last_seen(me(&s.b)), Some(NOW - 10));
        assert_eq!(back.added_at(me(&s.b)), Some(NOW - 50));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ages_read_like_people_write_them() {
        assert_eq!(describe_ago(None, NOW), "never");
        assert_eq!(describe_ago(Some(NOW - 10), NOW), "now");
        assert_eq!(describe_ago(Some(NOW - 600), NOW), "10m ago");
        assert_eq!(describe_ago(Some(NOW - 3 * 3600), NOW), "3h ago");
        assert_eq!(describe_ago(Some(NOW - 2 * 86_400), NOW), "2d ago");
        assert_eq!(describe_time(None), "never");
    }
}
