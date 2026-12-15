// SPDX-License-Identifier: MIT
//! A share's two kinds of gossip topic (INTEGRATION_NOTES.md, "Epoch
//! topics").
//!
//! iroh-gossip has no per-topic authorisation: a node revoked from share X
//! that is still a member of share Y on the same daemon keeps its
//! connection, and anyone who can name X's topic can stay in it. So:
//!
//! - **The lobby** is the topic from before: derived from the ticket's
//!   topic secret (or a legacy topic string). Anyone who ever held a
//!   ticket can derive it, revoked members included, so only what is safe
//!   for them goes there: key-rotation chunks (each envelope sealed to one
//!   recipient) and the few auth ops a lagging member needs to check who
//!   signed a rotation (`AuthState::owner_grant_past`), plus a leaver's
//!   own `Remove`.
//! - **The content topic of epoch e** derives from the same root and
//!   epoch e's key: only holders of that key can name it. Everything else
//!   goes there: version announces, presence, settings and the full auth
//!   log.
//!
//! When a node's keyring gets a new epoch (minted here or received), it
//! moves its content traffic to the new topic at once and keeps reading
//! the previous one for a short drain window (`Drain`), publishing nothing
//! there, then leaves it.

use crate::crypto::Key;
use crate::share::ShareTopic;
use crate::wire::ShareMsg;
use std::fmt;
use std::time::{Duration, Instant};

/// blake3 key-derivation context for content topics. Part of the format:
/// every member must derive the same topic from the same key.
pub const CONTENT_TOPIC_CONTEXT: &str = "rust-peerdup 2026-12-03 gossip content topic v1";

/// Once a message from another node has arrived on the new content topic,
/// the previous one is read for this much longer (two announce ticks).
pub const DRAIN_AFTER_SEEN: Duration = Duration::from_secs(20);

/// The previous content topic is left this long after the move at the
/// latest, even if nobody has spoken on the new one yet (six announce
/// ticks). Nothing is lost by leaving: announces, auth ops and presence
/// are all re-sent periodically, and a member still on the old topic gets
/// the rotation on the lobby and follows.
pub const DRAIN_MAX: Duration = Duration::from_secs(60);

/// A 32-byte gossip topic id derived from a share's secret material. As
/// good as the key it comes from for joining the topic, so `Debug` doesn't
/// print it. Hex in files.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TopicId(pub [u8; 32]);

impl fmt::Debug for TopicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TopicId(..)")
    }
}

impl serde::Serialize for TopicId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(blake3::Hash::from_bytes(self.0).to_hex().as_str())
    }
}

impl<'de> serde::Deserialize<'de> for TopicId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let h = blake3::Hash::from_hex(s.as_bytes())
            .map_err(|_| serde::de::Error::custom("topic id is not 64 hex characters"))?;
        Ok(TopicId(*h.as_bytes()))
    }
}

/// The content topic for the epoch whose key is `key`:
/// `blake3::derive_key(CONTENT_TOPIC_CONTEXT, root || key)`, where `root`
/// is the topic secret or, for a legacy share, its topic string. The key
/// is fixed-length and last, so the input is unambiguous.
pub fn content_topic(share: &ShareTopic, key: &Key) -> TopicId {
    let root = share.root_bytes();
    let mut input = Vec::with_capacity(root.len() + key.len());
    input.extend_from_slice(root);
    input.extend_from_slice(key);
    TopicId(blake3::derive_key(CONTENT_TOPIC_CONTEXT, &input))
}

/// Where a message was heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    Lobby,
    Content { epoch: u64 },
}

impl fmt::Display for Heard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Heard::Lobby => f.write_str("lobby"),
            Heard::Content { epoch } => write!(f, "content-{epoch}"),
        }
    }
}

/// Which topic a message goes out on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Lobby,
    Content,
}

/// Where `msg` is published. Key rotations go on the lobby (a member that
/// missed a rotation can't name the new content topic yet); everything
/// else goes on the current content topic. The lobby's auth ops are not
/// chosen here: a node sends its whole log on the content topic and only
/// a minimal set on the lobby (`AuthState::owner_grant_past`, a leaver's
/// `Remove`).
pub fn lane_of(msg: &ShareMsg) -> Lane {
    match msg {
        ShareMsg::KeyRotation(_) => Lane::Lobby,
        ShareMsg::Announce(_)
        | ShareMsg::AuthOps { .. }
        | ShareMsg::Presence(_)
        | ShareMsg::Settings(_)
        | ShareMsg::ClockReset(_) => Lane::Content,
    }
}

/// Whether a message heard on the lobby is processed. Only rotation
/// chunks and auth ops: both verify on their own (signatures, the
/// rotator's role), and nothing the lobby carries is taken on the
/// sender's word. Announces, presence and settings on the lobby come from
/// a node that doesn't follow this format (or misbehaves) and are dropped.
pub fn lobby_accepts(msg: &ShareMsg) -> bool {
    matches!(msg, ShareMsg::KeyRotation(_) | ShareMsg::AuthOps { .. })
}

/// A short name for a message kind, for logs.
pub fn kind(msg: &ShareMsg) -> &'static str {
    match msg {
        ShareMsg::Announce(_) => "announce",
        ShareMsg::AuthOps { .. } => "auth-ops",
        ShareMsg::KeyRotation(_) => "key-rotation",
        ShareMsg::Presence(_) => "presence",
        ShareMsg::Settings(_) => "settings",
        ShareMsg::ClockReset(_) => "clock-reset",
    }
}

/// The drain window of the previous content topic after a move: read it
/// until `DRAIN_AFTER_SEEN` after the first message from another node on
/// the new topic, or `DRAIN_MAX` after the move, whichever comes first.
#[derive(Clone, Copy, Debug)]
pub struct Drain {
    moved: Instant,
    seen_new: Option<Instant>,
}

impl Drain {
    pub fn new(now: Instant) -> Self {
        Drain {
            moved: now,
            seen_new: None,
        }
    }

    /// A message from another node arrived on the new content topic.
    pub fn saw_new_topic(&mut self, now: Instant) {
        self.seen_new.get_or_insert(now);
    }

    /// Whether the previous topic can be left now.
    pub fn over(&self, now: Instant) -> bool {
        let seen = self
            .seen_new
            .is_some_and(|t| now.saturating_duration_since(t) >= DRAIN_AFTER_SEEN);
        seen || now.saturating_duration_since(self.moved) >= DRAIN_MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announce::Announce;
    use crate::auth::{group_id_for, AuthRole, AuthState, MemberId, SignedOp};
    use crate::lastseen::Presence;
    use crate::rotation::{self, SignedRotation};
    use crate::settings::SignedSettings;
    use crate::share::TopicSecret;
    use p2panda_auth::traits::Operation;
    use p2panda_core::SigningKey;
    use std::collections::HashMap;

    fn hex(t: TopicId) -> String {
        blake3::Hash::from_bytes(t.0).to_hex().to_string()
    }

    #[test]
    fn content_topics_have_a_stable_known_answer() {
        let secret = ShareTopic::Secret(TopicSecret::from_bytes([7u8; 32]));
        // Computed independently from the BLAKE3 reference; changing the
        // context or the input layout splits every share.
        assert_eq!(
            hex(content_topic(&secret, &[9u8; 32])),
            "f27629773380c635b7052c63267cf74fe72507bb78e35f9c3429e026455c9f16"
        );
        assert_eq!(
            hex(content_topic(&secret, &[0x0au8; 32])),
            "6b136c3eb746b9bd78c97f4e436c62c763ac37a2720b0049ecd6cb2a8a6ba4ca"
        );
        // Legacy shares get content topics too, from their topic string.
        let legacy = ShareTopic::Legacy("demo".into());
        assert_eq!(
            hex(content_topic(&legacy, &[9u8; 32])),
            "a639f4e3b1ebabce0a17be1246105028df32d6bb72102b9795fdef451e46ad54"
        );
        let mut input = b"demo".to_vec();
        input.extend_from_slice(&[9u8; 32]);
        assert_eq!(
            content_topic(&legacy, &[9u8; 32]).0,
            blake3::derive_key(CONTENT_TOPIC_CONTEXT, &input)
        );
    }

    #[test]
    fn content_topics_differ_per_epoch_and_from_the_lobby_and_id() {
        let s = TopicSecret::generate();
        let share = ShareTopic::Secret(s);
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let (t1, t2) = (content_topic(&share, &k1), content_topic(&share, &k2));
        assert_ne!(t1, t2, "each epoch's key gives its own topic");
        assert_eq!(t1, content_topic(&share, &k1), "deterministic");
        assert_ne!(t1.0, share.gossip_topic(), "not the lobby");
        assert!(!hex(t1).starts_with(&share.share_id()), "not the share id");
        // Another share with the same key has another topic.
        let other = ShareTopic::Secret(TopicSecret::generate());
        assert_ne!(t1, content_topic(&other, &k1));
        // A legacy share's lobby is a plain hash of its name; its content
        // topic isn't.
        let legacy = ShareTopic::Legacy("photos".into());
        assert_ne!(content_topic(&legacy, &k1).0, legacy.gossip_topic());
        // Never printed.
        assert_eq!(format!("{t1:?}"), "TopicId(..)");
        let json = serde_json::to_string(&t1).unwrap();
        assert_eq!(serde_json::from_str::<TopicId>(&json).unwrap(), t1);
    }

    #[test]
    fn the_drain_window_waits_for_the_new_topic_with_a_cap() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut d = Drain::new(t0);
        assert!(!d.over(t0));
        assert!(!d.over(t0 + s(30)), "nobody on the new topic yet");
        d.saw_new_topic(t0 + s(5));
        assert!(!d.over(t0 + s(24)));
        assert!(d.over(t0 + s(25)), "two ticks after the first message");
        // Later messages don't extend it.
        d.saw_new_topic(t0 + s(24));
        assert!(d.over(t0 + s(25)));
        // Nobody ever speaks on the new topic: the cap.
        let quiet = Drain::new(t0);
        assert!(!quiet.over(t0 + DRAIN_MAX - s(1)));
        assert!(quiet.over(t0 + DRAIN_MAX));
        // Seen late: the cap still wins.
        let mut late = Drain::new(t0);
        late.saw_new_topic(t0 + s(55));
        assert!(late.over(t0 + DRAIN_MAX));
        // A clock that steps back never ends it early.
        assert!(!Drain::new(t0 + s(10)).over(t0));
    }

    fn me(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    fn every_kind(owner: &SigningKey, state: &AuthState) -> Vec<ShareMsg> {
        let group = state.group_id();
        let ops: Vec<Vec<u8>> = state.ops().iter().map(|o| o.encode().unwrap()).collect();
        let rot = rotation::build_chunks(owner, group, 2, &[3u8; 32], &[me(owner)], 256)
            .unwrap()
            .remove(0);
        vec![
            ShareMsg::Announce(Announce::sign(
                owner,
                group,
                "aa".repeat(32),
                "bb".repeat(32),
                crate::clock::VectorClock::new(),
                chrono::Utc::now(),
            )),
            ShareMsg::AuthOps { ops },
            ShareMsg::KeyRotation(rot),
            ShareMsg::Presence(Presence::sign(owner, group, 1_800_000_000, vec![])),
            ShareMsg::Settings(SignedSettings::sign(owner, group, 1, None)),
            ShareMsg::ClockReset(crate::clockgen::ClockReset::sign(owner, group, 1)),
        ]
    }

    #[test]
    fn the_lobby_carries_only_rotations_and_auth_ops() {
        let owner = SigningKey::generate();
        let group = group_id_for("lobby-filter");
        let mut state = AuthState::empty_for(group);
        state.create_group(&owner, group).unwrap();
        for msg in every_kind(&owner, &state) {
            let k = kind(&msg);
            match k {
                "key-rotation" => {
                    assert_eq!(lane_of(&msg), Lane::Lobby);
                    assert!(lobby_accepts(&msg));
                }
                "auth-ops" => {
                    // The full log goes on the content topic; the lobby
                    // accepts the minimal set.
                    assert_eq!(lane_of(&msg), Lane::Content);
                    assert!(lobby_accepts(&msg));
                }
                "announce" | "presence" | "settings" | "clock-reset" => {
                    assert_eq!(lane_of(&msg), Lane::Content, "{k}");
                    assert!(!lobby_accepts(&msg), "{k} must not be taken from the lobby");
                }
                other => panic!("unexpected kind {other}"),
            }
        }
    }

    // ---- a simulated share over an in-memory gossip bus ----
    //
    // Each node runs the same topic rules as the daemon's share loop
    // (`daemon::sync_loop`): it reads the lobby and its current content
    // topic (plus the previous one while it drains), publishes rotations
    // and its Owner-grant ops on the lobby and everything else on the
    // content topic, and installs rotations with the real verify-and-
    // decrypt and auth code.

    /// What was delivered, to whom, on which topic.
    #[derive(Default)]
    struct Bus {
        heard: Vec<(MemberId, Heard, &'static str)>,
    }

    struct Node {
        id: SigningKey,
        share: ShareTopic,
        auth: AuthState,
        ring: Vec<Key>,
        content: (u64, TopicId),
        draining: Option<(u64, TopicId, Drain)>,
        pending: Vec<SignedRotation>,
        /// A revoked node that doesn't know it: it keeps reading the old
        /// topics forever.
        frozen: bool,
    }

    impl Node {
        fn new(id: SigningKey, share: &ShareTopic, auth: AuthState, ring: Vec<Key>) -> Self {
            let epoch = ring.len() as u64;
            let content = (epoch, content_topic(share, ring.last().unwrap()));
            Node {
                id,
                share: share.clone(),
                auth,
                ring,
                content,
                draining: None,
                pending: Vec::new(),
                frozen: false,
            }
        }

        fn member(&self) -> MemberId {
            me(&self.id)
        }

        /// The topics this node reads, with how it labels them.
        fn reads(&self) -> Vec<(TopicId, Heard)> {
            let mut out = vec![
                (TopicId(self.share.gossip_topic()), Heard::Lobby),
                (
                    self.content.1,
                    Heard::Content {
                        epoch: self.content.0,
                    },
                ),
            ];
            if let Some((e, t, _)) = self.draining {
                out.push((t, Heard::Content { epoch: e }));
            }
            out
        }

        /// The loop top: move to the new key's topic, end a drain.
        fn follow_keyring(&mut self, now: Instant) {
            if self.frozen {
                return;
            }
            let epoch = self.ring.len() as u64;
            if epoch != self.content.0 {
                let next = (epoch, content_topic(&self.share, self.ring.last().unwrap()));
                let old = std::mem::replace(&mut self.content, next);
                self.draining = Some((old.0, old.1, Drain::new(now)));
            }
            if self.draining.is_some_and(|(_, _, d)| d.over(now)) {
                self.draining = None;
            }
        }

        /// One announce tick: what goes out, and where.
        fn tick(&self) -> Vec<(TopicId, ShareMsg)> {
            let lobby = TopicId(self.share.gossip_topic());
            let group = self.auth.group_id();
            let mut out = Vec::new();
            for msg in every_kind(&self.id, &self.auth) {
                if lane_of(&msg) == Lane::Content {
                    out.push((self.content.1, msg));
                }
            }
            // The Owner ops first, then the chunks, as the daemon does.
            if !self.pending.is_empty() {
                let ops = self
                    .auth
                    .owner_grant_past(group, self.member())
                    .iter()
                    .map(|o| o.encode().unwrap())
                    .collect();
                out.push((lobby, ShareMsg::AuthOps { ops }));
            }
            for rot in &self.pending {
                out.push((lobby, ShareMsg::KeyRotation(rot.clone())));
            }
            out
        }

        fn receive(&mut self, heard: Heard, msg: &ShareMsg, now: Instant) -> bool {
            if heard == Heard::Lobby && !lobby_accepts(msg) {
                return false;
            }
            if heard
                == (Heard::Content {
                    epoch: self.content.0,
                })
            {
                if let Some((_, _, d)) = self.draining.as_mut() {
                    d.saw_new_topic(now);
                }
            }
            let group = self.auth.group_id();
            match msg {
                ShareMsg::AuthOps { ops } => {
                    for raw in ops {
                        let _ = self.auth.apply_remote(SignedOp::decode(raw).unwrap());
                    }
                }
                ShareMsg::KeyRotation(rot) => {
                    if let rotation::VerifyOutcome::OkForUs(k) =
                        rotation::verify_and_decrypt(rot, &self.auth, group, &self.id)
                    {
                        if rot.epoch == self.ring.len() as u64 + 1 {
                            self.ring.push(k);
                        }
                    }
                }
                _ => {}
            }
            true
        }
    }

    /// Deliver one round of every online node's tick to every online
    /// node reading the topic.
    fn round(nodes: &mut [Node], online: &[bool], bus: &mut Bus, now: Instant) {
        for n in nodes.iter_mut() {
            n.follow_keyring(now);
        }
        let sent: Vec<(usize, TopicId, ShareMsg)> = nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| online[*i])
            .flat_map(|(i, n)| n.tick().into_iter().map(move |(t, m)| (i, t, m)))
            .collect();
        for (from, topic, msg) in &sent {
            for (i, n) in nodes.iter_mut().enumerate() {
                if i == *from || !online[i] {
                    continue;
                }
                let lanes: HashMap<TopicId, Heard> = n.reads().into_iter().collect();
                if let Some(&heard) = lanes.get(topic) {
                    if n.receive(heard, msg, now) {
                        bus.heard.push((n.member(), heard, kind(msg)));
                    }
                }
            }
        }
        for n in nodes.iter_mut() {
            n.follow_keyring(now);
        }
    }

    /// A owns the share; B and C are Writers; D is added as an Owner while
    /// C is away, and D revokes B. B doesn't know (frozen on the old
    /// topics); C comes back and must learn that D is an Owner from the
    /// lobby before it can take D's key.
    #[test]
    fn a_rotation_moves_content_and_a_lagging_member_catches_up_through_the_lobby() {
        let (a, b, c, d) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        let share = ShareTopic::Secret(TopicSecret::generate());
        let group = group_id_for(&share.share_id());
        let mut log = AuthState::empty_for(group);
        log.create_group(&a, group).unwrap();
        log.add_member(&a, group, me(&b), AuthRole::Writer).unwrap();
        log.add_member(&a, group, me(&c), AuthRole::Writer).unwrap();
        let c_view = AuthState::from_ops(group, log.ops()).unwrap();
        log.add_member(&a, group, me(&d), AuthRole::Owner).unwrap();
        let k1 = [1u8; 32];
        let view = |s: &AuthState| AuthState::from_ops(group, s.ops()).unwrap();
        let mut nodes = vec![
            Node::new(a, &share, view(&log), vec![k1]),
            Node::new(b, &share, view(&log), vec![k1]),
            Node::new(c, &share, c_view, vec![k1]),
            Node::new(d.clone(), &share, view(&log), vec![k1]),
        ];
        let (ia, ib, ic, id) = (0, 1, 2, 3);
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut bus = Bus::default();

        // D revokes B: Remove, a new key for A and C (and D), queued.
        let b_id = nodes[ib].member();
        nodes[id].auth.remove_member(&d, group, b_id).unwrap();
        let k2 = [2u8; 32];
        let remaining: Vec<MemberId> = vec![nodes[ia].member(), nodes[ic].member()];
        nodes[id].pending = rotation::build_chunks(&d, group, 2, &k2, &remaining, 256).unwrap();
        nodes[id].ring.push(k2);
        nodes[ib].frozen = true;

        // C is away. A takes D's key from the lobby (it knows D is an
        // Owner) and both move to epoch 2's topic.
        let online = [true, true, false, true];
        round(&mut nodes, &online, &mut bus, t0);
        assert_eq!(nodes[ia].ring.len(), 2);
        assert_eq!(nodes[ia].content, nodes[id].content);
        assert_eq!(nodes[ia].content.0, 2);
        assert_ne!(nodes[ia].content.1, nodes[ib].content.1);

        // After the drain window, B hears no announce, presence or
        // settings, on any topic.
        for i in 1..=8u64 {
            round(&mut nodes, &online, &mut bus, t0 + s(10 * i));
        }
        assert!(nodes[ia].draining.is_none() && nodes[id].draining.is_none());
        let mark = bus.heard.len();
        for i in 9..=14u64 {
            round(&mut nodes, &online, &mut bus, t0 + s(10 * i));
        }
        let b_heard: Vec<&'static str> = bus.heard[mark..]
            .iter()
            .filter(|(m, _, _)| *m == b_id)
            .map(|(_, _, k)| *k)
            .collect();
        assert!(!b_heard.is_empty(), "B still reads the lobby");
        for k in &b_heard {
            assert!(
                *k == "key-rotation" || *k == "auth-ops",
                "B heard {k} after the drain window"
            );
        }
        // What B gets on the lobby: D's sealed chunk (no envelope for B)
        // and the ops that make D an Owner, nothing after them: not B's
        // own removal.
        let lobby_ops = nodes[id].auth.owner_grant_past(group, nodes[id].member());
        assert_eq!(lobby_ops.len(), 4, "Create, Add B, Add C, Add D");
        let removal = nodes[id].auth.ops().last().unwrap().id();
        assert!(lobby_ops.iter().all(|o| o.id() != removal));

        // C comes back on epoch 1, without D's Add: it can verify D's
        // rotation only thanks to the lobby's ops, then it follows.
        assert!(!nodes[ic].auth.is_member(group, nodes[id].member()));
        assert!(matches!(
            rotation::verify_and_decrypt(
                &nodes[id].pending[0],
                &nodes[ic].auth,
                group,
                &nodes[ic].id
            ),
            rotation::VerifyOutcome::NotAManager
        ));
        let online = [true, true, true, true];
        let c_id = nodes[ic].member();
        let t1 = t0 + s(200);
        round(&mut nodes, &online, &mut bus, t1);
        round(&mut nodes, &online, &mut bus, t1 + s(10));
        assert_eq!(nodes[ic].ring, vec![k1, k2]);
        assert_eq!(nodes[ic].content, nodes[ia].content);
        // On the content topic it then hears announces again.
        let mark = bus.heard.len();
        round(&mut nodes, &online, &mut bus, t1 + s(20));
        assert!(bus.heard[mark..]
            .iter()
            .any(|(m, h, k)| *m == c_id && *h == Heard::Content { epoch: 2 } && *k == "announce"));
        // And C learned B's removal there.
        assert!(!nodes[ic].auth.is_member(group, b_id));
    }

    #[test]
    fn a_revoked_node_on_the_old_content_topic_hears_nothing_after_the_drain() {
        let (a, b) = (SigningKey::generate(), SigningKey::generate());
        let share = ShareTopic::Legacy("guessable".into());
        let group = group_id_for(&share.share_id());
        let mut log = AuthState::empty_for(group);
        log.create_group(&a, group).unwrap();
        log.add_member(&a, group, me(&b), AuthRole::Writer).unwrap();
        let view = |s: &AuthState| AuthState::from_ops(group, s.ops()).unwrap();
        let k1 = [1u8; 32];
        let mut nodes = vec![
            Node::new(a.clone(), &share, view(&log), vec![k1]),
            Node::new(b, &share, view(&log), vec![k1]),
        ];
        let b_id = nodes[1].member();
        let old_topic = nodes[1].content.1;
        nodes[0].auth.remove_member(&a, group, b_id).unwrap();
        // A's rotation has no envelope for anyone left but A itself.
        let k2 = [2u8; 32];
        nodes[0].ring.push(k2);
        nodes[0].pending = rotation::build_chunks(&a, group, 2, &k2, &[me(&a)], 256).unwrap();
        nodes[1].frozen = true;
        let t0 = Instant::now();
        let mut bus = Bus::default();
        let online = [true, true];
        for i in 0..12u64 {
            round(
                &mut nodes,
                &online,
                &mut bus,
                t0 + Duration::from_secs(10 * i),
            );
        }
        // A never published on the old topic after the move, and left it.
        assert_ne!(nodes[0].content.1, old_topic);
        assert!(nodes[0].draining.is_none());
        assert!(bus
            .heard
            .iter()
            .filter(|(m, _, _)| *m == b_id)
            .all(|(_, h, _)| *h == Heard::Lobby));
    }
}
