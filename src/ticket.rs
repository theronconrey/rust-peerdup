// SPDX-License-Identifier: MIT
use crate::auth::{group_id_for, AuthState, MemberId, SignedOp};
use crate::crypto::KEY_LEN;
use crate::settings::SignedSettings;
use crate::share::{ShareConfig, ShareRole, ShareTopic};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Largest decoded ticket. A ticket holds the keyring and the whole auth
/// log (about 200 bytes an op), so this is thousands of members.
pub const MAX_TICKET_BYTES: usize = 1024 * 1024;

/// Current ticket schema version. 2 added the auth-log snapshot (Phase 5c);
/// 3 added the inviter's network address; 4 replaced the topic string
/// with the share's random topic secret and a separate name. Older
/// tickets are refused.
pub const TICKET_VERSION: u8 = 4;

/// A share invitation. Contains everything a receiving peer needs to join
/// the share locally: the topic secret (so gossip lines up), the per-share keyring
/// (so the receiver can decrypt content), the auth-log snapshot (so the
/// receiver can replay group membership and recognise themselves as a
/// member), and a suggested role.
///
/// **Warning:** the ticket carries the encryption key in plaintext.
/// Only send tickets over secure channels (Signal, encrypted mail, etc.).
/// Anyone who sees a ticket gains access to the share's content for as long
/// as those keys are valid; rotating the key invalidates older tickets but
/// does not retroactively shut anyone out who already received content
/// under an old epoch.
#[derive(Serialize, Deserialize, Debug)]
pub struct Ticket {
    /// Schema version of the ticket format itself (`TICKET_VERSION`).
    pub version: u8,
    /// Share id. `decode` checks it derives from `topic`.
    pub share_id: String,
    /// The share's name, a label (`share::validate_name`).
    pub name: String,
    /// The share's topic secret (or, for a share made before v4, its
    /// legacy topic string): the share id and gossip topic derive from it.
    pub topic: ShareTopic,
    /// Concatenated 32-byte keys, epoch N's key at index N-1. Same wire
    /// format as `keys.bin` on disk.
    pub keys: Vec<[u8; KEY_LEN]>,
    /// Snapshot of the inviter's auth log at the moment of invitation,
    /// already containing the `Add` op for `invitee_pubkey`. The receiver
    /// replays these to construct their local `AuthState`.
    pub auth_log: Vec<SignedOp>,
    /// Raw 32-byte Ed25519 public key the inviter expects the receiver to
    /// use. Must match the receiver's local `identity.key`; otherwise the
    /// receiver isn't actually a member according to the embedded auth log.
    pub invitee_pubkey: [u8; 32],
    /// Transport role the inviter suggests for this peer (Seed/Leech/Sync).
    /// Distinct from the auth-level role inside `auth_log`.
    pub role: ShareRole,
    /// The inviter's iroh address (node id, home relay, direct addresses)
    /// when its daemon has run, so the joiner can reach it on another
    /// network. Kept as the share's bootstrap peer (`bootstrap.rs`).
    pub inviter_addr: Option<p2panda_net::iroh_endpoint::EndpointAddr>,
    /// The share's settings (the idle timeout), signed by an Owner, so the
    /// joiner sees them before joining. Not in the v4 body: it travels in
    /// `Extras` after it (see there), so tickets stay v4.
    #[serde(skip)]
    pub settings: Option<SignedSettings>,
}

/// Optional fields after a v4 ticket's body, added without a version
/// bump. A build that doesn't know them reads the body and stops
/// (bincode's `decode_from_slice` doesn't require the whole input), so it
/// still joins, without them; a ticket without them is a plain v4 ticket.
#[derive(Serialize, Deserialize, Default)]
struct Extras {
    settings: Option<SignedSettings>,
}

impl Ticket {
    pub fn encode(&self) -> Result<String> {
        let mut bytes = bincode::serde::encode_to_vec(self, bincode::config::standard())
            .context("encoding ticket")?;
        if self.settings.is_some() {
            let extras = Extras {
                settings: self.settings.clone(),
            };
            bytes.extend(
                bincode::serde::encode_to_vec(&extras, bincode::config::standard())
                    .context("encoding ticket extras")?,
            );
        }
        Ok(URL_SAFE_NO_PAD.encode(&bytes))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        // base64 is 4 characters per 3 bytes.
        if s.len() / 4 * 3 > MAX_TICKET_BYTES {
            return Err(anyhow!("ticket is over {MAX_TICKET_BYTES} bytes"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .context("ticket is not valid base64")?;
        let (mut ticket, read): (Ticket, _) = bincode::serde::decode_from_slice(
            &bytes,
            bincode::config::standard().with_limit::<MAX_TICKET_BYTES>(),
        )
        .context("ticket payload is malformed")?;
        if read < bytes.len() {
            let (extras, _): (Extras, _) = bincode::serde::decode_from_slice(
                &bytes[read..],
                bincode::config::standard().with_limit::<MAX_TICKET_BYTES>(),
            )
            .context("ticket's optional fields are malformed")?;
            ticket.settings = extras.settings;
        }
        if ticket.version != TICKET_VERSION {
            return Err(anyhow!(
                "unsupported ticket version: {} (this build expects v{TICKET_VERSION})",
                ticket.version
            ));
        }
        if ticket.keys.is_empty() {
            return Err(anyhow!("ticket has no keys"));
        }
        if ticket.auth_log.is_empty() {
            return Err(anyhow!("ticket has no auth log"));
        }
        // share_id becomes a directory name; it must be the one the topic
        // derives, which also makes it 16 hex characters.
        if ticket.share_id != ticket.topic.share_id() {
            return Err(anyhow!(
                "ticket share id {:?} does not match its topic",
                ticket.share_id
            ));
        }
        crate::share::validate_name(&ticket.name).context("ticket share name")?;
        ticket.role.ensure_encrypted()?;
        Ok(ticket)
    }

    /// Replay and verify the ticket's auth log for `me`, before anything
    /// is written to disk: every op's signature, the group (the first op
    /// must be this share's `Create`), no op left waiting for a missing
    /// dependency, and `me` a member at the end.
    pub fn verified_auth_state(&self, me: MemberId) -> Result<AuthState> {
        if self.invitee_pubkey != me.0 {
            return Err(anyhow!(
                "ticket was issued for a different public key (expected {}, this peer is {}); \
                 ask the inviter to re-run `share invite` with the correct key",
                MemberId(self.invitee_pubkey).to_hex(),
                me.to_hex()
            ));
        }
        let group = group_id_for(&self.share_id);
        let mut state = AuthState::empty_for(group);
        for op in &self.auth_log {
            state.apply_remote(op.clone()).with_context(|| {
                format!("applying auth log op while joining share {}", self.share_id)
            })?;
        }
        if state.pending_len() > 0 {
            return Err(anyhow!(
                "ticket's auth log has {} op(s) with missing dependencies",
                state.pending_len()
            ));
        }
        if !state.is_member(state.group_id(), me) {
            return Err(anyhow!(
                "ticket's auth log does not list us as a member; refusing to join"
            ));
        }
        Ok(state)
    }

    /// The ticket's share settings, checked against the ticket's verified
    /// auth state: signed for this share by a current Owner. An error
    /// refuses the join.
    pub fn verified_settings(&self, auth_state: &AuthState) -> Result<Option<SignedSettings>> {
        let Some(s) = &self.settings else {
            return Ok(None);
        };
        crate::settings::accept(None, s, auth_state, group_id_for(&self.share_id))
            .context("the ticket's share settings")?;
        Ok(Some(s.clone()))
    }
}

/// Write a joined share to disk, after `Ticket::verified_auth_state`
/// passed: keyring, auth log and bootstrap address first, `share.json`
/// last, so the daemon never sees a configured share whose keys or
/// membership are missing. A share directory without `share.json` is the
/// leftover of an interrupted join and is replaced; if any write fails,
/// the directory is removed again.
pub fn install_join(
    data_dir: &std::path::Path,
    ticket: &Ticket,
    auth_state: &AuthState,
    root_path: std::path::PathBuf,
) -> Result<ShareConfig> {
    crate::share::validate_id(&ticket.share_id)?;
    let settings = ticket.verified_settings(auth_state)?;
    let dir = crate::data_dir::shares_dir(data_dir).join(&ticket.share_id);
    if dir.join("share.json").exists() {
        return Err(anyhow!(
            "share {} is already configured locally; remove it first if you want to re-join",
            ticket.share_id
        ));
    }
    if dir.exists() {
        tracing::warn!(share_id = %ticket.share_id, "replacing the leftovers of an interrupted join");
        std::fs::remove_dir_all(&dir).with_context(|| format!("removing {dir:?}"))?;
    }
    let cfg = ShareConfig {
        id: ticket.share_id.clone(),
        name: ticket.name.clone(),
        topic: ticket.topic.clone(),
        root_path,
        role: ticket.role,
        created_at: chrono::Utc::now(),
    };
    let written = (|| -> Result<()> {
        crate::crypto::install_keyring(data_dir, &ticket.share_id, &ticket.keys)?;
        crate::auth::save(data_dir, &ticket.share_id, auth_state)?;
        if let Some(s) = &settings {
            crate::settings::save(data_dir, &ticket.share_id, s)?;
        }
        if let Some(addr) = &ticket.inviter_addr {
            crate::bootstrap::save_share_bootstrap(data_dir, &ticket.share_id, addr)?;
        }
        cfg.save(data_dir)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e.context(format!("writing share {}", ticket.share_id)));
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{group_id_for, AuthRole, AuthState, MemberId};
    use crate::share::TopicSecret;
    use p2panda_core::SigningKey;

    fn demo() -> ShareTopic {
        ShareTopic::Secret(TopicSecret::from_bytes([42u8; 32]))
    }

    fn make_log() -> (SigningKey, SigningKey, Vec<SignedOp>) {
        make_log_for(&demo())
    }

    fn make_log_for(topic: &ShareTopic) -> (SigningKey, SigningKey, Vec<SignedOp>) {
        let alice = SigningKey::generate();
        let bob = SigningKey::generate();
        let group = group_id_for(&topic.share_id());
        let mut state = AuthState::empty_for(group);
        state.create_group(&alice, group).unwrap();
        state
            .add_member(
                &alice,
                group,
                MemberId(*bob.verifying_key().as_bytes()),
                AuthRole::Writer,
            )
            .unwrap();
        (alice, bob, state.ops().to_vec())
    }

    #[test]
    fn round_trip() {
        let (_alice, bob, log) = make_log();
        let t = Ticket {
            version: TICKET_VERSION,
            share_id: demo().share_id(),
            name: "demo".into(),
            topic: demo(),
            keys: vec![[1u8; KEY_LEN], [2u8; KEY_LEN]],
            auth_log: log.clone(),
            invitee_pubkey: *bob.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: None,
            settings: None,
        };
        let s = t.encode().unwrap();
        let back = Ticket::decode(&s).unwrap();
        assert_eq!(back.share_id, t.share_id);
        assert_eq!(back.name, t.name);
        assert_eq!(back.topic, t.topic);
        assert_eq!(back.keys, t.keys);
        assert_eq!(back.role, t.role);
        assert_eq!(back.invitee_pubkey, t.invitee_pubkey);
        assert_eq!(back.auth_log.len(), log.len());
        // Signatures survive the round-trip.
        for op in &back.auth_log {
            op.verify().unwrap();
        }
    }

    fn ticket_with(log: Vec<SignedOp>, invitee: &SigningKey) -> Ticket {
        Ticket {
            version: TICKET_VERSION,
            share_id: demo().share_id(),
            name: "demo".into(),
            topic: demo(),
            keys: vec![[1u8; KEY_LEN]],
            auth_log: log,
            invitee_pubkey: *invitee.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: None,
            settings: None,
        }
    }

    fn me(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    #[test]
    fn settings_ride_after_the_v4_body() {
        use crate::settings::{SignedSettings, DAY};
        let (alice, bob, log) = make_log();
        let group = group_id_for(&demo().share_id());
        let mut t = ticket_with(log, &bob);
        let plain = t.encode().unwrap();
        t.settings = Some(SignedSettings::sign(&alice, group, 2, Some(30 * DAY)));
        let with = t.encode().unwrap();
        // Without settings, the bytes are a plain v4 ticket.
        assert!(Ticket::decode(&plain).unwrap().settings.is_none());
        let back = Ticket::decode(&with).unwrap();
        assert_eq!(back.settings, t.settings);
        let state = back.verified_auth_state(me(&bob)).unwrap();
        assert_eq!(back.verified_settings(&state).unwrap(), t.settings);

        // A build that doesn't know the extras reads the body and stops.
        let raw = URL_SAFE_NO_PAD.decode(&with).unwrap();
        let (old, read): (Ticket, _) =
            bincode::serde::decode_from_slice(&raw, bincode::config::standard()).unwrap();
        assert!(read < raw.len());
        assert_eq!(old.share_id, t.share_id);
        assert_eq!(old.keys, t.keys);

        // Settings signed by a non-Owner (here Bob, a Writer) refuse the join.
        t.settings = Some(SignedSettings::sign(&bob, group, 3, None));
        let back = Ticket::decode(&t.encode().unwrap()).unwrap();
        let state = back.verified_auth_state(me(&bob)).unwrap();
        assert!(back.verified_settings(&state).is_err());

        // Garbage after the body is refused.
        let mut junk = URL_SAFE_NO_PAD.decode(&plain).unwrap();
        junk.extend([1u8, 0xff, 0xff, 0xff]);
        assert!(Ticket::decode(&URL_SAFE_NO_PAD.encode(&junk)).is_err());
    }

    #[test]
    fn join_verifies_the_auth_log_for_us() {
        let (alice, bob, log) = make_log();
        let state = ticket_with(log.clone(), &bob)
            .verified_auth_state(me(&bob))
            .unwrap();
        assert!(state.is_member(state.group_id(), me(&alice)));
        assert!(state.is_member(state.group_id(), me(&bob)));

        // Issued for someone else.
        let carol = SigningKey::generate();
        let err = ticket_with(log.clone(), &bob)
            .verified_auth_state(me(&carol))
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("different public key"), "{err}");

        // A log for another share's group.
        let other = ShareTopic::Secret(TopicSecret::generate());
        let (_, other_bob, other_log) = make_log_for(&other);
        assert!(ticket_with(other_log, &other_bob)
            .verified_auth_state(me(&other_bob))
            .is_err());

        // A log that never adds us.
        let err = ticket_with(log[..1].to_vec(), &bob)
            .verified_auth_state(me(&bob))
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("not list us"), "{err}");

        // A log missing its Create: the Add waits forever.
        let err = ticket_with(log[1..].to_vec(), &bob)
            .verified_auth_state(me(&bob))
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("missing dependencies"), "{err}");
    }

    #[test]
    fn rejects_oversize_tickets() {
        let huge = "A".repeat(MAX_TICKET_BYTES / 3 * 4 + 8);
        let err = Ticket::decode(&huge).unwrap_err().to_string();
        assert!(err.contains("over"), "{err}");
    }

    #[test]
    fn rejects_bad_base64() {
        assert!(Ticket::decode("!!!not base64!!!").is_err());
    }

    #[test]
    fn rejects_old_version() {
        // Construct a malformed payload that claims version 1.
        let (_alice, bob, log) = make_log();
        let mut t = Ticket {
            version: 1,
            share_id: demo().share_id(),
            name: "demo".into(),
            topic: demo(),
            keys: vec![[1u8; KEY_LEN]],
            auth_log: log,
            invitee_pubkey: *bob.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: None,
            settings: None,
        };
        let s = t.encode().unwrap();
        let err = Ticket::decode(&s).unwrap_err().to_string();
        assert!(err.contains("unsupported ticket version"), "got: {err}");
        // Sanity: bumping to current version makes it accept.
        t.version = TICKET_VERSION;
        assert!(Ticket::decode(&t.encode().unwrap()).is_ok());
    }

    #[test]
    fn rejects_share_id_that_does_not_match_topic() {
        let (_alice, bob, log) = make_log();
        let t = Ticket {
            version: TICKET_VERSION,
            share_id: "../../../../tmp/evil".into(),
            name: "demo".into(),
            topic: demo(),
            keys: vec![[7u8; KEY_LEN]],
            auth_log: log,
            invitee_pubkey: *bob.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: None,
            settings: None,
        };
        let err = Ticket::decode(&t.encode().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match its topic"), "{err}");
    }

    #[test]
    fn inviter_address_survives_the_round_trip() {
        let (_alice, bob, log) = make_log();
        let id = iroh::PublicKey::from_bytes(bob.verifying_key().as_bytes()).unwrap();
        let addr = p2panda_net::iroh_endpoint::EndpointAddr::new(id)
            .with_relay_url(crate::bootstrap::default_relay_urls()[0].clone());
        let t = Ticket {
            version: TICKET_VERSION,
            share_id: demo().share_id(),
            name: "demo".into(),
            topic: demo(),
            keys: vec![[3u8; KEY_LEN]],
            auth_log: log,
            invitee_pubkey: *bob.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: Some(addr.clone()),
            settings: None,
        };
        let back = Ticket::decode(&t.encode().unwrap()).unwrap();
        assert_eq!(back.inviter_addr, Some(addr));
    }

    fn v4(topic: ShareTopic, share_id: String, name: &str) -> Ticket {
        let (_alice, bob, log) = make_log_for(&topic);
        Ticket {
            version: TICKET_VERSION,
            share_id,
            name: name.into(),
            topic,
            keys: vec![[5u8; KEY_LEN]],
            auth_log: log,
            invitee_pubkey: *bob.verifying_key().as_bytes(),
            role: ShareRole::Sync,
            inviter_addr: None,
            settings: None,
        }
    }

    #[test]
    fn v4_carries_the_secret_and_checks_the_id_against_it() {
        let secret = ShareTopic::Secret(TopicSecret::generate());
        let t = v4(secret.clone(), secret.share_id(), "photos");
        let back = Ticket::decode(&t.encode().unwrap()).unwrap();
        assert_eq!(back.topic, secret);
        assert_eq!(back.topic.gossip_topic(), secret.gossip_topic());

        // Another share's id with this secret (or the other way round).
        let other = TopicSecret::generate();
        let err = Ticket::decode(
            &v4(secret.clone(), other.share_id(), "photos")
                .encode()
                .unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not match its topic"), "{err}");
        // The id a legacy topic of the same name would have.
        let legacy_id = ShareTopic::Legacy("photos".into()).share_id();
        assert!(Ticket::decode(&v4(secret, legacy_id, "photos").encode().unwrap()).is_err());
    }

    #[test]
    fn legacy_shares_can_still_be_invited_to() {
        let legacy = ShareTopic::Legacy("old-share".into());
        let t = v4(legacy.clone(), legacy.share_id(), "old-share");
        let back = Ticket::decode(&t.encode().unwrap()).unwrap();
        assert_eq!(back.topic, legacy);
        assert_eq!(
            back.share_id,
            blake3::hash(b"old-share").to_hex().as_str()[..16]
        );
    }

    #[test]
    fn a_hostile_name_is_refused() {
        let secret = ShareTopic::Secret(TopicSecret::generate());
        let t = v4(secret.clone(), secret.share_id(), "\u{1b}]0;owned\u{7}");
        let err = Ticket::decode(&t.encode().unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("control characters"), "{err:#}");
    }

    #[test]
    fn a_v3_ticket_is_refused() {
        let secret = ShareTopic::Secret(TopicSecret::generate());
        let mut t = v4(secret.clone(), secret.share_id(), "photos");
        t.version = 3;
        let err = Ticket::decode(&t.encode().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported ticket version"), "{err}");
    }

    /// A ticket is pasted in by the user and may come from anyone. Whatever
    /// its bytes, `decode` returns a ticket or an error, and a ticket that
    /// decodes still goes through the auth-log replay without a panic.
    #[test]
    fn mutated_tickets_never_panic_the_decoder() {
        use crate::testrand::Rng;
        let (_alice, bob, log) = make_log();
        let valid = ticket_with(log, &bob).encode().unwrap();
        assert!(Ticket::decode(&valid).is_ok());
        let raw = URL_SAFE_NO_PAD.decode(&valid).unwrap();
        for seed in 1..=2000u64 {
            let mut rng = Rng::new(seed);
            let mut bytes = raw.clone();
            match rng.below(3) {
                0 => {
                    let i = rng.below(bytes.len());
                    let bit = rng.below(8);
                    bytes[i] ^= 1u8 << bit;
                }
                1 => {
                    let keep = rng.below(bytes.len());
                    bytes.truncate(keep);
                }
                _ => {
                    let n = 1 + rng.below(64);
                    let noise = rng.bytes(n);
                    bytes.extend(noise);
                }
            }
            if let Ok(ticket) = Ticket::decode(&URL_SAFE_NO_PAD.encode(&bytes)) {
                let _ = ticket.verified_auth_state(me(&bob));
            }
        }
    }
}
