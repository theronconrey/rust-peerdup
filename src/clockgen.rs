// SPDX-License-Identifier: MIT
//! The share's clock generation, and the Owner-signed record that starts a
//! new one (wire v7).
//!
//! A vector clock only ever grows, and its entries for other peers are
//! taken on the sender's word: a Writer could announce a clock that puts
//! every member at the largest value an announce may carry, after which
//! nobody's next edit is accepted, for good (INTEGRATION_NOTES.md, "Clock
//! generations"). Nothing a receiver can check tells such a clock from an
//! honest one, so the remedy is to be able to start again.
//!
//! Every clock is in a generation, an entry of its own in the clock
//! (`clock::GENERATION_KEY`, absent for 0), so it is signed with each
//! announce and saved with each version. A node takes announces only from
//! its own generation. An Owner starts the next one with
//! `share-reset-clocks`: it signs a `ClockReset`, and every member that
//! accepts the record drops its clock and starts a new one in that
//! generation with its files as they are. Members whose files are the same
//! merge their new clocks without fetching anything
//! (`daemon::merge_same_files`); where they differ the usual rule applies,
//! and the losing side's changes are kept as conflict copies.
//!
//! The record is sent on the content topic every announce tick, like the
//! share's settings, and kept in `<share>/clock_reset.bin`. Only an Owner's
//! record is accepted, so a Writer that puts a later generation in its own
//! clock is simply not heard.

use crate::auth::{AuthRole, AuthState, MemberId, SIGNATURE_LEN};
use anyhow::{anyhow, Context, Result};
use p2panda_core::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Domain tag of the signed bytes; bump it if their layout changes.
const DOMAIN: &[u8] = b"peerdup-clock-reset-v1";

/// Largest generation accepted. It travels as a clock value, so it has the
/// same bound (`announce::MAX_CLOCK_VALUE`).
pub const MAX_GENERATION: u64 = 1 << 40;

/// Largest `clock_reset.bin` read; a record is about 110 bytes.
const MAX_RECORD_BYTES: usize = 4096;

/// "The share's clocks start again in `generation`", signed by an Owner.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ClockReset {
    pub generation: u64,
    /// The Owner who signed this record.
    pub author: MemberId,
    #[serde(with = "crate::auth::serde_bytes_64")]
    pub signature: [u8; SIGNATURE_LEN],
}

fn signed_bytes(group: &MemberId, generation: u64, author: &MemberId) -> Vec<u8> {
    bincode::serde::encode_to_vec(
        (DOMAIN, group, generation, author),
        bincode::config::standard(),
    )
    .expect("encoding an in-memory clock reset never fails")
}

impl ClockReset {
    pub fn sign(identity: &SigningKey, group: MemberId, generation: u64) -> Self {
        let author = MemberId(*identity.verifying_key().as_bytes());
        let signature = identity
            .sign(&signed_bytes(&group, generation, &author))
            .to_bytes();
        ClockReset {
            generation,
            author,
            signature,
        }
    }

    /// The signature (bound to `group`) and the bounds. Whether the author
    /// may reset the share's clocks is `accept`'s question.
    pub fn verify(&self, group: MemberId) -> Result<()> {
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(anyhow!(
                "clock generation {} is outside 1..={MAX_GENERATION}",
                self.generation
            ));
        }
        let key = VerifyingKey::from_bytes(&self.author.0)
            .map_err(|e| anyhow!("bad clock reset author key: {e:?}"))?;
        let signature = Signature::from_bytes(&self.signature);
        let bytes = signed_bytes(&group, self.generation, &self.author);
        if !key.verify(&bytes, &signature) {
            return Err(anyhow!("clock reset signature does not verify"));
        }
        Ok(())
    }
}

/// The generation `held` puts the share in: 0 without a record.
pub fn generation_of(held: Option<&ClockReset>) -> u64 {
    held.map_or(0, |r| r.generation)
}

/// Whether `incoming` replaces `held`. An error if it doesn't verify or its
/// author isn't a current Owner in `auth` (the receiver's own view at
/// receipt). Otherwise it replaces a record of an earlier generation, and
/// one of the same generation whose author is no longer an Owner: nobody
/// who hasn't accepted that one yet would, so we pass on the one they will.
/// The caller starts new clocks only when the generation went up.
pub fn accept(
    held: Option<&ClockReset>,
    incoming: &ClockReset,
    auth: &AuthState,
    group: MemberId,
) -> Result<bool> {
    incoming.verify(group)?;
    if auth.role_of(group, incoming.author) != Some(AuthRole::Owner) {
        return Err(anyhow!(
            "clock reset signed by {}, who is not an Owner of the share",
            incoming.author.to_hex()
        ));
    }
    Ok(match held {
        None => true,
        Some(h) if h == incoming => false,
        Some(h) => {
            incoming.generation > h.generation
                || (incoming.generation == h.generation
                    && auth.role_of(group, h.author) != Some(AuthRole::Owner))
        }
    })
}

/// The record that starts the generation after `held`'s, signed by
/// `identity`, which must be an Owner.
pub fn next(
    held: Option<&ClockReset>,
    auth: &AuthState,
    group: MemberId,
    identity: &SigningKey,
) -> Result<ClockReset> {
    let me = MemberId(*identity.verifying_key().as_bytes());
    if auth.role_of(group, me) != Some(AuthRole::Owner) {
        return Err(anyhow!("only an Owner of this share can reset its clocks"));
    }
    let generation = generation_of(held) + 1;
    if generation > MAX_GENERATION {
        return Err(anyhow!("the share's clock generations are used up"));
    }
    Ok(ClockReset::sign(identity, group, generation))
}

/// `held` signed again by `identity`, for the same generation, if its
/// author is no longer an Owner and `identity` is one: a member that
/// missed the record would refuse it. `None` when nothing needs doing.
pub fn resign_if_stale(
    held: Option<&ClockReset>,
    auth: &AuthState,
    group: MemberId,
    identity: &SigningKey,
) -> Option<ClockReset> {
    let h = held?;
    if auth.role_of(group, h.author) == Some(AuthRole::Owner) {
        return None;
    }
    let me = MemberId(*identity.verifying_key().as_bytes());
    if auth.role_of(group, me) != Some(AuthRole::Owner) {
        return None;
    }
    Some(ClockReset::sign(identity, group, h.generation))
}

pub fn path(data_dir: &Path, share_id: &str) -> PathBuf {
    crate::data_dir::shares_dir(data_dir)
        .join(share_id)
        .join("clock_reset.bin")
}

/// The share's clock reset record, or `None` if its clocks were never
/// reset. Its signature is checked again.
pub fn load(data_dir: &Path, share_id: &str) -> Result<Option<ClockReset>> {
    let p = path(data_dir, share_id);
    if !p.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&p).with_context(|| format!("reading {p:?}"))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(anyhow!("{p:?} is {} bytes, too large", bytes.len()));
    }
    let (record, _): (ClockReset, _) = bincode::serde::decode_from_slice(
        &bytes,
        bincode::config::standard().with_limit::<MAX_RECORD_BYTES>(),
    )
    .with_context(|| format!("decoding {p:?}"))?;
    record
        .verify(crate::auth::group_id_for(share_id))
        .with_context(|| format!("checking {p:?}"))?;
    Ok(Some(record))
}

/// Write the share's clock reset record (atomically, 0600).
pub fn save(data_dir: &Path, share_id: &str, record: &ClockReset) -> Result<()> {
    let p = path(data_dir, share_id);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create_dir_all {parent:?}"))?;
    }
    let bytes = bincode::serde::encode_to_vec(record, bincode::config::standard())
        .context("encoding the clock reset")?;
    crate::data_dir::write_private_atomic(&p, &bytes).with_context(|| format!("writing {p:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::group_id_for;

    fn me(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    fn setup() -> (MemberId, AuthState, SigningKey, SigningKey) {
        let owner = SigningKey::generate();
        let writer = SigningKey::generate();
        let group = group_id_for("clock-reset-test");
        let mut state = AuthState::empty_for(group);
        state.create_group(&owner, group).unwrap();
        state
            .add_member(&owner, group, me(&writer), AuthRole::Writer)
            .unwrap();
        (group, state, owner, writer)
    }

    #[test]
    fn an_owners_record_is_accepted_and_only_a_later_one_replaces_it() {
        let (group, state, owner, _) = setup();
        let first = next(None, &state, group, &owner).unwrap();
        assert_eq!(first.generation, 1);
        assert!(accept(None, &first, &state, group).unwrap());
        assert!(!accept(Some(&first), &first, &state, group).unwrap());

        let second = next(Some(&first), &state, group, &owner).unwrap();
        assert_eq!(second.generation, 2);
        assert!(accept(Some(&first), &second, &state, group).unwrap());
        // An earlier generation never comes back.
        assert!(!accept(Some(&second), &first, &state, group).unwrap());
        assert_eq!(generation_of(None), 0);
        assert_eq!(generation_of(Some(&second)), 2);
    }

    #[test]
    fn a_writers_or_a_strangers_record_is_refused() {
        let (group, state, _, writer) = setup();
        let stranger = SigningKey::generate();
        assert!(next(None, &state, group, &writer).is_err());
        for signer in [&writer, &stranger] {
            let forged = ClockReset::sign(signer, group, 1);
            forged.verify(group).unwrap();
            let err = accept(None, &forged, &state, group)
                .unwrap_err()
                .to_string();
            assert!(err.contains("not an Owner"), "{err}");
        }
    }

    #[test]
    fn tampering_another_share_or_a_bad_generation_is_refused() {
        let (group, state, owner, _) = setup();
        let mut record = ClockReset::sign(&owner, group, 1);
        record.generation = 2;
        assert!(accept(None, &record, &state, group).is_err());

        let other = group_id_for("another-share");
        let elsewhere = ClockReset::sign(&owner, other, 1);
        assert!(accept(None, &elsewhere, &state, group).is_err());

        for bad in [0, MAX_GENERATION + 1] {
            let err = ClockReset::sign(&owner, group, bad)
                .verify(group)
                .unwrap_err()
                .to_string();
            assert!(err.contains("outside"), "{err}");
        }
        let last = ClockReset::sign(&owner, group, MAX_GENERATION);
        last.verify(group).unwrap();
        let err = next(Some(&last), &state, group, &owner)
            .unwrap_err()
            .to_string();
        assert!(err.contains("used up"), "{err}");
    }

    #[test]
    fn a_current_owners_record_needs_no_signing_again() {
        let (group, state, owner, writer) = setup();
        let record = ClockReset::sign(&owner, group, 3);
        assert!(resign_if_stale(None, &state, group, &owner).is_none());
        assert!(resign_if_stale(Some(&record), &state, group, &owner).is_none());
        // A record whose author is not an Owner here (a Writer stands in for
        // an Owner since removed) is signed again by an Owner, same generation.
        let stale = ClockReset::sign(&writer, group, 3);
        assert!(resign_if_stale(Some(&stale), &state, group, &writer).is_none());
        let again = resign_if_stale(Some(&stale), &state, group, &owner).unwrap();
        assert_eq!(again.generation, 3);
        assert_eq!(again.author, me(&owner));
        // It replaces the stale one at the same generation, and only that.
        assert!(accept(Some(&stale), &again, &state, group).unwrap());
        assert!(!accept(Some(&record), &again, &state, group).unwrap());
    }

    #[test]
    fn the_record_is_saved_and_read_back_checked() {
        let dir =
            std::env::temp_dir().join(format!("peerdup-clockgen-{:016x}", rand::random::<u64>()));
        let share = "clock-reset-test";
        assert!(load(&dir, share).unwrap().is_none());
        let owner = SigningKey::generate();
        let record = ClockReset::sign(&owner, group_id_for(share), 4);
        save(&dir, share, &record).unwrap();
        assert_eq!(load(&dir, share).unwrap(), Some(record.clone()));
        // A record for another share's group does not load as this share's.
        let other = ClockReset::sign(&owner, group_id_for("another-share"), 4);
        save(&dir, share, &other).unwrap();
        assert!(load(&dir, share).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
