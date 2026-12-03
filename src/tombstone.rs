// SPDX-License-Identifier: MIT
//! What a node keeps of a share it has left, until a member confirms it.
//!
//! `share-leave` deletes the share's state here as `share-remove` does
//! (config, keys, auth log, blob cache, version state, the `.peerdup`
//! shadow) and keeps only a tombstone in `<data_dir>/leaving/<id>/`:
//!
//! - `tombstone.json` (0600): the share's config, for its id, name, folder
//!   and topic (the secret that derives its gossip topic); the members at
//!   the time of the leave, the only nodes whose confirmation counts; and
//!   the inviter's address from the ticket, the one peer address kept on
//!   disk (the rest come from discovery);
//! - `auth.log` (0600): our signed `Remove` and the ops it depends on, so
//!   a member that missed some of them can still apply it.
//!
//! The daemon joins the share's topics and sends those ops every announce
//! tick, and nothing else: all of them on the content topic of the epoch it
//! left in (recorded here, since the keys are gone), and only its own
//! `Remove` on the lobby (`topics.rs`), until a member's members-only gate tells it, over an
//! authenticated connection, that it no longer lists this node in the
//! share (`access::removal_notices`). Then the tombstone is deleted. There
//! is no timer: it survives restarts and waits as long as it takes.

use crate::auth::{self, AuthState, MemberId};
use crate::data_dir;
use crate::share::{self, ShareConfig};
use crate::topics::{self, TopicId};
use anyhow::{anyhow, Context, Result};
use p2panda_net::iroh_endpoint::EndpointAddr;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tombstone {
    pub share: ShareConfig,
    /// Members (hex) when we left, us excluded.
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<EndpointAddr>,
    /// The content topic of the key epoch current when we left
    /// (`topics::content_topic`): where the members were. `None` in a
    /// tombstone from before epoch topics; it then sends on the lobby only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_topic: Option<TopicId>,
}

impl Tombstone {
    pub fn member_ids(&self) -> Vec<MemberId> {
        self.members
            .iter()
            .filter_map(|m| MemberId::from_hex(m).ok())
            .collect()
    }
}

fn root(data_dir: &Path) -> PathBuf {
    data_dir.join("leaving")
}

fn dir(data_dir: &Path, id: &str) -> PathBuf {
    root(data_dir).join(id)
}

pub fn exists(data_dir: &Path, id: &str) -> bool {
    share::validate_id(id).is_ok() && dir(data_dir, id).join("tombstone.json").exists()
}

/// Write the tombstone of `config`'s share, whose auth state already holds
/// `me`'s own `Remove`. Written to a temporary directory and renamed into
/// place, so a tombstone is either whole or absent.
pub fn create(
    data_dir: &Path,
    config: &ShareConfig,
    auth_state: &AuthState,
    me: MemberId,
) -> Result<Tombstone> {
    share::validate_id(&config.id)?;
    let removal = auth_state
        .self_removal_of(me)
        .ok_or_else(|| anyhow!("no Remove of this node in share {}", config.id))?;
    let group = auth::group_id_for(&config.id);
    let tomb = Tombstone {
        share: config.clone(),
        members: auth_state
            .members(group)
            .into_iter()
            .filter(|(m, _)| *m != me)
            .map(|(m, _)| m.to_hex())
            .collect(),
        bootstrap: crate::bootstrap::load_share_bootstrap(data_dir, &config.id),
        content_topic: if crate::crypto::has_keyring(data_dir, &config.id) {
            let ring = crate::crypto::load_or_create_keyring(data_dir, &config.id)?;
            Some(topics::content_topic(&config.topic, ring.current_key()))
        } else {
            None
        },
    };
    let final_dir = dir(data_dir, &config.id);
    let tmp = root(data_dir).join(format!("{}.tmp", config.id));
    if tmp.exists() {
        fs::remove_dir_all(&tmp).with_context(|| format!("removing {tmp:?}"))?;
    }
    fs::create_dir_all(&tmp).with_context(|| format!("create_dir_all {tmp:?}"))?;
    let json = serde_json::to_vec_pretty(&tomb)?;
    data_dir::write_private_atomic(&tmp.join("tombstone.json"), &json)
        .with_context(|| format!("writing the tombstone in {tmp:?}"))?;
    auth::save_ops_to(&tmp.join("auth.log"), &auth_state.causal_past(removal))?;
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir).with_context(|| format!("removing {final_dir:?}"))?;
    }
    fs::rename(&tmp, &final_dir).with_context(|| format!("renaming {tmp:?}"))?;
    Ok(tomb)
}

/// The tombstone of share `id` and the ops it sends (signatures checked).
pub fn load(data_dir: &Path, id: &str) -> Result<(Tombstone, AuthState)> {
    share::validate_id(id)?;
    let d = dir(data_dir, id);
    let bytes = fs::read(d.join("tombstone.json")).with_context(|| format!("reading {d:?}"))?;
    let tomb: Tombstone = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding the tombstone in {d:?}"))?;
    if tomb.share.id != id {
        return Err(anyhow!("tombstone in {d:?} is for share {}", tomb.share.id));
    }
    let ops = auth::load_from(&d.join("auth.log"), id)?;
    if ops.is_empty() {
        return Err(anyhow!("tombstone in {d:?} has no auth ops"));
    }
    Ok((tomb, ops))
}

/// Every tombstone here. One that can't be read is logged and skipped.
pub fn load_all(data_dir: &Path) -> Vec<(Tombstone, AuthState)> {
    let Ok(entries) = fs::read_dir(root(data_dir)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let id = entry.file_name().to_string_lossy().into_owned();
        if share::validate_id(&id).is_err() {
            continue;
        }
        match load(data_dir, &id) {
            Ok(t) => out.push(t),
            Err(e) => {
                tracing::error!(share_id = %id, "can't read the tombstone of a share being left: {e:#}")
            }
        }
    }
    out.sort_by(|a, b| a.0.share.id.cmp(&b.0.share.id));
    out
}

pub fn remove(data_dir: &Path, id: &str) -> Result<()> {
    share::validate_id(id)?;
    let d = dir(data_dir, id);
    fs::remove_dir_all(&d).with_context(|| format!("removing {d:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthRole;
    use crate::share::ShareRole;
    use p2panda_core::SigningKey;

    #[test]
    fn a_tombstone_keeps_the_remove_its_deps_and_who_may_confirm() {
        let dd = std::env::temp_dir().join(format!("peerdup-tomb-{:016x}", rand::random::<u64>()));
        let (alice, bob, carol) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        let me_of = |k: &SigningKey| MemberId(*k.verifying_key().as_bytes());
        let config = ShareConfig::create("t".into(), dd.join("root"), ShareRole::Sync).unwrap();
        let group = auth::group_id_for(&config.id);
        let mut state = AuthState::empty_for(group);
        state.create_group(&alice, group).unwrap();
        state
            .add_member(&alice, group, me_of(&bob), AuthRole::Writer)
            .unwrap();
        state.leave(&bob, group).unwrap();
        // Concurrent with nothing, but after the leave: not in its past.
        state
            .add_member(&alice, group, me_of(&carol), AuthRole::Reader)
            .unwrap();

        assert!(!exists(&dd, &config.id));
        let ring = crate::crypto::load_or_create_keyring(&dd, &config.id).unwrap();
        let content = topics::content_topic(&config.topic, ring.current_key());
        create(&dd, &config, &state, me_of(&bob)).unwrap();
        assert!(exists(&dd, &config.id));
        let (tomb, ops) = load(&dd, &config.id).unwrap();
        assert_eq!(tomb.share.topic, config.topic);
        assert_eq!(tomb.content_topic, Some(content));
        assert_eq!(tomb.share.root_path, config.root_path);
        let mut members = tomb.member_ids();
        members.sort();
        let mut want = vec![me_of(&alice), me_of(&carol)];
        want.sort();
        assert_eq!(members, want);
        assert_eq!(ops.ops().len(), 3, "Create, Add bob, bob's Remove");
        assert!(ops.has_left(group, me_of(&bob)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(dir(&dd, &config.id).join("tombstone.json")), 0o600);
            assert_eq!(mode(dir(&dd, &config.id).join("auth.log")), 0o600);
        }
        assert_eq!(load_all(&dd).len(), 1);
        remove(&dd, &config.id).unwrap();
        assert!(!exists(&dd, &config.id));
        assert!(load_all(&dd).is_empty());
        let _ = fs::remove_dir_all(&dd);
    }
}
