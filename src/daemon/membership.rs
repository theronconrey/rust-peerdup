// SPDX-License-Identifier: MIT
//! Applying membership changes: ops, removals, the rotation that follows.

use super::*;

/// Apply an incoming `AuthOps` payload to the share's auth state. Persists
/// the log on disk if any op was newly applied. The `payload` is the parsed
/// `wire::ShareMsg::AuthOps.ops` vector (one chunk of the sender's log).
pub(super) fn apply_auth_ops(
    state: &mut AuthState,
    payload: Vec<Vec<u8>>,
    data_dir: &Path,
    share_id: &str,
) -> Result<usize> {
    let mut applied = 0usize;
    for raw in payload {
        let op = match SignedOp::decode(&raw) {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, share_id = %share_id, "discarding malformed auth op");
                continue;
            }
        };
        match state.apply_remote(op) {
            Ok(true) => applied += 1,
            Ok(false) => {} // duplicate or pending — fine
            Err(e) => {
                tracing::warn!(error = %e, share_id = %share_id, "auth op rejected");
            }
        }
    }
    if applied > 0 {
        auth::save(data_dir, share_id, state)
            .with_context(|| format!("persisting auth.log for share {share_id}"))?;
    }
    Ok(applied)
}

/// What an Owner's share loop does about removals no key covers yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AutoRotate {
    /// No gap, not an Owner, or the gap is a revocation's (its Owner
    /// minted the key with the Remove; it is on its way).
    Nothing,
    /// Another Owner is expected to mint it (or a rotation for a later
    /// epoch is buffered, so the missing one is on its way).
    Wait,
    /// Mint the missing epochs now.
    Now,
}

/// Should this node mint the key a leave needs? Only when its keyring is
/// behind `AuthState::required_epoch`, it is an Owner, the uncovered
/// removals are leaves (`uncovered_removals_are_leaves`), and no rotation
/// for a later epoch is buffered. The designated rotator, the current
/// Owner with the lowest `MemberId`, mints at once; the other Owners only
/// once the gap has lasted `LEAVE_ROTATE_GRACE`. A fork, if two still mint
/// the same epoch, fails closed through the epoch floor. The floor itself
/// is left out: healing a fork stays a manual `share-rotate-key`.
pub(super) fn auto_rotation(
    auth_state: &AuthState,
    group_id: MemberId,
    me: MemberId,
    current_epoch: u64,
    rotation_buffered: bool,
    gap_age: Duration,
) -> AutoRotate {
    let required = auth_state.required_epoch();
    if current_epoch >= required {
        return AutoRotate::Nothing;
    }
    if auth_state.role_of(group_id, me) != Some(AuthRole::Owner) {
        return AutoRotate::Nothing;
    }
    if !auth_state.uncovered_removals_are_leaves(required - current_epoch) {
        return AutoRotate::Nothing;
    }
    if rotation_buffered {
        return AutoRotate::Wait;
    }
    if auth_state.designated_owner(group_id) == Some(me) || gap_age >= LEAVE_ROTATE_GRACE {
        AutoRotate::Now
    } else {
        AutoRotate::Wait
    }
}

/// Mint epochs until the keyring meets `AuthState::required_epoch`, each
/// sent to the other current members like a revocation's. Several leaves
/// before a rotation need several epochs: keys are installed in order.
/// Returns the new epoch.
pub(super) async fn auto_rotate(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
) -> Result<u64> {
    let group_id = auth::group_id_for(&config.id);
    let me = MemberId(*identity.verifying_key().as_bytes());
    let mut others = member_ids(auth_state, group_id);
    others.retain(|m| *m != me);
    others.sort_by_key(|m| m.0);
    let target = auth_state.required_epoch();
    let mut epoch = key.read().await.current_epoch();
    let mut result = Ok(epoch);
    while epoch < target {
        match rotation::mint_and_queue(data_dir, &config.id, identity, group_id, &others) {
            Ok((e, chunks)) => {
                pending_rotations.extend(chunks);
                epoch = e;
                result = Ok(e);
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    // Reload even after a failure part-way: keys.bin may have advanced.
    let fresh = crypto::load_or_create_keyring(data_dir, &config.id)?;
    *key.write().await = fresh;
    result
}

/// Members this node removes now for being idle: the designated Owner at
/// the timeout, any other Owner a grace period later (`idle::limit_for`),
/// each idle by this node's clock (`now`) and by the other members'
/// (`now + offset`, `idle::idle_by_both_clocks`).
#[allow(clippy::too_many_arguments)]
pub(super) fn idle_due(
    auth_state: &AuthState,
    group_id: MemberId,
    me: MemberId,
    seen: &LastSeen,
    timeout: u64,
    now: i64,
    offset: i64,
    timing: &Timing,
) -> Vec<idle::Idle> {
    let designated = auth_state.designated_owner(group_id) == Some(me);
    let limit = idle::limit_for(timeout, designated, timing);
    let rows = idle::activity(auth_state.members(group_id), seen);
    idle::idle_by_both_clocks(&rows, me, limit, now, offset)
}

/// Remove `targets` in one batch, as `share-prune` and the idle timeout
/// do: one signed `Remove` each, then the key epochs those removals need
/// (one per removal, `AuthState::required_epoch`), all minted after every
/// `Remove` is applied, so each new key goes only to the members that
/// remain. That is one rotation pass, never a key sent to a member that
/// the same batch removes, and nothing left for `auto_rotation` to fill
/// (a revocation's gap is never auto-filled anyway). Refused before
/// anything is signed when the keyring is behind: a leave's or another
/// Owner's revocation's key is on its way, and minting now would fork
/// that epoch (`epochs::check_mint`). Shared by the daemon and direct
/// mode. Returns the new epoch and the rotation chunks (also queued in
/// `pending_rotations/`).
pub fn remove_members(
    data_dir: &Path,
    share_id: &str,
    identity: &SigningKey,
    auth_state: &mut AuthState,
    targets: &[MemberId],
    current_epoch: u64,
    epoch_floor: u64,
) -> Result<(u64, Vec<SignedRotation>)> {
    let group_id = auth::group_id_for(share_id);
    if auth_state.is_empty() {
        return Err(anyhow!("share {share_id} has no auth state on disk"));
    }
    auth_state.require_owner(group_id, identity)?;
    let me = MemberId(*identity.verifying_key().as_bytes());
    let mut targets = targets.to_vec();
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return Err(anyhow!("no member to remove"));
    }
    for t in &targets {
        if *t == me {
            return Err(anyhow!("to remove this node from a share, use share-leave"));
        }
        if !auth_state.is_member(group_id, *t) {
            return Err(anyhow!(
                "{} is not a current member of share {share_id}",
                t.to_hex()
            ));
        }
    }
    let n = targets.len() as u64;
    // As for one revocation (`handle_revoke`), for n: the n keys minted
    // below must satisfy the required epoch after the n removals.
    epochs::check_mint(
        current_epoch + n - 1,
        epochs::required(auth_state.required_epoch() + n, epoch_floor),
    )?;
    let mut removed = Ok(());
    for t in &targets {
        if let Err(e) = auth_state.remove_member(identity, group_id, *t) {
            removed = Err(e);
            break;
        }
    }
    // Saved and covered by keys even if a later Remove failed: a Remove
    // without its key would hold the share back (`epochs::may_encrypt`).
    auth::save(data_dir, share_id, auth_state)?;
    let mut remaining = member_ids(auth_state, group_id);
    remaining.retain(|m| *m != me);
    remaining.sort();
    let target = epochs::required(auth_state.required_epoch(), epoch_floor);
    let mut epoch = current_epoch;
    let mut chunks = Vec::new();
    while epoch < target {
        let (e, c) = rotation::mint_and_queue(data_dir, share_id, identity, group_id, &remaining)?;
        epoch = e;
        chunks.extend(c);
    }
    removed?;
    Ok((epoch, chunks))
}

/// `remove_members` from the share loop: the in-memory keyring and the
/// rotation queue follow what it wrote.
#[allow(clippy::too_many_arguments)]
pub(super) async fn remove_members_live(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    targets: &[MemberId],
    epoch_floor: u64,
) -> Result<u64> {
    let current = key.read().await.current_epoch();
    let result = remove_members(
        data_dir,
        &config.id,
        identity,
        auth_state,
        targets,
        current,
        epoch_floor,
    );
    // Reload even after a failure part-way: keys.bin may have advanced.
    let fresh = crypto::load_or_create_keyring(data_dir, &config.id)?;
    *key.write().await = fresh;
    match result {
        Ok((epoch, chunks)) => {
            pending_rotations.extend(chunks);
            Ok(epoch)
        }
        Err(e) => {
            // Whatever was minted before the failure is queued on disk.
            if let Ok(queued) = rotation::load_pending(data_dir, &config.id) {
                *pending_rotations = queued;
            }
            Err(e)
        }
    }
}
