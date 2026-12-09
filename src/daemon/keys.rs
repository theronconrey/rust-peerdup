// SPDX-License-Identifier: MIT
//! Taking in key rotations.

use super::*;

/// Receive-side handler for `ShareMsg::KeyRotation`. Verifies, decrypts,
/// installs the new epoch key, then drains any buffered out-of-order
/// rotations whose dependencies are now satisfied.
// Each argument is a separate piece of per-share state owned by the share
// loop; bundling them into a struct would only move the list.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_key_rotation(
    rotation: SignedRotation,
    auth_state: &AuthState,
    group_id: MemberId,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    rotation_buffer: &mut Vec<SignedRotation>,
    data_dir: &Path,
    share_id: &str,
    epoch_floor: &mut u64,
) -> Result<()> {
    match try_install_rotation(
        &rotation,
        auth_state,
        group_id,
        identity,
        key,
        data_dir,
        share_id,
        epoch_floor,
    )
    .await?
    {
        AppliedOrBuffered::Applied => {
            // Drain buffered rotations whose epochs are now installable.
            drain_rotation_buffer(
                auth_state,
                group_id,
                identity,
                key,
                rotation_buffer,
                data_dir,
                share_id,
                epoch_floor,
            )
            .await;
        }
        AppliedOrBuffered::Idempotent | AppliedOrBuffered::Stale => {}
        AppliedOrBuffered::Buffered => {
            buffer_push(rotation_buffer, rotation);
        }
    }
    Ok(())
}

pub(super) enum AppliedOrBuffered {
    Applied,
    Idempotent,
    Stale,
    Buffered,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn try_install_rotation(
    rotation: &SignedRotation,
    auth_state: &AuthState,
    group_id: MemberId,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    data_dir: &Path,
    share_id: &str,
    epoch_floor: &mut u64,
) -> Result<AppliedOrBuffered> {
    match rotation::verify_and_decrypt(rotation, auth_state, group_id, identity) {
        VerifyOutcome::OkForUs(new_key) => {
            let outcome = crypto::install_epoch_key(data_dir, share_id, rotation.epoch, &new_key)
                .with_context(|| {
                format!(
                    "installing rotation key for share {share_id} at epoch {}",
                    rotation.epoch
                )
            })?;
            match outcome {
                InstallOutcome::Installed => {
                    // Reload the on-disk keyring into the in-memory Arc so
                    // subsequent encrypt/decrypt calls see the new epoch.
                    let fresh =
                        crypto::load_or_create_keyring(data_dir, share_id).with_context(|| {
                            format!("reloading keyring for share {share_id} after install")
                        })?;
                    *key.write().await = fresh;
                    tracing::info!(
                        share_id = %share_id,
                        epoch = rotation.epoch,
                        "installed rotated key"
                    );
                    Ok(AppliedOrBuffered::Applied)
                }
                InstallOutcome::Idempotent => {
                    tracing::debug!(share_id = %share_id, epoch = rotation.epoch,
                        "rotation already installed; ignoring");
                    Ok(AppliedOrBuffered::Idempotent)
                }
                InstallOutcome::Stale => {
                    tracing::debug!(share_id = %share_id, epoch = rotation.epoch,
                        "rotation older than current epoch; ignoring");
                    Ok(AppliedOrBuffered::Stale)
                }
                InstallOutcome::Gap { have, got } => {
                    tracing::info!(share_id = %share_id, have, got,
                        "rotation epoch ahead of local keyring; buffering");
                    Ok(AppliedOrBuffered::Buffered)
                }
                InstallOutcome::Conflict { epoch } => {
                    // Two Owners minted different keys for one epoch (a
                    // concurrent revocation or rotation). One of them may
                    // have gone to a member the other was revoking, so
                    // neither is trusted for new content: the next epoch
                    // is required. Fail closed until an Owner rotates.
                    *epoch_floor = crypto::raise_epoch_floor(data_dir, share_id, epoch + 1)
                        .with_context(|| format!("raising the epoch floor of share {share_id}"))?;
                    tracing::error!(
                        share_id = %share_id,
                        epoch,
                        rotator = %rotation.rotator_pubkey.to_hex(),
                        floor = *epoch_floor,
                        "two different keys for one epoch (concurrent rotations by Owners); \
                         new content waits for a newer key: an Owner should run share-rotate-key"
                    );
                    Ok(AppliedOrBuffered::Idempotent)
                }
            }
        }
        VerifyOutcome::NotForUs => {
            tracing::debug!(share_id = %share_id, epoch = rotation.epoch,
                "rotation has no envelope for us; ignoring");
            Ok(AppliedOrBuffered::Idempotent)
        }
        VerifyOutcome::NotAManager => {
            tracing::warn!(share_id = %share_id, epoch = rotation.epoch,
                rotator = %rotation.rotator_pubkey.to_hex(),
                "rotation rejected: rotator is not a current manager");
            Ok(AppliedOrBuffered::Idempotent)
        }
        VerifyOutcome::BadSignature => {
            tracing::warn!(share_id = %share_id, epoch = rotation.epoch,
                "rotation rejected: bad signature");
            Ok(AppliedOrBuffered::Idempotent)
        }
        VerifyOutcome::DecryptFailed => {
            tracing::warn!(share_id = %share_id, epoch = rotation.epoch,
                "rotation rejected: decrypt failed");
            Ok(AppliedOrBuffered::Idempotent)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn drain_rotation_buffer(
    auth_state: &AuthState,
    group_id: MemberId,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    rotation_buffer: &mut Vec<SignedRotation>,
    data_dir: &Path,
    share_id: &str,
    epoch_floor: &mut u64,
) {
    loop {
        if rotation_buffer.is_empty() {
            return;
        }
        // Try installing the smallest-epoch buffered rotation. If it slots in,
        // remove it and try the next; if it gaps again, leave it and stop.
        rotation_buffer.sort_by_key(|r| r.epoch);
        let candidate = rotation_buffer.remove(0);
        match try_install_rotation(
            &candidate,
            auth_state,
            group_id,
            identity,
            key,
            data_dir,
            share_id,
            epoch_floor,
        )
        .await
        {
            Ok(AppliedOrBuffered::Applied)
            | Ok(AppliedOrBuffered::Idempotent)
            | Ok(AppliedOrBuffered::Stale) => continue,
            Ok(AppliedOrBuffered::Buffered) => {
                // Still gapped; put it back and stop draining.
                buffer_push(rotation_buffer, candidate);
                return;
            }
            Err(e) => {
                tracing::warn!(error = ?e, share_id = %share_id,
                    "buffered rotation install errored; dropping");
                continue;
            }
        }
    }
}

/// Bounded push: drop the oldest (lowest-epoch) entry once the buffer fills.
/// Only a chunk that carries our envelope is ever buffered, and an epoch
/// has one such chunk per rotator, so this dedups by signature.
pub(super) fn buffer_push(buf: &mut Vec<SignedRotation>, rot: SignedRotation) {
    if buf.iter().any(|r| r.signature == rot.signature) {
        return;
    }
    if buf.len() >= ROTATION_BUFFER_CAP {
        buf.sort_by_key(|r| r.epoch);
        buf.remove(0);
    }
    buf.push(rot);
}
