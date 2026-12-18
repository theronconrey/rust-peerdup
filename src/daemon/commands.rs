// SPDX-License-Identifier: MIT
//! Commands the CLI and D-Bus send to a running share.

use super::*;

/// Command sent from an IPC handler into the running share task. Each variant
/// pairs a request with a `oneshot::Sender` for the reply, so per-share state
/// (auth log, keyring, pending rotations) only mutates inside the share loop's
/// own stack — no cross-task locking on the per-share data.
pub enum ShareCommand {
    Invite {
        invitee: MemberId,
        auth_role: AuthRole,
        suggested_role: ShareRole,
        reply: oneshot::Sender<Result<String /* base64 ticket */>>,
    },
    Revoke {
        target: MemberId,
        reply: oneshot::Sender<Result<u64 /* new_epoch */>>,
    },
    RotateKey {
        reply: oneshot::Sender<Result<u64 /* new_epoch */>>,
    },
    /// Start the share's clocks again in the next generation
    /// (`clockgen.rs`). Owners only.
    ResetClocks {
        reply: oneshot::Sender<Result<u64 /* new generation */>>,
    },
    Members {
        reply: oneshot::Sender<Result<Vec<(MemberId, AuthRole)>>>,
    },
    /// The share's status, for a person. Answered by the share loop
    /// itself (`ShareLoop::on_command`), which holds what it is made from.
    Status {
        reply: oneshot::Sender<Result<ShareStatus>>,
    },
    /// Pause or resume the share. Answered by the share loop itself
    /// (`ShareLoop::set_paused`).
    SetPaused {
        paused: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Set the share's idle timeout (`None`: off). Owners only.
    SetIdleTimeout {
        secs: Option<u64>,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Every member with its role and last-seen time.
    Activity {
        reply: oneshot::Sender<Result<Vec<MemberActivity>>>,
    },
    /// Remove `members` in one batch with one rotation pass, if each is
    /// still idle for longer than `idle` seconds (`share-prune`).
    Prune {
        idle: u64,
        members: Vec<MemberId>,
        /// Go ahead even if this node's clock looks wrong (`share-prune
        /// --yes --ignore-clock`).
        ignore_clock: bool,
        reply: oneshot::Sender<Result<u64 /* new_epoch */>>,
    },
    /// This node's clock by the other members' (`skew.rs`).
    Clock {
        reply: oneshot::Sender<Result<Estimate>>,
    },
    /// Leave the share: author our own `Remove`, replace the share's state
    /// with a tombstone, and send the `Remove` until a member confirms it.
    Leave {
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// What the share loop does after a command.
pub(super) enum AfterCommand {
    Continue,
    /// Shutdown: stop the share task.
    Exit,
    /// Left: the tombstone replaced the share's state; send it until a
    /// member confirms. Carries the confirmation subscription, taken
    /// before anything was sent.
    Leave(tokio::sync::broadcast::Receiver<(MemberId, String)>),
}

/// Dispatch a `ShareCommand` against the share-loop's owned state.
pub(super) async fn handle_share_command(
    cmd: ShareCommand,
    access: &Access,
    ctx: &ShareCtx,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    epoch_floor: u64,
    idle_state: &mut IdleState,
) -> AfterCommand {
    let (config, data_dir, identity, _) = ctx.parts();
    match cmd {
        ShareCommand::Invite {
            invitee,
            auth_role,
            suggested_role,
            reply,
        } => {
            let result = handle_invite(
                ctx,
                auth_state,
                invitee,
                auth_role,
                suggested_role,
                epoch_floor,
                &mut idle_state.settings,
            )
            .await;
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::SetIdleTimeout { secs, reply } => {
            let group_id = auth::group_id_for(&config.id);
            let result = settings::set_idle_timeout(
                auth_state,
                group_id,
                identity,
                idle_state.settings.as_ref(),
                secs,
            )
            .and_then(|s| {
                settings::save(data_dir, &config.id, &s)?;
                Ok(s)
            });
            let result = result.map(|s| {
                tracing::info!(share_id = %config.id,
                    idle_timeout = %settings::describe(s.idle_timeout_secs),
                    "changed the share's idle timeout; sending it to the members");
                idle_state.settings = Some(s);
            });
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::Activity { reply } => {
            let group_id = auth::group_id_for(&config.id);
            let rows = idle::activity(auth_state.members(group_id), &idle_state.seen);
            let _ = reply.send(Ok(rows));
            AfterCommand::Continue
        }
        ShareCommand::Clock { reply } => {
            let group_id = auth::group_id_for(&config.id);
            let me = MemberId(*identity.verifying_key().as_bytes());
            let _ = reply.send(Ok(idle_state.clock_estimate(auth_state, group_id, me)));
            AfterCommand::Continue
        }
        ShareCommand::Prune {
            idle: limit,
            members,
            ignore_clock,
            reply,
        } => {
            let group_id = auth::group_id_for(&config.id);
            let me = MemberId(*identity.verifying_key().as_bytes());
            let clock = idle_state.clock_estimate(auth_state, group_id, me);
            let result = handle_prune(
                ctx,
                auth_state,
                pending_rotations,
                &idle_state.seen,
                limit,
                &members,
                PruneClock {
                    estimate: clock,
                    ignore: ignore_clock,
                    now: skew::wall_now(),
                },
                epoch_floor,
            )
            .await;
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::Revoke { target, reply } => {
            let result =
                handle_revoke(ctx, auth_state, pending_rotations, target, epoch_floor).await;
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::RotateKey { reply } => {
            let result = handle_rotate_key(ctx, auth_state, pending_rotations, epoch_floor).await;
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::ResetClocks { reply } => {
            // Only the record is made here. The share loop takes it up as
            // soon as this returns (`sync_loop`, after a command), and
            // starts the new clock.
            let group_id = auth::group_id_for(&config.id);
            let result = clockgen::load(data_dir, &config.id)
                .and_then(|held| clockgen::next(held.as_ref(), auth_state, group_id, identity))
                .and_then(|record| {
                    clockgen::save(data_dir, &config.id, &record)?;
                    Ok(record.generation)
                });
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::Members { reply } => {
            let group_id = auth::group_id_for(&config.id);
            let mut members = auth_state.members(group_id);
            members.sort_by_key(|(m, _)| m.0);
            let _ = reply.send(Ok(members));
            AfterCommand::Continue
        }
        ShareCommand::Status { reply } => {
            // `ShareLoop::on_command` answers this before it gets here.
            let _ = reply.send(Err(anyhow!("status is answered by the share loop")));
            AfterCommand::Continue
        }
        ShareCommand::SetPaused { reply, .. } => {
            // As `Status`.
            let _ = reply.send(Err(anyhow!("pausing is done by the share loop")));
            AfterCommand::Continue
        }
        ShareCommand::Leave { reply } => {
            let notices = access.removal_notices();
            let result = leave_share(data_dir, config, identity, auth_state).map(|_| ());
            let ok = result.is_ok();
            let _ = reply.send(result);
            if ok {
                AfterCommand::Leave(notices)
            } else {
                AfterCommand::Continue
            }
        }
        ShareCommand::Shutdown { reply } => {
            let _ = reply.send(());
            AfterCommand::Exit
        }
    }
}

/// Answer a command for a share being left: only Shutdown is honoured
/// (returns `true`); Leave is already under way; everything else is
/// refused.
pub(super) fn reply_while_leaving(cmd: ShareCommand, share_id: &str) -> bool {
    let leaving =
        || anyhow!("this node has left share {share_id}; it is waiting to reach a member");
    match cmd {
        ShareCommand::Invite { reply, .. } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Revoke { reply, .. }
        | ShareCommand::RotateKey { reply }
        | ShareCommand::ResetClocks { reply }
        | ShareCommand::Prune { reply, .. } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::SetIdleTimeout { reply, .. } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Activity { reply } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Clock { reply } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Members { reply } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Status { reply } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::SetPaused { reply, .. } => {
            let _ = reply.send(Err(leaving()));
        }
        ShareCommand::Leave { reply } => {
            let _ = reply.send(Ok(()));
        }
        ShareCommand::Shutdown { reply } => {
            let _ = reply.send(());
            return true;
        }
    }
    false
}

pub(super) async fn handle_invite(
    ctx: &ShareCtx,
    auth_state: &mut AuthState,
    invitee: MemberId,
    auth_role: AuthRole,
    suggested_role: ShareRole,
    epoch_floor: u64,
    share_settings: &mut Option<SignedSettings>,
) -> Result<String> {
    let (config, data_dir, identity, key) = ctx.parts();
    suggested_role.ensure_encrypted()?;
    let group_id = auth::group_id_for(&config.id);
    if auth_state.is_empty() {
        return Err(anyhow!(
            "share {} has no auth state on disk; can only invite from the creator's machine",
            config.id
        ));
    }
    auth_state.require_owner(group_id, identity)?;
    epochs::check_invite(
        key.read().await.current_epoch(),
        epochs::required(auth_state.required_epoch(), epoch_floor),
    )?;
    if auth_state.is_member(group_id, invitee) {
        return Err(anyhow!(
            "{} is already a member of share {}",
            invitee.to_hex(),
            config.id
        ));
    }
    auth_state.add_member(identity, group_id, invitee, auth_role)?;
    auth::save(data_dir, &config.id, auth_state)?;
    // The settings travel in the ticket; the joiner refuses a record whose
    // author is no longer an Owner, so sign such a one again first.
    if let Some(again) =
        settings::resign_if_stale(share_settings.as_ref(), auth_state, group_id, identity)
    {
        settings::save(data_dir, &config.id, &again)?;
        *share_settings = Some(again);
    }

    let exported = {
        let k = key.read().await;
        k.export_keys()
    };
    let ticket = Ticket {
        version: TICKET_VERSION,
        share_id: config.id.clone(),
        name: config.name.clone(),
        topic: config.topic.clone(),
        keys: exported,
        auth_log: auth_state.ops().to_vec(),
        invitee_pubkey: invitee.0,
        role: suggested_role,
        inviter_addr: crate::bootstrap::load_own_addr(data_dir),
        settings: share_settings.clone(),
    };
    let _ = ticket::TICKET_VERSION; // touch to keep the import live
    ticket.encode()
}

pub(super) async fn handle_revoke(
    ctx: &ShareCtx,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    target: MemberId,
    epoch_floor: u64,
) -> Result<u64> {
    let (config, data_dir, identity, key) = ctx.parts();
    let group_id = auth::group_id_for(&config.id);
    if auth_state.is_empty() {
        return Err(anyhow!("share {} has no auth state on disk", config.id));
    }
    auth_state.require_owner(group_id, identity)?;
    if target == MemberId(*identity.verifying_key().as_bytes()) {
        return Err(anyhow!("to remove this node from a share, use share-leave"));
    }
    if !auth_state.is_member(group_id, target) {
        return Err(anyhow!(
            "{} is not a current member of share {}",
            target.to_hex(),
            config.id
        ));
    }
    // The key minted below must satisfy the required epoch after this
    // removal; checked before the Remove is authored, so a refusal leaves
    // no removal without its rotation.
    epochs::check_mint(
        key.read().await.current_epoch(),
        epochs::required(auth_state.required_epoch() + 1, epoch_floor),
    )?;
    auth_state.remove_member(identity, group_id, target)?;
    auth::save(data_dir, &config.id, auth_state)?;

    let mut remaining: Vec<MemberId> = auth_state
        .members(group_id)
        .into_iter()
        .map(|(m, _role)| m)
        .filter(|m| *m != target)
        .collect();
    remaining.sort_by_key(|m| m.0);

    let (new_epoch, chunks) =
        rotation::mint_and_queue(data_dir, &config.id, identity, group_id, &remaining)?;
    // Reload the in-memory keyring so encrypt/decrypt sees the new epoch.
    {
        let fresh = crypto::load_or_create_keyring(data_dir, &config.id)?;
        *key.write().await = fresh;
    }
    // Live broadcasting: append to the in-memory queue so the next announce
    // tick picks it up (no daemon restart needed).
    pending_rotations.extend(chunks);

    Ok(new_epoch)
}

/// Rotate the share key without revoking anyone. Owners only, and the new
/// key is sent to every other member, like a revocation's: before, the
/// key stayed on this machine, so after the share loop re-encrypted its
/// current version under it (it does that whenever the keyring advances)
/// no other member could read the share.
pub(super) async fn handle_rotate_key(
    ctx: &ShareCtx,
    auth_state: &AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    epoch_floor: u64,
) -> Result<u64> {
    let (config, data_dir, identity, key) = ctx.parts();
    let group_id = auth::group_id_for(&config.id);
    auth_state.require_owner(group_id, identity)?;
    epochs::check_mint(
        key.read().await.current_epoch(),
        epochs::required(auth_state.required_epoch(), epoch_floor),
    )?;
    let me = MemberId(*identity.verifying_key().as_bytes());
    let mut others = member_ids(auth_state, group_id);
    others.retain(|m| *m != me);
    others.sort_by_key(|m| m.0);
    let (new_epoch, chunks) =
        rotation::mint_and_queue(data_dir, &config.id, identity, group_id, &others)?;
    let fresh = crypto::load_or_create_keyring(data_dir, &config.id)?;
    *key.write().await = fresh;
    pending_rotations.extend(chunks);
    Ok(new_epoch)
}

/// How `share-prune` treats this node's clock.
#[derive(Debug, Clone, Copy)]
pub(super) struct PruneClock {
    pub(super) estimate: Estimate,
    /// `--ignore-clock`: go ahead even if the clock looks wrong.
    pub(super) ignore: bool,
    /// This node's wall clock.
    pub(super) now: i64,
}

/// `share-prune`: remove `members` in one batch if each is still idle for
/// longer than `limit` seconds in this node's view (Owners and this node
/// never are). The CLI listed them from the same view and asked first.
/// With a skewed clock, or too few members online to check it, it
/// refuses unless told to ignore the clock; with the clock in step, each
/// member must be idle by both clocks.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_prune(
    ctx: &ShareCtx,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    seen: &LastSeen,
    limit: u64,
    members: &[MemberId],
    clock: PruneClock,
    epoch_floor: u64,
) -> Result<u64> {
    let (config, _, identity, _) = ctx.parts();
    let group_id = auth::group_id_for(&config.id);
    auth_state.require_owner(group_id, identity)?;
    let me = MemberId(*identity.verifying_key().as_bytes());
    let now = clock.now;
    let rows = idle::activity(auth_state.members(group_id), seen);
    let due = match clock.estimate {
        Estimate::Within { offset, .. } => idle::idle_by_both_clocks(&rows, me, limit, now, offset),
        Estimate::Skewed { offset, .. } if !clock.ignore => {
            return Err(anyhow!(
                "by the other members' clocks this node's clock is {} theirs \
                 (more than {} minutes); nothing removed. Fix the clock, or run \
                 share-prune with --yes --ignore-clock",
                skew::describe_offset(offset),
                skew::CLOCK_TOLERANCE_SECS / 60
            ));
        }
        Estimate::TooFew { peers, need } if !clock.ignore => {
            return Err(anyhow!(
                "this node's clock can't be checked: {peers} of the {need} other members \
                 needed are online. It reads {}; nothing removed. Check the clock, then run \
                 share-prune with --yes --ignore-clock",
                lastseen::describe_time(Some(now))
            ));
        }
        Estimate::Skewed { offset, .. } => {
            tracing::warn!(share_id = %config.id, offset_secs = offset,
                "share-prune --ignore-clock: pruning by this node's clock, which the other members' say is {} theirs",
                skew::describe_offset(offset));
            idle::idle_members(&rows, me, limit, now)
        }
        Estimate::TooFew { .. } => {
            tracing::warn!(share_id = %config.id,
                "share-prune --ignore-clock: too few members online to check this node's clock; pruning by it");
            idle::idle_members(&rows, me, limit, now)
        }
    };
    for m in members {
        if !due.iter().any(|d| d.member == *m) {
            return Err(anyhow!(
                "{} is not idle for longer than {} (seen since, an Owner, or not a member); \
                 run share-prune again",
                m.to_hex(),
                settings::format_duration(limit)
            ));
        }
    }
    let epoch =
        remove_members_live(ctx, auth_state, pending_rotations, members, epoch_floor).await?;
    for d in due.iter().filter(|d| members.contains(&d.member)) {
        tracing::info!(share_id = %config.id, member = %d.member.to_hex(),
            last_seen = %lastseen::describe_time(d.last_seen), "pruned an idle member");
    }
    Ok(epoch)
}
