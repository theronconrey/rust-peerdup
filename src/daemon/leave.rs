// SPDX-License-Identifier: MIT
//! Leaving a share, and the tombstone that outlives it.

use super::*;

/// Spawn a task for a share this node is leaving: it sends the tombstone's
/// ops until a member confirms (`tombstone_loop`). Registered in
/// `runtime.shares` like a share, so `share-remove` can stop it.
pub async fn spawn_tombstone_task(
    rt: &DaemonRuntime,
    tasks_guard: &mut JoinSet<Result<()>>,
    tomb: Tombstone,
    ops: AuthState,
) -> Result<mpsc::Sender<ShareCommand>> {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ShareCommand>(32);
    let gossip = rt.gossip.clone();
    let address_book = rt.address_book.clone();
    let access = rt.access.clone();
    let shares = rt.shares.clone();
    let data_dir = rt.data_dir.clone();
    let id = tomb.share.id.clone();
    tasks_guard.spawn(async move {
        // Subscribed before anything connects, so no confirmation is missed.
        let notices = access.removal_notices();
        access
            .set_members(&tomb.share.id, tomb.member_ids(), &[])
            .await;
        seed_tombstone_addresses(&address_book, &tomb).await;
        tombstone_loop(
            &tomb,
            &ops,
            &gossip,
            None,
            None,
            &access,
            &shares,
            &data_dir,
            &mut cmd_rx,
            notices,
        )
        .await
        .with_context(|| format!("leaving share {id}"))
    });
    Ok(cmd_tx)
}

/// The tombstone's peers: the inviter's address and every member's
/// interest in the lobby and in the content topic we left from.
pub(super) async fn seed_tombstone_addresses(address_book: &AddressBook, tomb: &Tombstone) {
    let mut topics = vec![Topic::from(tomb.share.topic.gossip_topic())];
    if let Some(t) = tomb.content_topic {
        topics.push(Topic::from(t.0));
    }
    if let Some(addr) = tomb.bootstrap.clone() {
        if let Err(e) = address_book
            .insert_node_info(NodeInfo::from(addr).bootstrap())
            .await
        {
            tracing::warn!(error = ?e, share_id = %tomb.share.id, "could not add the bootstrap peer");
        }
    }
    for member in tomb.member_ids() {
        let Ok(node_id) = p2panda_core::VerifyingKey::from_bytes(&member.0) else {
            continue;
        };
        for topic in &topics {
            if let Err(e) = address_book.add_topic(node_id, *topic).await {
                tracing::warn!(error = ?e, share_id = %tomb.share.id, "could not register a member's topic");
            }
        }
    }
}

/// Leave `config`'s share: author and save this node's own `Remove`
/// (unless it already left), write the tombstone, then delete the rest of
/// the share's state here (`drop_share_state`). Shared by the daemon and
/// direct mode. Refused for a non-member and for the only Owner
/// (`AuthState::leave`), before anything is written.
pub fn leave_share(
    data_dir: &Path,
    config: &ShareConfig,
    identity: &SigningKey,
    auth_state: &mut AuthState,
) -> Result<Tombstone> {
    let group_id = auth::group_id_for(&config.id);
    let me = MemberId(*identity.verifying_key().as_bytes());
    if !auth_state.has_left(group_id, me) {
        auth_state.leave(identity, group_id)?;
        auth::save(data_dir, &config.id, auth_state)?;
    }
    let tomb = tombstone::create(data_dir, config, auth_state, me)?;
    drop_share_state(data_dir, config)?;
    Ok(tomb)
}

/// Delete a share's state here, as `share-remove` does: its directory
/// (config, keys, auth log, blob cache, version state) and the `.peerdup`
/// shadow in its folder. The files in the folder stay.
pub fn drop_share_state(data_dir: &Path, config: &ShareConfig) -> Result<()> {
    if crate::data_dir::shares_dir(data_dir)
        .join(&config.id)
        .exists()
    {
        share::remove(data_dir, &config.id)?;
    }
    let shadow = config.root_path.join(PEERDUP_DIR_NAME);
    if shadow.exists() {
        if let Err(e) = std::fs::remove_dir_all(&shadow) {
            tracing::warn!(error = %e, path = %shadow.display(), "could not remove the shadow dir");
        }
    }
    Ok(())
}

/// One of the topics a tombstone sends on: the lobby, and the content
/// topic of the epoch we left in.
pub(super) struct TombTopic {
    pub(super) topic: Topic,
    pub(super) heard: Heard,
    pub(super) handle: GossipHandle,
    pub(super) _reader: Reader,
    /// Send every op here, or only our `Remove` (the lobby).
    pub(super) full: bool,
}

/// A left share's whole life here: send the tombstone's ops every announce
/// tick, and nothing else (no content, no keys, no answers), until a node
/// that was a member when we left tells us over an authenticated
/// connection that it no longer lists us in this share
/// (`access::removal_notices`). Then delete the tombstone, drop the
/// share's gate entry and leave the topics (the handles are dropped). No
/// timer: a Shutdown (daemon stopping, `share-remove`) ends it early and
/// the tombstone stays for the next start.
///
/// Topics (`topics.rs`): every op on the content topic of the epoch we
/// left in, where the members were; only our own `Remove` on the lobby,
/// for a member that has already moved to a later epoch (it has the rest).
/// A tombstone from before epoch topics has no content topic and sends
/// everything on the lobby, as it did. `lobby` and `content` are handles
/// the share loop already held, so a leave doesn't leave and re-join.
#[allow(clippy::too_many_arguments)]
pub(super) async fn tombstone_loop(
    tomb: &Tombstone,
    ops: &AuthState,
    gossip: &Gossip,
    lobby: Option<GossipHandle>,
    content: Option<GossipHandle>,
    access: &Access,
    shares: &SharesMap,
    data_dir: &Path,
    cmd_rx: &mut mpsc::Receiver<ShareCommand>,
    mut notices: tokio::sync::broadcast::Receiver<(MemberId, String)>,
) -> Result<()> {
    use tokio::sync::broadcast::error::RecvError;
    let id = tomb.share.id.as_str();
    let members = tomb.member_ids();
    access.set_members(id, members.clone(), &[]).await;
    tracing::info!(share_id = %id, members = members.len(),
        "left the share; sending the leave until a member confirms it");
    let mut tick = tokio::time::interval(ANNOUNCE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut listening = true;
    // p2panda-net closes a topic nobody reads, so we read every topic and
    // drop everything: a tombstone applies nothing.
    let (tx, mut rx) = mpsc::channel::<HeardMsg>(64);
    let mut lanes: Vec<TombTopic> = Vec::new();
    let lobby_topic = Topic::from(tomb.share.topic.gossip_topic());
    let lobby = match lobby {
        Some(h) => h,
        None => gossip.stream(lobby_topic).await?,
    };
    lanes.push(TombTopic {
        topic: lobby_topic,
        heard: Heard::Lobby,
        _reader: read_topic(lobby.subscribe(), Heard::Lobby, tx.clone()),
        handle: lobby,
        full: tomb.content_topic.is_none(),
    });
    if let Some(t) = tomb.content_topic {
        let topic = Topic::from(t.0);
        let handle = match content {
            Some(h) => h,
            None => gossip.stream(topic).await?,
        };
        // The epoch isn't kept; the label is only for logs.
        let heard = Heard::Content { epoch: 0 };
        lanes.push(TombTopic {
            topic,
            heard,
            _reader: read_topic(handle.subscribe(), heard, tx.clone()),
            handle,
            full: true,
        });
    }
    // Our Remove is the last op of its own causal past.
    let removal: Vec<SignedOp> = ops.ops().last().cloned().into_iter().collect();
    let confirmed_by = loop {
        tokio::select! {
            // The first tick completes at once.
            _ = tick.tick() => {
                for lane in lanes.iter_mut() {
                    let send: &[SignedOp] = if lane.full { ops.ops() } else { &removal };
                    if !send_tombstone(&lane.handle, send, id).await {
                        match gossip.stream(lane.topic).await {
                            Ok(h) => {
                                lane._reader = read_topic(h.subscribe(), lane.heard, tx.clone());
                                lane.handle = h;
                                tracing::info!(share_id = %id, topic = %lane.heard, "joined the share's topic again");
                            }
                            Err(e) => tracing::warn!(error = %e, share_id = %id, topic = %lane.heard,
                                "could not join the share's topic again"),
                        }
                    }
                }
            }
            Some(_) = rx.recv() => {}
            notice = notices.recv(), if listening => match notice {
                Ok((node, share)) if share == id && members.contains(&node) => break node,
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => listening = false,
            },
            Some(cmd) = cmd_rx.recv() => {
                if reply_while_leaving(cmd, id) {
                    access.remove_share(id).await;
                    return Ok(());
                }
            }
        }
    };
    access.remove_share(id).await;
    shares.lock().await.remove(id);
    tombstone::remove(data_dir, id)?;
    tracing::info!(share_id = %id, member = %confirmed_by.to_hex(), root = %tomb.share.root_path.display(),
        "the leave reached a member: left the share and removed its tombstone; its files stay");
    Ok(())
}

/// Send some of a tombstone's ops once. `false` if the topic is gone (the
/// caller joins it again).
pub(super) async fn send_tombstone(
    handle: &GossipHandle,
    ops: &[SignedOp],
    share_id: &str,
) -> bool {
    let messages = match wire::ops_messages(ops) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, share_id, "encoding the tombstone's ops failed");
            return true;
        }
    };
    for bytes in messages {
        if let Err(e) = handle.publish(bytes).await {
            tracing::debug!(error = %e, share_id, "the share's topic is closed");
            return false;
        }
    }
    true
}
