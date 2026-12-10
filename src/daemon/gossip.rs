// SPDX-License-Identifier: MIT
//! Reading a share's topics and publishing to them.

use super::*;

/// What a share's topic readers pass to its loop: where it was heard, and
/// the payload, or `None` once the topic has closed.
pub(super) type HeardMsg = (Heard, Option<Vec<u8>>);

/// A task that reads one gossip subscription into the share loop's
/// channel. Aborted on drop, which drops the subscription with it.
pub(super) struct Reader(pub(super) tokio::task::JoinHandle<()>);

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Read `sub` (labelled `heard`) into `tx` until it ends. p2panda-net
/// closes a topic nobody reads, so every topic a share holds has one.
pub(super) fn read_topic(
    mut sub: p2panda_net::gossip::GossipSubscription,
    heard: Heard,
    tx: mpsc::Sender<HeardMsg>,
) -> Reader {
    Reader(tokio::spawn(async move {
        loop {
            match sub.next().await {
                Some(Ok(bytes)) => {
                    if tx.send((heard, Some(bytes))).await.is_err() {
                        return;
                    }
                }
                Some(Err(e)) => tracing::debug!(error = %e, %heard, "gossip lag"),
                None => {
                    let _ = tx.send((heard, None)).await;
                    return;
                }
            }
        }
    }))
}

/// The content topic a share loop is on: the epoch, the handle it
/// publishes with, and its reader.
pub(super) struct ContentTopic {
    pub(super) epoch: u64,
    pub(super) handle: GossipHandle,
    pub(super) _reader: Reader,
}

/// Join the content topic of `epoch` (whose key is `key`): register the
/// current members' interest in it, so gossip knows whom to join, and
/// start reading it. The revoked are not members, so they are never
/// registered; they can't derive the topic either.
pub(super) async fn join_content(
    gossip: &Gossip,
    address_book: &AddressBook,
    ctx: &ShareCtx,
    auth_state: &AuthState,
    epoch: u64,
    key: &crypto::Key,
    tx: &mpsc::Sender<HeardMsg>,
) -> Result<ContentTopic> {
    let (config, data_dir, me_hex) = (
        &ctx.config,
        ctx.data_dir.as_path(),
        ctx.peer_id_hex.as_str(),
    );
    let topic = Topic::from(topics::content_topic(&config.topic, key).0);
    let group_id = auth::group_id_for(&config.id);
    seed_address_book(
        address_book,
        data_dir,
        &config.id,
        topic,
        auth_state,
        group_id,
        me_hex,
    )
    .await;
    let handle = gossip.stream(topic).await?;
    let reader = read_topic(handle.subscribe(), Heard::Content { epoch }, tx.clone());
    Ok(ContentTopic {
        epoch,
        handle,
        _reader: reader,
    })
}

/// Announce `state`, signed, if we may: Readers' changes stay local, and
/// so does a version under a key epoch below `required` (it waits to be
/// re-encrypted once the rotated key arrives).
pub(super) async fn publish_sync_announce(
    handle: &GossipHandle,
    state: &ShareState,
    identity: &SigningKey,
    group_id: MemberId,
    auth_state: &AuthState,
    required: u64,
) {
    if !announce::may_publish(auth_state, group_id, identity) {
        tracing::debug!("not a Writer or Owner of this share; not announcing");
        return;
    }
    if !epochs::announceable(state.epoch, required) {
        tracing::debug!(
            epoch = state.epoch,
            required,
            "current version is under an old key epoch; not announcing"
        );
        return;
    }
    let ann = Announce::sign(
        identity,
        group_id,
        state.manifest_hash.clone(),
        state.version_hash.clone(),
        state.clock.clone(),
        state.timestamp,
    );
    match wire::encode(ShareMsg::Announce(ann)) {
        Ok(bytes) => {
            if let Err(e) = handle.publish(bytes).await {
                tracing::warn!(error = %e, "gossip publish failed");
            }
        }
        Err(e) => tracing::warn!(error = %e, "encoding announce failed"),
    }
}

/// Publish one message on the share's content topic.
pub(super) async fn publish_msg(handle: &GossipHandle, msg: ShareMsg, share_id: &str, what: &str) {
    debug_assert_eq!(topics::lane_of(&msg), topics::Lane::Content);
    match wire::encode(msg) {
        Ok(bytes) => {
            if let Err(e) = handle.publish(bytes).await {
                tracing::warn!(error = %e, share_id, "gossip publish ({what}) failed");
            }
        }
        Err(e) => tracing::warn!(error = %e, share_id, "encoding {what} failed"),
    }
}

/// Publish `ops` (some of the auth log) on `handle`'s topic.
pub(super) async fn publish_ops(
    handle: &GossipHandle,
    ops: &[SignedOp],
    share_id: &str,
    what: &str,
) {
    if ops.is_empty() {
        return;
    }
    let messages = match wire::ops_messages(ops) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, share_id, "encoding {what} failed");
            return;
        }
    };
    for bytes in messages {
        if let Err(e) = handle.publish(bytes).await {
            tracing::warn!(error = %e, share_id, "gossip publish ({what}) failed");
        }
    }
}

pub(super) async fn publish_auth_ops(
    handle: &GossipHandle,
    auth_state: &AuthState,
    share_id: &str,
) {
    if auth_state.is_empty() {
        return;
    }
    let messages = match wire::auth_ops_messages(auth_state) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, share_id = %share_id, "encoding auth ops failed");
            return;
        }
    };
    for bytes in messages {
        if let Err(e) = handle.publish(bytes).await {
            tracing::warn!(error = %e, share_id = %share_id, "gossip publish (auth ops) failed");
        }
    }
}

/// Re-broadcast all queued sealed-box rotations once per announce tick. Keeps
/// peers that joined late (or were offline at revoke time) able to catch up.
pub(super) async fn publish_pending_rotations(
    handle: &GossipHandle,
    pending: &[SignedRotation],
    share_id: &str,
) {
    for rot in pending {
        let bytes = match wire::encode(ShareMsg::KeyRotation(rot.clone())) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, share_id = %share_id, epoch = rot.epoch,
                    "encoding rotation failed");
                continue;
            }
        };
        if let Err(e) = handle.publish(bytes).await {
            tracing::warn!(error = %e, share_id = %share_id, epoch = rot.epoch,
                "gossip publish (rotation) failed");
        }
    }
}
