// SPDX-License-Identifier: MIT
use crate::access::Access;
use crate::announce::{self, Announce};
use crate::auth::{self, AuthRole, AuthState, MemberId, SignedOp};
use crate::clock::{ClockOrdering, VectorClock};
use crate::clockgen::{self, ClockReset};
use crate::crypto::{self, InstallOutcome, KeyRing};
use crate::epochs;
use crate::idle::{self, MemberActivity};
use crate::lastseen::{self, LastSeen, Presence};
use crate::rotation::{self, SignedRotation, VerifyOutcome};
use crate::settings::{self, SignedSettings, Timing};
use crate::share::{self, ShareConfig, ShareRole};
use crate::share_state::{self, PersistedState};
use crate::skew::{self, ClockSamples, Estimate};
use crate::ticket::{self, Ticket, TICKET_VERSION};
use crate::tombstone::{self, Tombstone};
use crate::topics::{self, Drain, Heard};
use crate::transfer::{self, BlobCache, FileHash, Transfer, OLD_STAGING_SUFFIX, PEERDUP_DIR_NAME};
use crate::wire::{self, ShareMsg};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use p2panda_core::{SigningKey, Topic};
use p2panda_net::addrs::NodeInfo;
use p2panda_net::gossip::{GossipConfig, GossipHandle};
use p2panda_net::iroh_endpoint::RelayUrl;
use p2panda_net::iroh_mdns::MdnsDiscoveryMode;
use p2panda_net::{AddressBook, Discovery, Endpoint, Gossip, MdnsDiscovery};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio::task::JoinSet;

/// Overall limit on fetching one remote version. Each blob also has its
/// own limit (`transfer.rs`); this bounds a version with many files from a
/// provider that is slow but never quite stalls.
const VERSION_FETCH_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Cap the in-memory buffer of out-of-order key rotations per share. 64 epochs
/// is far more than expected; we evict the oldest if we somehow run past it.
const ROTATION_BUFFER_CAP: usize = 64;

/// Manifests refused for their key epochs (`transfer::EpochRefused`) are
/// remembered so their re-announces (every 10 s) aren't fetched again. The
/// memo is cleared when the required epoch changes and when it fills.
const REFUSED_MEMO_CAP: usize = 256;

/// How often a share announces its version, auth log and pending rotations.
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(10);

/// How long an Owner other than the share's designated rotator (its
/// lowest-id Owner) waits before it mints the key a leave needs itself:
/// six announce ticks. The designated rotator mints at once and re-sends
/// its rotation every tick, so this rides out lost messages before a
/// second Owner risks minting the same epoch (a fork, which fails closed:
/// `try_install_rotation`), and bounds the stall when the designated
/// rotator is offline.
const LEAVE_ROTATE_GRACE: Duration = Duration::from_secs(60);

/// The running shares' command senders, by share id.
pub type SharesMap = Arc<Mutex<HashMap<String, mpsc::Sender<ShareCommand>>>>;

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

/// The share loop's state for the idle timeout: the settings record, the
/// last-seen times and the clock samples.
struct IdleState {
    settings: Option<SignedSettings>,
    seen: LastSeen,
    clock: ClockSamples,
    /// When the share loop started, on the monotonic clock the samples use.
    started: tokio::time::Instant,
}

impl IdleState {
    fn timeout(&self) -> Option<u64> {
        self.settings.as_ref().and_then(|s| s.idle_timeout_secs)
    }

    /// This node's clock by the fresh samples of the other current members.
    fn clock_estimate(&self, auth_state: &AuthState, group_id: MemberId, me: MemberId) -> Estimate {
        let mut others = member_ids(auth_state, group_id);
        others.retain(|m| *m != me);
        self.clock
            .estimate(&others, skew::wall_now(), self.started.elapsed())
    }
}

/// Apply an incoming `AuthOps` payload to the share's auth state. Persists
/// the log on disk if any op was newly applied. The `payload` is the parsed
/// `wire::ShareMsg::AuthOps.ops` vector (one chunk of the sender's log).
fn apply_auth_ops(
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

/// Process-wide handle on the running daemon's shared state. Constructed once
/// in `serve()` and handed to both the share-task spawner and the D-Bus IPC
/// surface. Per-share mutation runs inside the share loops; this struct only
/// holds enough plumbing to spawn new ones and look up running ones.
pub struct DaemonRuntime {
    pub data_dir: PathBuf,
    pub identity: SigningKey,
    /// Blob store and fetcher (iroh-blobs on the p2panda endpoint).
    pub transfer: Arc<Transfer>,
    pub gossip: Gossip,
    /// Where p2panda-net looks up peers' addresses; seeded per share from
    /// its bootstrap and member list (`seed_address_book`).
    pub address_book: AddressBook,
    /// Members-only connection gate on the endpoint (`access.rs`).
    pub access: Arc<Access>,
    /// `share_id -> mpsc tx for ShareCommand`. Populated when a share task is
    /// spawned, removed on shutdown / `share-remove`.
    pub shares: SharesMap,
    /// All share tasks. The select loop in `serve()` polls this for
    /// unexpected exits; the IPC layer pushes new tasks here on
    /// `ShareAdd`/`ShareJoin`.
    pub tasks: Arc<Mutex<JoinSet<Result<()>>>>,
}

/// Bring up the panda layer, the blob store, and an empty runtime.
/// No share tasks have been spawned yet — the caller (typically `serve()`)
/// loads the on-disk share configs and calls `spawn_share_task` for each.
pub async fn start_runtime(
    data_dir: PathBuf,
    identity: SigningKey,
    relays: Vec<RelayUrl>,
) -> Result<DaemonRuntime> {
    let address_book = AddressBook::builder().spawn().await?;
    let access = Arc::new(Access::new(*identity.verifying_key().as_bytes()));
    let mut builder = Endpoint::builder(address_book.clone())
        .signing_key(identity.clone())
        .hooks(access.hook());
    if relays.is_empty() {
        tracing::info!("no relay configured; peers on other networks need a routable address");
    }
    for url in relays {
        builder = builder.relay_url(url);
    }
    let endpoint = builder.spawn().await?;
    spawn_own_addr_writer(endpoint.clone(), data_dir.clone());
    // _mdns and _discovery are kept alive for the daemon's lifetime by being
    // borrowed inside long-lived tasks they spawn. We currently don't need to
    // address them explicitly; on a future shutdown path we'd hold them on
    // the runtime to drop in order. For Phase 7 the JoinSet shutdown is the
    // single source of "stop everything."
    let _mdns = MdnsDiscovery::builder(address_book.clone(), endpoint.clone())
        .mode(MdnsDiscoveryMode::Active)
        .spawn()
        .await?;
    let _discovery = Discovery::builder(address_book.clone(), endpoint.clone())
        .spawn()
        .await?;
    // p2panda-net's default limit is 4 KiB, too small for the auth log
    // and key rotations of any real share. Every peer must use the same
    // limit (wire.rs).
    let gossip = Gossip::builder(address_book.clone(), endpoint.clone())
        .config(GossipConfig {
            max_message_size: wire::MAX_GOSSIP_MESSAGE,
            ..Default::default()
        })
        .spawn()
        .await?;
    // Leak the discovery handles into a background task so they live for the
    // process lifetime — same shape as the pre-Phase-7 `_mdns` / `_discovery`
    // bindings on `serve`'s stack.
    tokio::spawn(async move {
        let _hold = (_mdns, _discovery);
        std::future::pending::<()>().await;
    });

    let transfer = Arc::new(
        Transfer::start(&data_dir, endpoint.clone(), access.clone())
            .await
            .context("starting the blob store")?,
    );

    Ok(DaemonRuntime {
        data_dir,
        identity,
        transfer,
        gossip,
        address_book,
        access,
        shares: Arc::new(Mutex::new(HashMap::new())),
        tasks: Arc::new(Mutex::new(JoinSet::new())),
    })
}

/// Once the endpoint is online (or after 30 s), write its address to
/// `<data_dir>/endpoint.json` for invites to carry, and refresh it every
/// minute as direct addresses and the home relay change.
fn spawn_own_addr_writer(endpoint: Endpoint, data_dir: PathBuf) {
    tokio::spawn(async move {
        let iroh_ep = match endpoint.endpoint().await {
            Ok(ep) => ep,
            Err(e) => {
                tracing::warn!(error = ?e, "no iroh endpoint; invites won't carry our address");
                return;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(30), iroh_ep.online()).await;
        loop {
            let addr = iroh_ep.addr();
            if let Err(e) = crate::bootstrap::save_own_addr(&data_dir, &addr) {
                tracing::warn!(error = ?e, "could not save our address");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

fn member_ids(auth_state: &AuthState, group_id: MemberId) -> Vec<MemberId> {
    auth_state
        .members(group_id)
        .into_iter()
        .map(|(m, _)| m)
        .collect()
}

/// Tell p2panda-net where this share's peers are: the inviter's address
/// from the ticket (as a bootstrap node) and every member's interest in
/// the share's topic. Failures are logged; same-LAN peers still find each
/// other over mDNS.
async fn seed_address_book(
    address_book: &AddressBook,
    data_dir: &Path,
    share_id: &str,
    topic: Topic,
    auth_state: &AuthState,
    group_id: MemberId,
    me_hex: &str,
) {
    if let Some(addr) = crate::bootstrap::load_share_bootstrap(data_dir, share_id) {
        if let Err(e) = address_book
            .insert_node_info(NodeInfo::from(addr).bootstrap())
            .await
        {
            tracing::warn!(error = ?e, share_id, "could not add the bootstrap peer");
        }
    }
    for (member, _) in auth_state.members(group_id) {
        if member.to_hex() == me_hex {
            continue;
        }
        let Ok(node_id) = p2panda_core::VerifyingKey::from_bytes(&member.0) else {
            continue;
        };
        if let Err(e) = address_book.add_topic(node_id, topic).await {
            tracing::warn!(error = ?e, share_id, "could not register a member's topic");
        }
    }
}

/// What a share's topic readers pass to its loop: where it was heard, and
/// the payload, or `None` once the topic has closed.
type HeardMsg = (Heard, Option<Vec<u8>>);

/// A task that reads one gossip subscription into the share loop's
/// channel. Aborted on drop, which drops the subscription with it.
struct Reader(tokio::task::JoinHandle<()>);

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Read `sub` (labelled `heard`) into `tx` until it ends. p2panda-net
/// closes a topic nobody reads, so every topic a share holds has one.
fn read_topic(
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
struct ContentTopic {
    epoch: u64,
    handle: GossipHandle,
    _reader: Reader,
}

/// Join the content topic of `epoch` (whose key is `key`): register the
/// current members' interest in it, so gossip knows whom to join, and
/// start reading it. The revoked are not members, so they are never
/// registered; they can't derive the topic either.
#[allow(clippy::too_many_arguments)]
async fn join_content(
    gossip: &Gossip,
    address_book: &AddressBook,
    data_dir: &Path,
    config: &ShareConfig,
    auth_state: &AuthState,
    me_hex: &str,
    epoch: u64,
    key: &crypto::Key,
    tx: &mpsc::Sender<HeardMsg>,
) -> Result<ContentTopic> {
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

/// A share's auth state, or why the share can't run: its `auth.log` no
/// longer replays (an older version wrote an op this one refuses, such as
/// the only Owner's self-removal, or the file is damaged), or it is empty.
/// Only that share is affected; the error names it and says what to do.
pub fn load_share_auth(data_dir: &Path, config: &ShareConfig) -> Result<AuthState> {
    let fix = format!(
        "remove it with `share-remove {}` and join again from a fresh ticket",
        config.id
    );
    let state = auth::load(data_dir, &config.id).map_err(|e| {
        anyhow!(
            "share {} ({}) can't start: its auth.log doesn't replay: {e:#}; {fix}",
            config.id,
            config.name
        )
    })?;
    if state.is_empty() {
        // Without its Create op nobody is a member, and the first op that
        // arrived over gossip would define the group. A share gets its log
        // from share-add or from a ticket; anything else is damage.
        return Err(anyhow!(
            "share {} ({}) can't start: it has no auth log ({}); {fix}",
            config.id,
            config.name,
            auth::auth_log_path(data_dir, &config.id).display()
        ));
    }
    Ok(state)
}

/// Why `config`'s share can't run, for `share-list`; `None` if it can.
pub fn share_problem(data_dir: &Path, config: &ShareConfig) -> Option<String> {
    load_share_auth(data_dir, config)
        .err()
        .map(|e| format!("{e:#}"))
}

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
async fn seed_tombstone_addresses(address_book: &AddressBook, tomb: &Tombstone) {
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

/// Spawn a share task for `config` and return the `mpsc::Sender<ShareCommand>`
/// the IPC layer uses to drive it. The caller already holds the runtime's
/// `tasks` lock (passed in to make the "check the shares map and spawn"
/// pattern atomic without taking the lock twice).
pub async fn spawn_share_task(
    rt: &DaemonRuntime,
    tasks_guard: &mut JoinSet<Result<()>>,
    config: ShareConfig,
) -> Result<mpsc::Sender<ShareCommand>> {
    let (cmd_tx, cmd_rx) = mpsc::channel::<ShareCommand>(32);
    let key = match crypto::load_or_create_keyring(&rt.data_dir, &config.id) {
        Ok(k) => Arc::new(RwLock::new(k)),
        Err(e) => return Err(e.context("loading share keyring")),
    };
    let auth_state = load_share_auth(&rt.data_dir, &config)?;
    let pending_rotations = match rotation::load_pending(&rt.data_dir, &config.id) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load pending rotations; continuing with empty queue");
            Vec::new()
        }
    };
    let transfer = rt.transfer.clone();
    let gossip = rt.gossip.clone();
    let address_book = rt.address_book.clone();
    let access = rt.access.clone();
    let identity = rt.identity.clone();
    let data_dir = rt.data_dir.clone();
    let shares = rt.shares.clone();
    let peer_id_hex = identity.verifying_key().to_hex();
    let share_id_for_ctx = config.id.clone();

    tasks_guard.spawn(async move {
        run_share(
            config,
            transfer,
            gossip,
            address_book,
            access,
            shares,
            data_dir,
            peer_id_hex,
            identity,
            key,
            auth_state,
            pending_rotations,
            cmd_rx,
        )
        .await
        .with_context(|| format!("share {share_id_for_ctx} failed"))
    });
    Ok(cmd_tx)
}

/// Configure the daemon's runtime, spawn share tasks for every config on
/// disk, and wait for shutdown. The IPC registration (Phase 7) is layered
/// on top by the caller in `cmd_serve`.
pub async fn serve(
    data_dir: PathBuf,
    identity: SigningKey,
    configs: Vec<ShareConfig>,
    register_dbus: bool,
    relays: Vec<RelayUrl>,
) -> Result<()> {
    let peer_id_hex = identity.verifying_key().to_hex();
    tracing::info!(peer_id = %peer_id_hex, share_count = configs.len(), "daemon starting");

    let no_shares_at_start = configs.is_empty() && tombstone::load_all(&data_dir).is_empty();
    let rt = Arc::new(start_runtime(data_dir, identity, relays).await?);
    if no_shares_at_start {
        tracing::warn!("no shares configured; daemon will idle. Add some with `peerdup share-add` (or via D-Bus).");
    }

    {
        let mut shares = rt.shares.lock().await;
        let mut tasks = rt.tasks.lock().await;
        // Shares being left first: a tombstone wins over a share directory
        // left behind by a leave that stopped half-way.
        let tombstones = tombstone::load_all(&rt.data_dir);
        for (tomb, ops) in tombstones {
            let share_id = tomb.share.id.clone();
            if let Some(cfg) = configs.iter().find(|c| c.id == share_id) {
                if let Err(e) = drop_share_state(&rt.data_dir, cfg) {
                    tracing::warn!(error = ?e, share_id = %share_id, "could not finish removing a share being left");
                }
            }
            match spawn_tombstone_task(&rt, &mut tasks, tomb, ops).await {
                Ok(tx) => {
                    shares.insert(share_id, tx);
                }
                Err(e) => {
                    tracing::error!(share_id = %share_id, "could not resume leaving the share: {e:#}")
                }
            }
        }
        for config in configs {
            let share_id = config.id.clone();
            if shares.contains_key(&share_id) {
                continue;
            }
            match spawn_share_task(&rt, &mut tasks, config).await {
                Ok(tx) => {
                    shares.insert(share_id, tx);
                }
                // One clear line per share; the others start as usual.
                Err(e) => tracing::error!(share_id = %share_id, "{e:#}"),
            }
        }
    }

    // Optionally register on the session bus. We hold the connection so the
    // bus name stays claimed for the daemon's lifetime; dropping it would
    // un-register us.
    let _dbus_conn: Option<zbus::Connection> = if register_dbus {
        if crate::ipc::session_bus_likely_available() {
            match crate::ipc::register(rt.clone()).await {
                Ok(conn) => Some(conn),
                Err(e) => {
                    tracing::error!(error = ?e,
                        "could not register on session bus; continuing without IPC");
                    None
                }
            }
        } else {
            tracing::info!(
                "no session bus detected (DBUS_SESSION_BUS_ADDRESS unset and \
                 $XDG_RUNTIME_DIR/bus missing); running without D-Bus IPC"
            );
            None
        }
    } else {
        None
    };

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<&'static str>();
    spawn_shutdown_watcher(shutdown_tx);

    // The tasks lock is also held briefly by IPC handlers spawning new
    // share tasks. To avoid blocking the IPC handler while we sit awaiting
    // `join_next()`, we poll the JoinSet on a short timer and release the
    // lock between polls. 250ms is fast enough that a freshly-started share
    // task is observed almost immediately on its (rare) early exit, and
    // long enough that the lock is not the bottleneck.
    loop {
        let join_outcome = {
            let mut tasks = rt.tasks.lock().await;
            if tasks.is_empty() {
                None
            } else {
                // Try to drain at most one finished task non-blockingly.
                let outcome = tokio::select! {
                    biased;
                    sig = &mut shutdown_rx => {
                        match sig {
                            Ok(name) => tracing::info!(signal = name, "shutdown signal received"),
                            Err(_) => tracing::warn!("shutdown watcher dropped without firing"),
                        }
                        // Release the tasks lock before finish_shutdown
                        // re-acquires it, otherwise we self-deadlock on
                        // the async Mutex.
                        drop(tasks);
                        return finish_shutdown(rt.clone()).await;
                    }
                    joined = tasks.join_next() => Some(joined),
                    _ = tokio::time::sleep(Duration::from_millis(250)) => None,
                };
                outcome
            }
        };
        match join_outcome {
            Some(Some(Ok(Ok(())))) => tracing::info!("share task exited cleanly"),
            Some(Some(Ok(Err(e)))) => tracing::error!(error = ?e, "share task returned error"),
            Some(Some(Err(e))) => tracing::error!(error = ?e, "share task join error"),
            Some(None) | None => {
                // No-op tick; either nothing was waiting or the JoinSet was
                // empty. Briefly yield so the IPC handlers can grab locks.
                tokio::select! {
                    biased;
                    sig = &mut shutdown_rx => {
                        match sig {
                            Ok(name) => tracing::info!(signal = name, "shutdown signal received"),
                            Err(_) => tracing::warn!("shutdown watcher dropped without firing"),
                        }
                        return finish_shutdown(rt.clone()).await;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
        }

        // If we started with shares but they've all exited (and no IPC
        // registered any new ones), call it a day.
        let shares_active = !rt.shares.lock().await.is_empty();
        if !shares_active && !no_shares_at_start && !register_dbus {
            tracing::info!("all share tasks have finished");
            return finish_shutdown(rt.clone()).await;
        }
    }
}

async fn finish_shutdown(rt: Arc<DaemonRuntime>) -> Result<()> {
    tracing::info!("aborting remaining tasks");
    let mut tasks = rt.tasks.lock().await;
    tasks.shutdown().await;
    rt.transfer.shutdown().await;
    Ok(())
}

fn spawn_shutdown_watcher(tx: tokio::sync::oneshot::Sender<&'static str>) {
    tokio::spawn(async move {
        let name = wait_for_shutdown_signal().await;
        let _ = tx.send(name);
    });
}

async fn wait_for_shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let term = signal(SignalKind::terminate());
        let int = signal(SignalKind::interrupt());
        match (term, int) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => "SIGTERM",
                    _ = int.recv() => "SIGINT",
                }
            }
            _ => {
                tracing::warn!("falling back to ctrl_c handler");
                let _ = tokio::signal::ctrl_c().await;
                "ctrl_c"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "ctrl_c"
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_share(
    config: ShareConfig,
    transfer: Arc<Transfer>,
    gossip: Gossip,
    address_book: AddressBook,
    access: Arc<Access>,
    shares: SharesMap,
    data_dir: PathBuf,
    peer_id_hex: String,
    identity: SigningKey,
    key: Arc<RwLock<KeyRing>>,
    auth_state: AuthState,
    pending_rotations: Vec<SignedRotation>,
    cmd_rx: mpsc::Receiver<ShareCommand>,
) -> Result<()> {
    // The share's lobby (`topics.rs`): derived from its topic secret
    // (never logged), or for a share made before ticket v4 from its topic
    // string. Content travels on per-epoch topics derived from the keys.
    let topic = Topic::from(config.topic.gossip_topic());
    if config.topic.is_legacy() {
        tracing::warn!(
            share_id = %config.id,
            "this share was made before random topics: its lobby topic derives from its \
             name, which others can guess (its content topics derive from its keys); \
             re-create it with share-add to get a random one"
        );
    }
    tracing::info!(
        share_id = %config.id,
        name = %config.name,
        role = ?config.role,
        auth_ops = auth_state.ops().len(),
        pending_rotations = pending_rotations.len(),
        "starting share"
    );
    config.role.ensure_encrypted()?;
    match config.role {
        ShareRole::Seed | ShareRole::Leech => {
            Err(anyhow!("role {:?} is not supported", config.role))
        }
        ShareRole::Sync => {
            sync_loop(
                config,
                transfer,
                gossip,
                address_book,
                access,
                shares,
                topic,
                data_dir,
                peer_id_hex,
                identity,
                key,
                auth_state,
                pending_rotations,
                cmd_rx,
            )
            .await
        }
    }
}

/// Bidirectional sync. Both peers run this for the same share.
///
/// 3.3: vector clocks decide which announces dominate. Sequential edits in
/// either direction converge. Concurrent edits (each peer ahead on a
/// different counter) are detected and logged but not resolved — that's 3.4.
/// File deletions don't propagate yet — also 3.4.
#[allow(clippy::too_many_arguments)]
async fn sync_loop(
    config: ShareConfig,
    transfer: Arc<Transfer>,
    gossip: Gossip,
    address_book: AddressBook,
    access: Arc<Access>,
    shares: SharesMap,
    topic: Topic,
    data_dir: PathBuf,
    peer_id_hex: String,
    identity: SigningKey,
    key: Arc<RwLock<KeyRing>>,
    mut auth_state: AuthState,
    mut pending_rotations: Vec<SignedRotation>,
    mut cmd_rx: mpsc::Receiver<ShareCommand>,
) -> Result<()> {
    let root = config.root_path.clone();
    tokio::fs::create_dir_all(&root)
        .await
        .with_context(|| format!("create_dir_all {root:?}"))?;
    let root = root
        .canonicalize()
        .with_context(|| format!("canonicalize {root:?}"))?;

    let group_id = auth::group_id_for(&config.id);
    let mut rotation_buffer: Vec<SignedRotation> = Vec::new();

    // We left, but the tombstone wasn't written (a leave stopped half-way):
    // finish it.
    let me_now = MemberId(*identity.verifying_key().as_bytes());
    if auth_state.has_left(group_id, me_now) {
        let notices = access.removal_notices();
        leave_share(&data_dir, &config, &identity, &mut auth_state)?;
        access.drop_blobs(&config.id);
        let (tomb, ops) = tombstone::load(&data_dir, &config.id)?;
        access.set_members(&config.id, tomb.member_ids(), &[]).await;
        seed_tombstone_addresses(&address_book, &tomb).await;
        return tombstone_loop(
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
        .await;
    }

    seed_address_book(
        &address_book,
        &data_dir,
        &config.id,
        topic,
        &auth_state,
        group_id,
        &peer_id_hex,
    )
    .await;
    access
        .set_members(
            &config.id,
            member_ids(&auth_state, group_id),
            &auth_state.departed(group_id),
        )
        .await;
    // Two kinds of topic (`topics.rs`): the lobby, which anyone who ever
    // held a ticket can name, carries only key rotations and the auth ops
    // needed to check them; everything else goes on the current epoch's
    // content topic. Every topic is read by a task into `heard_rx`.
    let (heard_tx, mut heard_rx) = mpsc::channel::<HeardMsg>(256);
    let lobby = gossip.stream(topic).await?;
    let _lobby_reader = read_topic(lobby.subscribe(), Heard::Lobby, heard_tx.clone());
    let mut content = {
        let (epoch, k) = {
            let ring = key.read().await;
            (ring.current_epoch(), *ring.current_key())
        };
        join_content(
            &gossip,
            &address_book,
            &data_dir,
            &config,
            &auth_state,
            &peer_id_hex,
            epoch,
            &k,
            &heard_tx,
        )
        .await?
    };
    // The previous epoch's content topic, read (never written) for a
    // short drain window after a move.
    let mut draining: Option<(ContentTopic, Drain)> = None;
    let mut told_lobby = false;
    let me = MemberId(*identity.verifying_key().as_bytes());
    tracing::info!(share_id = %config.id, root = %root.display(), epoch = content.epoch, "sync started");

    // The idle timeout (`idle.rs`): the share's settings, the last-seen
    // times, how long this node was away, and when this run started.
    let timing = settings::timing();
    if timing.seconds_unit {
        tracing::warn!(share_id = %config.id,
            "PEERDUP_TEST_IDLE_UNIT=seconds: idle timeouts run on test timing (test builds only)");
    }
    #[cfg(feature = "idle-test-hooks")]
    {
        if let Some(shift) = skew::test_clock_offset() {
            tracing::warn!(share_id = %config.id, shift,
                "PEERDUP_TEST_CLOCK_OFFSET: the idle timeout reads a shifted clock (test builds only)");
        }
    }
    let started = tokio::time::Instant::now();
    let mut idle_state = IdleState {
        settings: settings::load(&data_dir, &config.id).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load the share's settings; the idle timeout is off until an Owner's record arrives");
            None
        }),
        seen: LastSeen::load(&data_dir, &config.id).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load the last-seen times; starting afresh");
            LastSeen::default()
        }),
        clock: ClockSamples::default(),
        started,
    };
    let started_at = skew::wall_now();
    let away: Option<u64> = idle_state
        .seen
        .heartbeat()
        .map(|h| u64::try_from(started_at.saturating_sub(h)).unwrap_or(0));
    idle_state
        .seen
        .sync_members(&member_ids(&auth_state, group_id), started_at);
    if let Some(t) = idle_state.timeout() {
        tracing::info!(share_id = %config.id, idle_timeout = %settings::format_duration(t),
            "members not seen for longer than the idle timeout are removed by an Owner");
    }
    let mut fresh_view = false;
    let mut presence_due = started;
    let mut save_due = started;
    let mut idle_tick = tokio::time::interval(timing.check_every);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle_hold: Option<idle::Hold> = None;
    let mut told_other_wire = false;

    let mut cache = BlobCache::load(&data_dir, &config.id);
    // The required epoch (`epochs`) is recomputed from the auth state and
    // the floor wherever it's used; both only change on this loop.
    let mut epoch_floor = crypto::load_epoch_floor(&data_dir, &config.id);
    let required_now =
        |auth: &AuthState, floor: u64| epochs::required(auth.required_epoch(), floor);
    let mut state = {
        let k = key.read().await;
        reconcile_on_start(
            &config,
            &transfer,
            &root,
            &data_dir,
            &peer_id_hex,
            &k,
            required_now(&auth_state, epoch_floor),
            &mut cache,
        )
        .await?
    };
    // The share's clock generation (`clockgen.rs`): the Owner-signed record
    // that started it, and our clock brought into it. A record made while
    // the daemon was stopped (`share-reset-clocks --data-dir`) takes
    // effect here.
    let mut clock_reset: Option<ClockReset> = clockgen::load(&data_dir, &config.id)
        .unwrap_or_else(|e| {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load the share's clock reset record; staying in generation 0 until an Owner's record arrives");
            None
        });
    if let Some(s) = state.as_mut() {
        let clock_gen = clockgen::generation_of(clock_reset.as_ref());
        if enter_generation(s, clock_gen, &peer_id_hex) {
            tracing::info!(share_id = %config.id, generation = clock_gen,
                "the share's clocks were reset by an Owner; started a new clock for this node's files");
            if let Err(e) = persist(&data_dir, &config.id, s) {
                tracing::warn!(error = ?e, "could not persist state");
            }
        }
    }
    if let Some(s) = &state {
        publish_sync_announce(
            &content.handle,
            s,
            &identity,
            group_id,
            &auth_state,
            required_now(&auth_state, epoch_floor),
        )
        .await;
    }

    let (_watcher, watch_tx, mut watch_rx) =
        spawn_fs_watcher(&root).with_context(|| format!("watching {root:?}"))?;
    let mut announce_tick = tokio::time::interval(ANNOUNCE_INTERVAL);
    announce_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    announce_tick.tick().await;

    // Remote versions are fetched and staged off this loop, so a slow
    // provider can't hold up IPC commands, auth ops, rotations or local
    // changes. At most one fetch runs per share; the newest announce that
    // arrives meanwhile waits in `next`. Dropping `fetch` aborts the task,
    // and its staged files are removed.
    let (fetch_tx, mut fetch_rx) = mpsc::channel::<FetchDone>(1);
    const SETTLE: Duration = Duration::from_millis(500);
    let mut change_due: Option<tokio::time::Instant> = None;
    let mut fetch: Option<FetchTask> = None;
    let mut next: Option<RemoteVersion> = None;
    let mut generation: u64 = 0;
    // A local change (or the first run's content) waits for the rotated
    // key: set when `publish_current` held something back.
    let mut held_back = state.is_none();
    // The keyring epoch we last re-encrypted under (or tried to), so a
    // republish is attempted once per epoch, not on every message.
    let mut republished_at: u64 = state.as_ref().map_or(0, |s| s.epoch);
    // Manifests refused for their key epochs, and the required epoch the
    // memo was built under.
    let mut refused: HashSet<String> = HashSet::new();
    let mut refused_under = required_now(&auth_state, epoch_floor);
    // Removals no key covers yet (a member left): since when, whether the
    // wait was logged, and when to try again after a failed rotation.
    let mut gap_since: Option<tokio::time::Instant> = None;
    let mut told_wait = false;
    let mut rotate_retry: Option<tokio::time::Instant> = None;

    loop {
        // The keyring has a new epoch (minted here, or a rotation that
        // arrived): content moves to its topic now, and the previous one
        // is only read until its drain window ends.
        let (have_epoch, have_key) = {
            let ring = key.read().await;
            (ring.current_epoch(), *ring.current_key())
        };
        if have_epoch != content.epoch {
            match join_content(
                &gossip,
                &address_book,
                &data_dir,
                &config,
                &auth_state,
                &peer_id_hex,
                have_epoch,
                &have_key,
                &heard_tx,
            )
            .await
            {
                Ok(next) => {
                    let old = std::mem::replace(&mut content, next);
                    tracing::info!(share_id = %config.id, from = old.epoch, to = content.epoch,
                        "moved the share's gossip to the new key's content topic; the old one drains");
                    // A drain still running for an older epoch ends here.
                    draining = Some((old, Drain::new(std::time::Instant::now())));
                    publish_auth_ops(&content.handle, &auth_state, &config.id).await;
                }
                Err(e) => tracing::warn!(error = ?e, share_id = %config.id,
                    "could not join the new key's content topic; retrying"),
            }
        }
        if draining
            .as_ref()
            .is_some_and(|(_, d)| d.over(std::time::Instant::now()))
        {
            if let Some((old, _)) = draining.take() {
                tracing::info!(share_id = %config.id, epoch = old.epoch,
                    "left the previous key's content topic");
            }
        }
        // A member left and no key covers it yet: an Owner mints one, the
        // designated rotator at once, the others after a grace period
        // (`auto_rotation`). A revocation's key is minted with its Remove.
        {
            let have = key.read().await.current_epoch();
            let gap_age = if auth_state.required_epoch() > have {
                gap_since
                    .get_or_insert_with(tokio::time::Instant::now)
                    .elapsed()
            } else {
                gap_since = None;
                told_wait = false;
                Duration::ZERO
            };
            let buffered = rotation_buffer.iter().any(|r| r.epoch > have);
            let may_try = rotate_retry.is_none_or(|t| tokio::time::Instant::now() >= t);
            match auto_rotation(&auth_state, group_id, me, have, buffered, gap_age) {
                AutoRotate::Now if may_try => {
                    match auto_rotate(
                        &config,
                        &data_dir,
                        &identity,
                        &key,
                        &auth_state,
                        &mut pending_rotations,
                    )
                    .await
                    {
                        Ok(epoch) => {
                            rotate_retry = None;
                            tracing::info!(share_id = %config.id, epoch,
                                "a member left: rotated the share key and queued it for the remaining members");
                        }
                        Err(e) => {
                            rotate_retry = Some(tokio::time::Instant::now() + ANNOUNCE_INTERVAL);
                            tracing::warn!(error = ?e, share_id = %config.id,
                                "a member left, but rotating the share key failed; retrying");
                        }
                    }
                }
                AutoRotate::Wait if !told_wait => {
                    told_wait = true;
                    tracing::info!(share_id = %config.id, have, grace_secs = LEAVE_ROTATE_GRACE.as_secs(),
                        "a member left; waiting for the share's first Owner to send the next key \
                         (this node mints it if it hasn't arrived after the grace period)");
                }
                _ => {}
            }
        }
        // Whenever the keyring has advanced past the version we publish
        // (a revocation or rotation here, or a rotated key installed from
        // gossip), or a change waited for the key, publish now: the same
        // version re-encrypted with the same clock, or a new one. Readers
        // record their own changes but have nothing to re-announce.
        let required = required_now(&auth_state, epoch_floor);
        if required != refused_under {
            refused.clear();
            refused_under = required;
        }
        let have = key.read().await.current_epoch();
        let stale = state.as_ref().is_some_and(|s| {
            epochs::needs_republish(s.epoch, have, required)
                && announce::may_publish(&auth_state, group_id, &identity)
        });
        if epochs::may_encrypt(have, required) && (held_back || (stale && have > republished_at)) {
            held_back = false;
            republished_at = have;
            let outcome = {
                let k = key.read().await;
                publish_current(
                    &config,
                    &transfer,
                    &root,
                    &data_dir,
                    &peer_id_hex,
                    &k,
                    required,
                    state.as_ref(),
                    &mut cache,
                )
                .await
            };
            if let Some(s) = handle_published(
                outcome,
                &config.id,
                &content.handle,
                &identity,
                group_id,
                &auth_state,
                required,
                &mut held_back,
            )
            .await
            {
                state = Some(s);
            }
        }

        tokio::select! {
            // Debounce: every event pushes the deadline back; the check runs
            // once things have been quiet for SETTLE. Both arms are
            // cancel-safe, so an event is never lost when another arm wins
            // the select (the old `debounce()` future consumed the first
            // event and dropped it whenever that happened).
            Some(()) = watch_rx.recv() => {
                change_due = Some(tokio::time::Instant::now() + SETTLE);
            }
            _ = sleep_until_due(change_due) => {
                change_due = None;
                tracing::debug!(share_id = %config.id, "filesystem changed; checking for a new version");
                let outcome = {
                    let k = key.read().await;
                    publish_current(&config, &transfer, &root, &data_dir, &peer_id_hex, &k, required, state.as_ref(), &mut cache).await
                };
                if let Some(mut s) = handle_published(outcome, &config.id, &content.handle, &identity, group_id, &auth_state, required, &mut held_back).await {
                    // A first version, made from nothing, starts in the
                    // share's generation like any other.
                    if enter_generation(&mut s, clockgen::generation_of(clock_reset.as_ref()), &peer_id_hex) {
                        if let Err(e) = persist(&data_dir, &config.id, &s) {
                            tracing::warn!(error = ?e, "could not persist state");
                        }
                    }
                    state = Some(s);
                }
            }
            _ = announce_tick.tick() => {
                if let Some(s) = &state {
                    publish_sync_announce(&content.handle, s, &identity, group_id, &auth_state, required).await;
                }
                publish_auth_ops(&content.handle, &auth_state, &config.id).await;
                // On the lobby: our rotations, and the ops that make us an
                // Owner, so a member that missed them can check our
                // rotations and follow us to the new content topic.
                if !pending_rotations.is_empty() {
                    publish_ops(&lobby, &auth_state.owner_grant_past(group_id, me), &config.id, "lobby auth ops").await;
                    publish_pending_rotations(&lobby, &pending_rotations, &config.id).await;
                }
                if let Some(s) = &idle_state.settings {
                    publish_msg(&content.handle, ShareMsg::Settings(s.clone()), &config.id, "settings").await;
                }
                if let Some(r) = &clock_reset {
                    publish_msg(&content.handle, ShareMsg::ClockReset(r.clone()), &config.id, "clock reset").await;
                }
                // Members with an open connection through the gate are online.
                let now = skew::wall_now();
                for m in access.connected() {
                    if auth_state.is_member(group_id, m) {
                        idle_state.seen.observe(m, now, now);
                    }
                }
                let tick_at = tokio::time::Instant::now();
                if tick_at >= presence_due {
                    presence_due = tick_at + timing.presence_every;
                    let p = Presence::sign(&identity, group_id, now, idle_state.seen.view(timing.view_granularity));
                    publish_msg(&content.handle, ShareMsg::Presence(p), &config.id, "presence").await;
                }
                if tick_at >= save_due {
                    save_due = tick_at + timing.save_every;
                    if let Err(e) = idle_state.seen.save(&data_dir, &config.id, now) {
                        tracing::warn!(error = ?e, share_id = %config.id, "could not save the last-seen times");
                    }
                }
            }
            _ = idle_tick.tick() => {
                let now = skew::wall_now();
                let have = key.read().await.current_epoch();
                // A record whose author is no longer an Owner is refused by
                // anyone who hasn't accepted it yet: the designated Owner
                // signs the same value again.
                if auth_state.designated_owner(group_id) == Some(me) {
                    if let Some(again) = settings::resign_if_stale(idle_state.settings.as_ref(), &auth_state, group_id, &identity) {
                        match settings::save(&data_dir, &config.id, &again) {
                            Ok(()) => {
                                tracing::info!(share_id = %config.id,
                                    "signed the share's settings again: their author is no longer an Owner");
                                idle_state.settings = Some(again);
                            }
                            Err(e) => tracing::warn!(error = ?e, share_id = %config.id, "could not save the share's settings"),
                        }
                    }
                    if let Some(again) = clockgen::resign_if_stale(clock_reset.as_ref(), &auth_state, group_id, &identity) {
                        match clockgen::save(&data_dir, &config.id, &again) {
                            Ok(()) => {
                                tracing::info!(share_id = %config.id, generation = again.generation,
                                    "signed the share's clock reset again: its author is no longer an Owner");
                                clock_reset = Some(again);
                            }
                            Err(e) => tracing::warn!(error = ?e, share_id = %config.id, "could not save the share's clock reset"),
                        }
                    }
                }
                idle_state.clock.retain_members(&member_ids(&auth_state, group_id));
                let situation = idle::Situation {
                    timeout: idle_state.timeout(),
                    is_owner: auth_state.role_of(group_id, me) == Some(AuthRole::Owner),
                    uptime: started.elapsed(),
                    away,
                    fresh_view,
                    current_epoch: have,
                    required_epoch: required,
                    rotation_buffered: rotation_buffer.iter().any(|r| r.epoch > have),
                    clock: idle_state.clock_estimate(&auth_state, group_id, me),
                };
                match idle::may_enforce(&situation, &timing) {
                    Err(hold) => {
                        // One line per share each time the reason changes;
                        // the check runs again on the next tick.
                        if idle_hold != Some(hold) {
                            idle_hold = Some(hold);
                            match hold {
                                idle::Hold::ClockSkewed => tracing::warn!(
                                    share_id = %config.id,
                                    offset_secs = situation.clock.offset().unwrap_or(0),
                                    tolerance_secs = skew::CLOCK_TOLERANCE_SECS,
                                    "not removing idle members: by the other members' clocks this node's clock is {} theirs; fix the clock (is NTP running?)",
                                    skew::describe_offset(situation.clock.offset().unwrap_or(0))),
                                idle::Hold::ClockUnchecked => tracing::info!(
                                    share_id = %config.id, clock = ?situation.clock,
                                    "not removing idle members for now: too few members online to check this node's clock"),
                                idle::Hold::BackFromAbsence | idle::Hold::KeyInFlight => tracing::info!(
                                    share_id = %config.id, ?hold, "not removing idle members for now"),
                                _ => tracing::debug!(share_id = %config.id, ?hold, "not removing idle members"),
                            }
                        }
                    }
                    Ok(idle::Enforce { timeout, offset }) => {
                        idle_hold = None;
                        let due = idle_due(&auth_state, group_id, me, &idle_state.seen, timeout, now, offset, &timing);
                        if !due.is_empty() {
                            let targets: Vec<MemberId> = due.iter().map(|d| d.member).collect();
                            match remove_members_live(&config, &data_dir, &identity, &key, &mut auth_state, &mut pending_rotations, &targets, epoch_floor).await {
                                Ok(epoch) => {
                                    for d in &due {
                                        tracing::info!(share_id = %config.id, member = %d.member.to_hex(),
                                            last_seen = %lastseen::describe_time(d.last_seen),
                                            idle_timeout = %settings::format_duration(timeout),
                                            "removed an idle member");
                                    }
                                    tracing::info!(share_id = %config.id, removed = due.len(), epoch,
                                        "rotated the share key once for the idle members removed");
                                }
                                Err(e) => tracing::warn!(error = ?e, share_id = %config.id, "removing idle members failed"),
                            }
                            access.set_members(&config.id, member_ids(&auth_state, group_id), &auth_state.departed(group_id)).await;
                            idle_state.seen.sync_members(&member_ids(&auth_state, group_id), now);
                        }
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                let next = handle_share_command(
                    cmd,
                    &access,
                    &config,
                    &data_dir,
                    &identity,
                    &key,
                    &mut auth_state,
                    &mut pending_rotations,
                    epoch_floor,
                    &mut idle_state,
                ).await;
                match next {
                    AfterCommand::Continue => {
                        // `share-reset-clocks` saved a new record: take it up.
                        match clockgen::load(&data_dir, &config.id) {
                            Ok(Some(r)) if r.generation > clockgen::generation_of(clock_reset.as_ref()) => {
                                let clock_gen = r.generation;
                                clock_reset = Some(r);
                                // Whatever is being fetched is from the old generation.
                                fetch = None;
                                if let Some(s) = state.as_mut() {
                                    if enter_generation(s, clock_gen, &peer_id_hex) {
                                        if let Err(e) = persist(&data_dir, &config.id, s) {
                                            tracing::warn!(error = ?e, "could not persist state");
                                        }
                                    }
                                }
                                tracing::info!(share_id = %config.id, generation = clock_gen,
                                    "reset the share's clocks; telling the members");
                            }
                            Ok(_) => {}
                            Err(e) => tracing::warn!(error = ?e, share_id = %config.id,
                                "could not read the share's clock reset record"),
                        }
                    }
                    AfterCommand::Exit => {
                        access.remove_share(&config.id).await;
                        return Ok(());
                    }
                    AfterCommand::Leave(notices) => {
                        // Nothing is fetched, published or applied from here
                        // on; the share's state is gone, the tombstone stays.
                        drop(fetch.take());
                        access.drop_blobs(&config.id);
                        let (tomb, ops) = tombstone::load(&data_dir, &config.id)?;
                        // Keep the topics we are on (no leave and re-join);
                        // the readers stop, the tombstone reads them itself.
                        let ContentTopic { handle: content_handle, _reader: content_reader, .. } = content;
                        drop((content_reader, _lobby_reader, draining));
                        let content_handle = (tomb.content_topic.map(|t| Topic::from(t.0))
                            == Some(content_handle.topic()))
                            .then_some(content_handle);
                        return tombstone_loop(
                            &tomb,
                            &ops,
                            &gossip,
                            Some(lobby),
                            content_handle,
                            &access,
                            &shares,
                            &data_dir,
                            &mut cmd_rx,
                            notices,
                        )
                        .await;
                    }
                }
                // An invite or a revocation may have changed who's in.
                access.set_members(&config.id, member_ids(&auth_state, group_id), &auth_state.departed(group_id)).await;
                idle_state.seen.sync_members(&member_ids(&auth_state, group_id), skew::wall_now());
            }
            Some((heard, item)) = heard_rx.recv() => {
                let Some(payload) = item else {
                    // The lobby or the current content topic closed: the
                    // gossip layer is going away. An old topic's reader
                    // ending is expected.
                    if heard == Heard::Lobby || heard == (Heard::Content { epoch: content.epoch }) {
                        break Ok(());
                    }
                    continue;
                };
                let Some(msg) = wire::decode(&payload) else {
                    match wire::foreign_version(&payload) {
                        Some(theirs) if !told_other_wire => {
                            told_other_wire = true;
                            tracing::warn!(share_id = %config.id, theirs, ours = wire::WIRE_VERSION,
                                "a member runs a rust-peerdup with another gossip wire format and can't sync \
                                 with this node; every member must run the same version");
                        }
                        _ => tracing::debug!(share_id = %config.id, len = payload.len(), "ignoring a message that isn't wire v6"),
                    }
                    continue;
                };
                #[cfg(feature = "topic-test-hooks")]
                tracing::info!(share_id = %config.id, topic = %heard, kind = topics::kind(&msg),
                    "test hook: gossip message received");
                // The lobby carries only rotations and auth ops; anything
                // else there is from a node that doesn't follow the format.
                if heard == Heard::Lobby && !topics::lobby_accepts(&msg) {
                    if !told_lobby {
                        told_lobby = true;
                        tracing::warn!(share_id = %config.id, kind = topics::kind(&msg),
                            "ignored a message on the share's lobby topic, which carries only key \
                             rotations and auth ops (a member on another rust-peerdup version?)");
                    }
                    continue;
                }
                if heard == (Heard::Content { epoch: content.epoch }) {
                    if let Some((_, d)) = draining.as_mut() {
                        d.saw_new_topic(std::time::Instant::now());
                    }
                }
                let ann = match msg {
                    ShareMsg::Announce(ann) => ann,
                    ShareMsg::AuthOps { ops } => {
                        let before = auth_state.ops().len();
                        match apply_auth_ops(&mut auth_state, ops, &data_dir, &config.id) {
                            Ok(0) => {}
                            Ok(_) => {
                                access.set_members(&config.id, member_ids(&auth_state, group_id), &auth_state.departed(group_id)).await;
                                // Authoring an op is activity; counted when the
                                // op is first applied here.
                                let now = skew::wall_now();
                                let authors: Vec<MemberId> = auth_state.ops()[before..].iter().map(|op| op.author).collect();
                                idle_state.seen.sync_members(&member_ids(&auth_state, group_id), now);
                                for a in authors {
                                    if auth_state.is_member(group_id, a) {
                                        idle_state.seen.observe(a, now, now);
                                    }
                                }
                            }
                            Err(e) => tracing::warn!(error = ?e, share_id = %config.id, "auth apply failed"),
                        }
                        continue;
                    }
                    ShareMsg::Presence(p) => {
                        if p.sender == me {
                            continue;
                        }
                        let now = skew::wall_now();
                        // A member's signed send time is a clock sample
                        // (`skew.rs`), even one too far ahead to count as
                        // activity: that is how a slow clock here shows.
                        let checked = p.verify_sender(&auth_state, group_id).map(|()| {
                            idle_state.clock.record(p.sender, p.sent_at, idle_state.started.elapsed());
                        }).and_then(|()| p.check_sent_at(now));
                        match checked {
                            Ok(()) => {
                                p.apply(&mut idle_state.seen, &auth_state, group_id, now);
                                fresh_view = true;
                            }
                            Err(e) => tracing::debug!(error = %e, share_id = %config.id,
                                sender = %p.sender.to_hex(), "ignoring a presence message"),
                        }
                        continue;
                    }
                    ShareMsg::Settings(incoming) => {
                        match settings::accept(idle_state.settings.as_ref(), &incoming, &auth_state, group_id) {
                            Ok(true) => {
                                if let Err(e) = settings::save(&data_dir, &config.id, &incoming) {
                                    tracing::warn!(error = ?e, share_id = %config.id, "could not save the share's settings");
                                }
                                tracing::info!(share_id = %config.id, author = %incoming.author.to_hex(),
                                    idle_timeout = %settings::describe(incoming.idle_timeout_secs),
                                    "share settings changed");
                                idle_state.settings = Some(incoming);
                            }
                            Ok(false) => {}
                            Err(e) => tracing::debug!(error = %e, share_id = %config.id, "ignoring share settings"),
                        }
                        continue;
                    }
                    ShareMsg::ClockReset(incoming) => {
                        match clockgen::accept(clock_reset.as_ref(), &incoming, &auth_state, group_id) {
                            Ok(true) => {
                                if let Err(e) = clockgen::save(&data_dir, &config.id, &incoming) {
                                    tracing::warn!(error = ?e, share_id = %config.id, "could not save the share's clock reset");
                                }
                                let went_up = incoming.generation > clockgen::generation_of(clock_reset.as_ref());
                                let clock_gen = incoming.generation;
                                let author = incoming.author;
                                clock_reset = Some(incoming);
                                if went_up {
                                    // Whatever is being fetched or waits is
                                    // from the old generation.
                                    fetch = None;
                                    next = None;
                                    if let Some(s) = state.as_mut() {
                                        if enter_generation(s, clock_gen, &peer_id_hex) {
                                            if let Err(e) = persist(&data_dir, &config.id, s) {
                                                tracing::warn!(error = ?e, "could not persist state");
                                            }
                                        }
                                    }
                                    tracing::info!(share_id = %config.id, generation = clock_gen, author = %author.to_hex(),
                                        "the share's clocks were reset by an Owner; started a new clock for this node's files");
                                }
                            }
                            Ok(false) => {}
                            Err(e) => tracing::debug!(error = %e, share_id = %config.id, "ignoring a clock reset"),
                        }
                        continue;
                    }
                    ShareMsg::KeyRotation(rot) => {
                        if let Err(e) = apply_key_rotation(
                            rot,
                            &auth_state,
                            group_id,
                            &identity,
                            &key,
                            &mut rotation_buffer,
                            &data_dir,
                            &config.id,
                            &mut epoch_floor,
                        ).await {
                            tracing::warn!(error = ?e, share_id = %config.id, "key rotation handler failed");
                        }
                        continue;
                    }
                };

                if ann.provider == peer_id_hex {
                    continue; // our own, echoed back
                }
                if let Err(e) = ann.verify(&auth_state, group_id) {
                    tracing::warn!(error = %e, share_id = %config.id, provider = %ann.provider, "ignoring announce");
                    continue;
                }
                // A signed announce is activity, at the version's time.
                if let Ok(signer) = MemberId::from_hex(&ann.provider) {
                    let now = skew::wall_now();
                    idle_state.seen.observe(signer, ann.timestamp.timestamp(), now);
                }
                // Clocks are only compared within one generation. An older
                // one is from a member that hasn't heard of the reset yet
                // (it gets the record on the next tick); a newer one we
                // can't check until an Owner's record for it arrives.
                let clock_gen = clockgen::generation_of(clock_reset.as_ref());
                if ann.clock.generation() != clock_gen {
                    tracing::debug!(share_id = %config.id, provider = %ann.provider,
                        theirs = ann.clock.generation(), ours = clock_gen,
                        "ignoring an announce from another clock generation");
                    continue;
                }
                if refused.contains(&ann.manifest) {
                    tracing::debug!(share_id = %config.id, manifest = %ann.manifest,
                        "ignoring a re-announce of a version refused for its key epoch");
                    continue;
                }
                let Announce {
                    manifest,
                    provider,
                    version_hash: remote_vhash,
                    clock: remote_clock,
                    timestamp: remote_ts,
                    ..
                } = ann;

                let remote = RemoteVersion {
                    manifest,
                    provider,
                    version_hash: remote_vhash,
                    clock: remote_clock,
                    timestamp: remote_ts,
                };
                // A peer announcing our exact version has it: it becomes
                // the base later concurrent edits are measured against.
                if let Some(s) = state.as_mut() {
                    if s.clock == remote.clock && s.version_hash == remote.version_hash && s.base != s.manifest {
                        s.base = s.manifest.clone();
                        if let Err(e) = persist(&data_dir, &config.id, s) {
                            tracing::warn!(error = ?e, "could not persist state");
                        }
                    }
                }
                // The same files under a clock ours doesn't cover (after a
                // reset every member is in that position): nothing to fetch.
                if let Some(s) = state.as_mut() {
                    if merge_same_files(s, &remote) {
                        tracing::info!(share_id = %config.id, provider = %remote.provider, clock = ?s.clock.0,
                            "a member has the same files as this node: merged its clock, nothing to fetch");
                        if let Err(e) = persist(&data_dir, &config.id, s) {
                            tracing::warn!(error = ?e, "could not persist state");
                        }
                        continue;
                    }
                }
                match judge(&config.id, state.as_ref(), &remote) {
                    Verdict::Ignore | Verdict::LocalWins => {}
                    Verdict::Fetch { .. } if fetch.is_some() => {
                        // One fetch per share at a time; keep the newest
                        // version that isn't older than the one waiting.
                        let older = next
                            .as_ref()
                            .is_some_and(|n| n.clock.compare(&remote.clock) == ClockOrdering::SelfDominates);
                        if !older {
                            tracing::debug!(share_id = %config.id, "a fetch is running; queued the announce");
                            next = Some(remote);
                        }
                    }
                    Verdict::Fetch { .. } => {
                        fetch = Some(start_fetch(&mut generation, remote, &config.id, &transfer, &root, &key, required, &fetch_tx).await);
                    }
                }
            }
            Some(done) = fetch_rx.recv() => {
                if fetch.as_ref().map(|f| f.generation) != Some(done.generation) {
                    tracing::debug!(share_id = %config.id, "discarding the result of a superseded fetch");
                    continue;
                }
                fetch = None;
                let FetchDone { remote, result, .. } = done;
                // Check the key epoch again against the required epoch as
                // it is *now*: a revocation may have arrived mid-fetch.
                let result = result.and_then(|staged| {
                    transfer::check_version_epochs(staged.epoch, std::iter::empty::<u64>(), required)?;
                    Ok(staged)
                });
                match result {
                    Err(e) => match e.downcast_ref::<transfer::EpochRefused>() {
                        Some(refusal) => {
                            tracing::warn!(share_id = %config.id, provider = %remote.provider,
                                manifest = %remote.manifest, version_hash = %remote.version_hash,
                                "refused a remote version: {refusal}");
                            if refused.len() >= REFUSED_MEMO_CAP {
                                refused.clear();
                            }
                            refused.insert(remote.manifest.clone());
                        }
                        None => tracing::warn!(error = ?e, share_id = %config.id, "apply_remote failed"),
                    },
                    // The share may have moved on while the fetch ran (a
                    // local edit, or a version applied in between), so
                    // decide again before touching the root.
                    Ok(staged) => match judge(&config.id, state.as_ref(), &remote) {
                        Verdict::Ignore => {
                            tracing::info!(share_id = %config.id, version_hash = %remote.version_hash,
                                "fetched version is no longer newer; discarding");
                        }
                        Verdict::LocalWins => drop(staged),
                        Verdict::Fetch { concurrent } => match commit_remote(&root, staged, &remote, state.as_ref(), &mut cache, concurrent, &peer_id_hex[..8]) {
                            Ok((new_state, blobs, rescan)) => {
                                // We serve it from now on (we announce it
                                // below): its blobs become fetchable by
                                // this share's members.
                                access.record_version(&config.id, blobs);
                                if rescan {
                                    // Conflict copies or files kept from our
                                    // side: publish them as a newer version.
                                    let _ = watch_tx.send(());
                                }
                                tracing::info!(share_id = %config.id, version_hash = %new_state.version_hash,
                                    epoch = new_state.epoch, "applied remote version");
                                if let Err(e) = persist(&data_dir, &config.id, &new_state) {
                                    tracing::warn!(error = ?e, "could not persist state");
                                }
                                if let Err(e) = cache.save(&data_dir, &config.id) {
                                    tracing::warn!(error = ?e, "could not save blob cache");
                                }
                                publish_sync_announce(&content.handle, &new_state, &identity, group_id, &auth_state, required).await;
                                state = Some(new_state);
                            }
                            Err(e) => tracing::warn!(error = ?e, share_id = %config.id, "apply_remote failed"),
                        },
                    },
                }
                let clock_gen = clockgen::generation_of(clock_reset.as_ref());
                if let Some(queued) = next.take().filter(|q| q.clock.generation() == clock_gen) {
                    match judge(&config.id, state.as_ref(), &queued) {
                        Verdict::Fetch { .. } if refused.contains(&queued.manifest) => {}
                        Verdict::Fetch { .. } => {
                            fetch = Some(start_fetch(&mut generation, queued, &config.id, &transfer, &root, &key, required, &fetch_tx).await);
                        }
                        Verdict::Ignore | Verdict::LocalWins => {}
                    }
                }
            }
        }
    }
}

/// Log and announce what `publish_current` did, and return the new state
/// if there is one. A held-back change sets `held_back`, so the loop
/// publishes it once the rotated key arrives.
#[allow(clippy::too_many_arguments)]
async fn handle_published(
    outcome: Result<Published>,
    share_id: &str,
    topic_handle: &GossipHandle,
    identity: &SigningKey,
    group_id: MemberId,
    auth_state: &AuthState,
    required: u64,
    held_back: &mut bool,
) -> Option<ShareState> {
    let new_state = match outcome {
        Ok(Published::Unchanged) => return None,
        Ok(Published::Held { have, required }) => {
            *held_back = true;
            tracing::info!(
                share_id,
                have,
                required,
                "local change waits for the share's next key (a member left or was revoked); \
                 it is published once the key arrives"
            );
            return None;
        }
        Ok(Published::New(s)) => {
            tracing::info!(
                share_id,
                version_hash = %s.version_hash,
                clock = ?s.clock.0,
                epoch = s.epoch,
                "local change detected"
            );
            if !announce::may_publish(auth_state, group_id, identity) {
                tracing::warn!(
                    share_id,
                    "you are a Reader of this share; local changes are not shared"
                );
            }
            s
        }
        Ok(Published::Republished(s)) => {
            tracing::info!(
                share_id,
                version_hash = %s.version_hash,
                manifest = %s.manifest_hash,
                "republished under epoch {}",
                s.epoch
            );
            s
        }
        Err(e) => {
            tracing::warn!(error = ?e, share_id, "publishing the current version failed");
            return None;
        }
    };
    publish_sync_announce(
        topic_handle,
        &new_state,
        identity,
        group_id,
        auth_state,
        required,
    )
    .await;
    Some(new_state)
}

/// What the share loop does after a command.
enum AfterCommand {
    Continue,
    /// Shutdown: stop the share task.
    Exit,
    /// Left: the tombstone replaced the share's state; send it until a
    /// member confirms. Carries the confirmation subscription, taken
    /// before anything was sent.
    Leave(tokio::sync::broadcast::Receiver<(MemberId, String)>),
}

/// Dispatch a `ShareCommand` against the share-loop's owned state.
#[allow(clippy::too_many_arguments)]
async fn handle_share_command(
    cmd: ShareCommand,
    access: &Access,
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    epoch_floor: u64,
    idle_state: &mut IdleState,
) -> AfterCommand {
    match cmd {
        ShareCommand::Invite {
            invitee,
            auth_role,
            suggested_role,
            reply,
        } => {
            let result = handle_invite(
                config,
                data_dir,
                identity,
                key,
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
                config,
                data_dir,
                identity,
                key,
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
            let result = handle_revoke(
                config,
                data_dir,
                identity,
                key,
                auth_state,
                pending_rotations,
                target,
                epoch_floor,
            )
            .await;
            let _ = reply.send(result);
            AfterCommand::Continue
        }
        ShareCommand::RotateKey { reply } => {
            let result = handle_rotate_key(
                config,
                data_dir,
                identity,
                key,
                auth_state,
                pending_rotations,
                epoch_floor,
            )
            .await;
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
struct TombTopic {
    topic: Topic,
    heard: Heard,
    handle: GossipHandle,
    _reader: Reader,
    /// Send every op here, or only our `Remove` (the lobby).
    full: bool,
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
async fn tombstone_loop(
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
async fn send_tombstone(handle: &GossipHandle, ops: &[SignedOp], share_id: &str) -> bool {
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

/// Answer a command for a share being left: only Shutdown is honoured
/// (returns `true`); Leave is already under way; everything else is
/// refused.
fn reply_while_leaving(cmd: ShareCommand, share_id: &str) -> bool {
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

/// What an Owner's share loop does about removals no key covers yet.
#[derive(Debug, PartialEq, Eq)]
enum AutoRotate {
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
fn auto_rotation(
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
async fn auto_rotate(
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

#[allow(clippy::too_many_arguments)]
async fn handle_invite(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &mut AuthState,
    invitee: MemberId,
    auth_role: AuthRole,
    suggested_role: ShareRole,
    epoch_floor: u64,
    share_settings: &mut Option<SignedSettings>,
) -> Result<String> {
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

#[allow(clippy::too_many_arguments)]
async fn handle_revoke(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    target: MemberId,
    epoch_floor: u64,
) -> Result<u64> {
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
async fn handle_rotate_key(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    epoch_floor: u64,
) -> Result<u64> {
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

/// Members this node removes now for being idle: the designated Owner at
/// the timeout, any other Owner a grace period later (`idle::limit_for`),
/// each idle by this node's clock (`now`) and by the other members'
/// (`now + offset`, `idle::idle_by_both_clocks`).
#[allow(clippy::too_many_arguments)]
fn idle_due(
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
async fn remove_members_live(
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

/// How `share-prune` treats this node's clock.
#[derive(Debug, Clone, Copy)]
struct PruneClock {
    estimate: Estimate,
    /// `--ignore-clock`: go ahead even if the clock looks wrong.
    ignore: bool,
    /// This node's wall clock.
    now: i64,
}

/// `share-prune`: remove `members` in one batch if each is still idle for
/// longer than `limit` seconds in this node's view (Owners and this node
/// never are). The CLI listed them from the same view and asked first.
/// With a skewed clock, or too few members online to check it, it
/// refuses unless told to ignore the clock; with the clock in step, each
/// member must be idle by both clocks.
#[allow(clippy::too_many_arguments)]
async fn handle_prune(
    config: &ShareConfig,
    data_dir: &Path,
    identity: &SigningKey,
    key: &Arc<RwLock<KeyRing>>,
    auth_state: &mut AuthState,
    pending_rotations: &mut Vec<SignedRotation>,
    seen: &LastSeen,
    limit: u64,
    members: &[MemberId],
    clock: PruneClock,
    epoch_floor: u64,
) -> Result<u64> {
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
    let epoch = remove_members_live(
        config,
        data_dir,
        identity,
        key,
        auth_state,
        pending_rotations,
        members,
        epoch_floor,
    )
    .await?;
    for d in due.iter().filter(|d| members.contains(&d.member)) {
        tracing::info!(share_id = %config.id, member = %d.member.to_hex(),
            last_seen = %lastseen::describe_time(d.last_seen), "pruned an idle member");
    }
    Ok(epoch)
}

#[derive(Debug, Clone)]
struct ShareState {
    /// Deterministic, content-derived. Same content → same hash on every peer.
    version_hash: String,
    /// Hash of this version's encrypted manifest blob in our store; what we
    /// announce. Peers that fetched the version announce the same one.
    /// Empty while nothing is published (`epoch` 0).
    manifest_hash: String,
    /// Key epoch the manifest (and every file blob) is encrypted under; 0
    /// if not published, which happens when the daemon starts while it
    /// waits for a revocation's rotated key. Only a version at or above
    /// the required epoch is announced (`epochs::announceable`).
    epoch: u64,
    /// Per-peer counters. Identifies the logical version across peers.
    clock: VectorClock,
    /// When this version was created. Tiebreaker for LWW conflict resolution.
    timestamp: DateTime<Utc>,
    /// Files in this version, relative to the share root, with the
    /// plaintext hash we published or applied. Orphan deletion and
    /// conflict copies compare the disk against it.
    manifest: FileMap,
    /// Files of the last version known to be shared with a peer: one we
    /// applied, or ours when a peer announced it back. A concurrent apply
    /// counts a file as changed by us if it differs from this.
    base: FileMap,
}

/// Path (relative to the share root) to the blake3 of its plaintext.
type FileMap = BTreeMap<PathBuf, [u8; 32]>;

fn to_hex_map(m: &FileMap) -> BTreeMap<PathBuf, String> {
    m.iter()
        .map(|(p, h)| (p.clone(), blake3::Hash::from_bytes(*h).to_hex().to_string()))
        .collect()
}

fn from_hex_map(m: &BTreeMap<PathBuf, String>) -> FileMap {
    m.iter()
        .filter_map(|(p, h)| Some((p.clone(), *blake3::Hash::from_hex(h).ok()?.as_bytes())))
        .collect()
}

fn persist(data_dir: &Path, share_id: &str, s: &ShareState) -> Result<()> {
    share_state::save(
        data_dir,
        share_id,
        &PersistedState {
            format: share_state::STATE_FORMAT,
            version_hash: s.version_hash.clone(),
            clock: s.clock.clone(),
            timestamp: s.timestamp,
            manifest: s.manifest.keys().cloned().collect(),
            files: to_hex_map(&s.manifest),
            base: to_hex_map(&s.base),
        },
    )
}

/// Decide initial state at daemon start. Four cases over (persisted, on-disk):
/// - empty share, no persisted state → None (waits for content)
/// - content present, no persisted state → first run; clock = {our_peer: 1}
/// - content matches persisted vhash → resume cleanly at persisted clock
/// - content differs from persisted vhash → out-of-band edit; bump our counter
///
/// Every case with content (re)publishes it to the blob store, which is a
/// cache and may have been wiped, under the current key epoch.
///
/// While the keyring is below the required epoch (a revocation's rotated
/// key hasn't arrived), nothing is encrypted: the persisted version comes
/// back unpublished (`epoch` 0) and the share loop publishes it, and any
/// out-of-band edit, once the key is here (`epochs::needs_republish`).
#[allow(clippy::too_many_arguments)]
async fn reconcile_on_start(
    config: &ShareConfig,
    transfer: &Transfer,
    root: &Path,
    data_dir: &Path,
    peer_id_hex: &str,
    key: &KeyRing,
    required: u64,
    cache: &mut BlobCache,
) -> Result<Option<ShareState>> {
    let persisted = share_state::load(data_dir, &config.id)?;
    if !has_content(root)? {
        if persisted.is_some() {
            tracing::warn!(
                share_id = %config.id,
                "persisted state exists but share root is empty; waiting for content"
            );
        }
        return Ok(None);
    }

    let epoch = key.current_epoch();
    if !epochs::may_encrypt(epoch, required) {
        tracing::info!(
            share_id = %config.id,
            have = epoch,
            required,
            "this share had a revocation and its rotated key hasn't arrived; \
             nothing is published until it does"
        );
        return Ok(persisted.map(|p| ShareState {
            version_hash: p.version_hash,
            manifest_hash: String::new(),
            epoch: 0,
            clock: p.clock,
            timestamp: p.timestamp,
            manifest: from_hex_map(&p.files),
            base: from_hex_map(&p.base),
        }));
    }

    let (disk_vh, manifest, files) = snapshot_content(root)?;
    let manifest_hash = transfer
        .publish(&config.id, root, &files, key, cache)
        .await?;
    cache.save(data_dir, &config.id)?;

    let state = match persisted {
        Some(p) if p.version_hash == disk_vh => {
            tracing::info!(
                share_id = %config.id,
                clock = ?p.clock.0,
                version_hash = %disk_vh,
                epoch,
                "resumed at persisted clock"
            );
            return Ok(Some(ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock: p.clock,
                timestamp: p.timestamp,
                manifest,
                base: from_hex_map(&p.base),
            }));
        }
        Some(p) => {
            let mut clock = p.clock.clone();
            clock.increment(peer_id_hex);
            tracing::info!(share_id = %config.id, clock = ?clock.0, epoch,
                "out-of-band edit detected; bumped clock");
            ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock,
                timestamp: Utc::now(),
                manifest,
                base: from_hex_map(&p.base),
            }
        }
        None => {
            let mut clock = VectorClock::new();
            clock.increment(peer_id_hex);
            tracing::info!(share_id = %config.id, version_hash = %disk_vh, epoch,
                "first run: adopted local content");
            ShareState {
                version_hash: disk_vh,
                manifest_hash,
                epoch,
                clock,
                timestamp: Utc::now(),
                manifest,
                base: FileMap::new(),
            }
        }
    };
    persist(data_dir, &config.id, &state)?;
    Ok(Some(state))
}

/// What `publish_current` did.
#[derive(Debug)]
enum Published {
    /// Nothing to do: no content, or the current version is on disk and
    /// already published under the current key.
    Unchanged,
    /// There is something to publish, but the keyring is below the
    /// required epoch: nothing was encrypted. The share loop tries again
    /// once the key arrives.
    Held { have: u64, required: u64 },
    /// A new version (local change): the clock was bumped.
    New(ShareState),
    /// The same version (same version hash, clock and timestamp)
    /// re-encrypted under the current key: a new manifest hash only.
    Republished(ShareState),
}

/// Publish what is on disk: a new version if the content changed, or the
/// current version again if it is encrypted under an older key epoch than
/// the keyring's (after a rotation). Nothing is encrypted while the
/// keyring is below `required`.
#[allow(clippy::too_many_arguments)]
async fn publish_current(
    config: &ShareConfig,
    transfer: &Transfer,
    root: &Path,
    data_dir: &Path,
    peer_id_hex: &str,
    key: &KeyRing,
    required: u64,
    current: Option<&ShareState>,
    cache: &mut BlobCache,
) -> Result<Published> {
    if !has_content(root)? {
        return Ok(Published::Unchanged);
    }
    let (new_vhash, new_manifest, files) = snapshot_content(root)?;
    tracing::debug!(share_id = %config.id, files = files.len(), "snapshot taken");
    let epoch = key.current_epoch();
    let changed = current.is_none_or(|s| s.version_hash != new_vhash);
    let stale = current.is_some_and(|s| s.epoch < epoch);
    if !changed && !stale {
        return Ok(Published::Unchanged);
    }
    if !epochs::may_encrypt(epoch, required) {
        return Ok(Published::Held {
            have: epoch,
            required,
        });
    }
    let manifest_hash = transfer
        .publish(&config.id, root, &files, key, cache)
        .await?;
    tracing::debug!(share_id = %config.id, epoch, "published to the blob store");
    cache.save(data_dir, &config.id)?;
    let next = next_state(
        current,
        new_vhash,
        new_manifest,
        manifest_hash,
        epoch,
        peer_id_hex,
        Utc::now(),
    );
    persist(data_dir, &config.id, &next)?;
    Ok(if changed {
        Published::New(next)
    } else {
        Published::Republished(next)
    })
}

/// The state after publishing `version_hash` as `manifest_hash` under
/// `epoch`. Only a content change is a new version and bumps our clock
/// counter; re-encrypting the same content keeps the clock and the
/// timestamp, so peers that have it compare `Equal` and fetch nothing.
fn next_state(
    current: Option<&ShareState>,
    version_hash: String,
    manifest: FileMap,
    manifest_hash: String,
    epoch: u64,
    peer_id_hex: &str,
    now: DateTime<Utc>,
) -> ShareState {
    match current {
        Some(s) if s.version_hash == version_hash => ShareState {
            manifest_hash,
            epoch,
            manifest,
            ..s.clone()
        },
        _ => {
            let mut clock = current.map(|s| s.clock.clone()).unwrap_or_default();
            clock.increment(peer_id_hex);
            ShareState {
                version_hash,
                manifest_hash,
                epoch,
                clock,
                timestamp: now,
                manifest,
                base: current.map(|s| s.base.clone()).unwrap_or_default(),
            }
        }
    }
}

/// Snapshot a share's content: the version hash, the set of relative
/// paths, and each file's plaintext blake3. Every peer computes the same
/// values for the same content.
fn snapshot_content(root: &Path) -> Result<(String, FileMap, Vec<FileHash>)> {
    let mut paths = Vec::new();
    collect_files(root, root, &mut paths)?;
    paths.sort();

    let mut files = Vec::with_capacity(paths.len());
    for rel in &paths {
        let abs = root.join(rel);
        let mut file = std::fs::File::open(&abs).with_context(|| format!("opening {abs:?}"))?;
        let mut content_hasher = blake3::Hasher::new();
        std::io::copy(&mut file, &mut content_hasher)
            .with_context(|| format!("hashing {abs:?}"))?;
        files.push((rel.clone(), *content_hasher.finalize().as_bytes()));
    }
    let manifest = files.iter().cloned().collect();
    Ok((transfer::version_hash_of(&files), manifest, files))
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read_dir {dir:?}"))? {
        let entry = entry?;
        let name = entry.file_name();
        if name == PEERDUP_DIR_NAME {
            // peerdup's own state, never user content (the watcher ignores
            // it at any depth too).
            continue;
        }
        if name.to_string_lossy().ends_with(OLD_STAGING_SUFFIX) {
            // A staged file left by a version that staged beside the
            // destination; manifests can't name these either.
            continue;
        }
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            out.push(path.strip_prefix(root)?.to_path_buf());
        }
    }
    Ok(())
}

fn has_content(root: &Path) -> Result<bool> {
    let mut paths = Vec::new();
    collect_files(root, root, &mut paths)?;
    Ok(!paths.is_empty())
}

/// A verified remote version that may be fetched.
#[derive(Clone, Debug)]
struct RemoteVersion {
    manifest: String,
    provider: String,
    version_hash: String,
    clock: VectorClock,
    timestamp: DateTime<Utc>,
}

/// What to do with a remote version, given where the share is now.
enum Verdict {
    /// Older than or equal to ours.
    Ignore,
    /// Concurrent, and ours wins last-writer-wins: keep our version as it
    /// is. Our clock is deliberately *not* merged with theirs: that would
    /// make our version dominate theirs without containing their changes,
    /// and the other side would then apply it as a fast-forward and lose
    /// those changes without a conflict copy. Instead the other side, which
    /// loses the same comparison, applies ours as a concurrent version
    /// (keeping conflict copies) and its merged result dominates both.
    LocalWins,
    /// Newer (`concurrent: false`), or concurrent and it wins: fetch and
    /// apply it.
    Fetch { concurrent: bool },
}

fn judge(share_id: &str, state: Option<&ShareState>, remote: &RemoteVersion) -> Verdict {
    let Some(local) = state else {
        return Verdict::Fetch { concurrent: false };
    };
    match local.clock.compare(&remote.clock) {
        ClockOrdering::Equal => Verdict::Ignore,
        ClockOrdering::SelfDominates => {
            tracing::debug!(share_id, "ignoring older remote announce");
            Verdict::Ignore
        }
        ClockOrdering::OtherDominates => Verdict::Fetch { concurrent: false },
        ClockOrdering::Concurrent => {
            if lww_we_win(
                local.timestamp,
                &local.version_hash,
                remote.timestamp,
                &remote.version_hash,
            ) {
                tracing::warn!(
                    share_id,
                    local_ts = %local.timestamp,
                    remote_ts = %remote.timestamp,
                    "concurrent edits; LWW: local wins"
                );
                Verdict::LocalWins
            } else {
                tracing::warn!(
                    share_id,
                    local_ts = %local.timestamp,
                    remote_ts = %remote.timestamp,
                    "concurrent edits; LWW: remote wins, fetching"
                );
                Verdict::Fetch { concurrent: true }
            }
        }
    }
}

/// Bring `state`'s clock into the share's clock generation: if it is in an
/// earlier one, drop it and start a new clock for the files as they are,
/// with one edit by this node. Returns whether it did. The files, their
/// version hash and the time of the version stay as they were; only the
/// counting starts again (`clockgen.rs`).
fn enter_generation(state: &mut ShareState, generation: u64, peer_id_hex: &str) -> bool {
    if state.clock.generation() >= generation {
        return false;
    }
    let mut clock = VectorClock::in_generation(generation);
    clock.increment(peer_id_hex);
    state.clock = clock;
    true
}

/// A remote version with exactly our files (the same version hash) whose
/// clock ours doesn't already cover: take its clock into ours and fetch
/// nothing, since there is nothing to get. Returns whether it did. The
/// other side now has what we have, so our files become the base that
/// later concurrent edits are measured against.
///
/// After a clock reset every member is here: each has a new clock with
/// only itself in it, concurrent with everyone else's. Without this each
/// pair would fetch the whole share from one another to find it unchanged.
fn merge_same_files(state: &mut ShareState, remote: &RemoteVersion) -> bool {
    if state.version_hash != remote.version_hash {
        return false;
    }
    match state.clock.compare(&remote.clock) {
        ClockOrdering::Concurrent | ClockOrdering::OtherDominates => {
            state.clock.merge(&remote.clock);
            state.base = state.manifest.clone();
            true
        }
        ClockOrdering::Equal | ClockOrdering::SelfDominates => false,
    }
}

/// A fetch running in its own task. Dropping this aborts it.
struct FetchTask {
    generation: u64,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FetchTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct FetchDone {
    generation: u64,
    remote: RemoteVersion,
    result: Result<transfer::StagedVersion>,
}

/// Fetch, verify and stage `remote` in a task of its own, with a copy of
/// the keyring (a read lock held across the fetch would block a rotation
/// from installing). The result comes back on `tx`, tagged with a fresh
/// generation.
/// `min_epoch` is the required epoch when the fetch starts; the loop
/// checks the staged version again at commit time against the required
/// epoch then.
#[allow(clippy::too_many_arguments)]
async fn start_fetch(
    generation: &mut u64,
    remote: RemoteVersion,
    share_id: &str,
    transfer: &Arc<Transfer>,
    root: &Path,
    key: &Arc<RwLock<KeyRing>>,
    min_epoch: u64,
    tx: &mpsc::Sender<FetchDone>,
) -> FetchTask {
    *generation += 1;
    let generation = *generation;
    tracing::info!(
        share_id,
        remote_vhash = %remote.version_hash,
        manifest = %remote.manifest,
        provider = %remote.provider,
        remote_clock = ?remote.clock.0,
        "received remote announce; applying"
    );
    let transfer = transfer.clone();
    let root = root.to_path_buf();
    let key = key.read().await.clone();
    let tx = tx.clone();
    let handle = tokio::spawn(async move {
        let result = tokio::time::timeout(
            VERSION_FETCH_TIMEOUT,
            transfer.fetch(
                &remote.provider,
                &remote.manifest,
                &remote.version_hash,
                &root,
                &key,
                min_epoch,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!(
                "fetching the version took longer than {VERSION_FETCH_TIMEOUT:?}"
            ))
        });
        // If the share loop is gone, the staged files are removed when the
        // unsent result drops.
        let _ = tx
            .send(FetchDone {
                generation,
                remote,
                result,
            })
            .await;
    });
    FetchTask { generation, handle }
}

/// Apply a fetched, verified version to the share root and return the new
/// state, the version's blobs (manifest and files), and whether files of
/// ours were kept (so the caller publishes them as a newer version). Runs on the share loop, after `judge` said
/// the version still wins.
///
/// Local content is never silently lost. A file the new version would
/// overwrite or remove is moved to a conflict copy
/// (`name (conflict from <our id> <date>).ext`) when it holds changes the
/// other side hasn't seen:
/// - `concurrent: false` (the version descends from ours): the file
///   differs from what we last published or applied (`manifest`), i.e. an
///   edit not yet announced;
/// - `concurrent: true` (both sides changed; theirs won last-writer-wins):
///   the file differs from the last version both sides had (`base`). A
///   file we added that the other side never had is kept under its own
///   name; one unchanged since the base that they removed is removed.
///
/// Conflict copies and kept files are new local files: the watcher
/// publishes them as a version that dominates, so both sides converge
/// with one copy. Last-writer-wins only decides which content keeps the
/// original name.
fn commit_remote(
    root: &Path,
    staged: transfer::StagedVersion,
    remote: &RemoteVersion,
    current: Option<&ShareState>,
    cache: &mut BlobCache,
    concurrent: bool,
    me_short: &str,
) -> Result<(ShareState, Vec<iroh_blobs::Hash>, bool)> {
    let incoming: FileMap = staged.files.iter().cloned().collect();
    let epoch = staged.epoch;
    let blobs = staged.blobs.clone();
    let empty = FileMap::new();
    let (recorded, base) = current
        .map(|s| (&s.manifest, &s.base))
        .unwrap_or((&empty, &empty));
    // Did we change this file, as far as the other side knows?
    let ours = |rel: &Path, disk: &[u8; 32]| {
        let known = if concurrent { base } else { recorded };
        known.get(rel) != Some(disk)
    };
    let now = Utc::now();
    // A path that changes kind comes first: until the file that is in a new
    // folder's place has gone, nothing under that folder can be looked at.
    let mut kept = clear_the_way(root, &incoming, recorded, &ours, me_short, now)?;

    for (rel, theirs) in &incoming {
        let Some(disk) = hash_existing_file(&root.join(rel))? else {
            continue;
        };
        if disk != *theirs && ours(rel.as_path(), &disk) {
            keep_as_conflict_copy(root, rel, me_short, now)?;
            kept = true;
        }
    }

    staged.apply_to_cache(cache);
    staged.commit(root)?;

    for rel in recorded.keys().filter(|p| !incoming.contains_key(*p)) {
        let disk = match hash_existing_file(&root.join(rel)) {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = ?e, path = %rel.display(), "could not check a removed file; keeping it");
                kept = true;
                continue;
            }
        };
        if concurrent && !base.contains_key(rel) {
            tracing::info!(path = %rel.display(), "kept a file the other side doesn't have");
            kept = true;
        } else if ours(rel.as_path(), &disk) {
            if let Err(e) = keep_as_conflict_copy(root, rel, me_short, now) {
                tracing::warn!(error = ?e, path = %rel.display(), "could not keep a conflict copy; leaving the file");
            }
            kept = true;
        } else {
            match std::fs::remove_file(root.join(rel)) {
                Ok(()) => tracing::info!(path = %rel.display(), "removed orphan"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(error = %e, path = %rel.display(), "failed to remove orphan")
                }
            }
        }
    }

    let mut clock = current.map(|s| s.clock.clone()).unwrap_or_default();
    clock.merge(&remote.clock);

    Ok((
        ShareState {
            version_hash: remote.version_hash.clone(),
            manifest_hash: remote.manifest.clone(),
            epoch,
            clock,
            timestamp: remote.timestamp,
            base: incoming.clone(),
            manifest: incoming,
        },
        blobs,
        kept,
    ))
}

/// blake3 of a regular file's contents, or `None` if nothing (or not a
/// regular file) is there.
/// Make room for a version in which a path changes kind: a file here where
/// the new version has a folder (`notes` becomes `notes/a.txt`), or a
/// folder here where it has a file. Without this the version could never
/// be applied: a folder can't be made where a file is, and a file can't be
/// renamed onto a folder. Returns whether anything of ours was kept.
///
/// Nothing is lost, by the same rule as everywhere in `commit_remote`
/// (`ours`): a file in the way that holds a change the other side hasn't
/// seen becomes a conflict copy, otherwise it is removed like any file the
/// new version dropped. In a folder in the way, files the other side knows
/// and we didn't change are removed; if anything is left (a change of ours,
/// or a file peerdup never recorded), the whole folder becomes the
/// conflict copy, with what is left inside.
fn clear_the_way(
    root: &Path,
    incoming: &FileMap,
    recorded: &FileMap,
    ours: &dyn Fn(&Path, &[u8; 32]) -> bool,
    me_short: &str,
    now: DateTime<Utc>,
) -> Result<bool> {
    let mut kept = false;
    for rel in incoming.keys() {
        // A file where the new version needs a folder: the nearest one to
        // the root is the only one there can be.
        let folders: Vec<&Path> = rel
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        for &folder in folders.iter().rev() {
            let abs = root.join(folder);
            match std::fs::symlink_metadata(&abs) {
                Ok(m) if m.is_file() => {
                    let changed = match hash_existing_file(&abs)? {
                        Some(disk) => ours(folder, &disk),
                        None => true,
                    };
                    if changed {
                        keep_as_conflict_copy(root, folder, me_short, now)?;
                        kept = true;
                    } else {
                        std::fs::remove_file(&abs)
                            .with_context(|| format!("removing {abs:?}, now a folder"))?;
                        tracing::info!(path = %folder.display(), "removed a file that is now a folder");
                    }
                    break;
                }
                // A folder: go on down. A symlink: `StagedVersion::commit`
                // refuses to write through it.
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(anyhow!("checking {abs:?}: {e}")),
            }
        }

        // A folder where the new version has a file.
        let abs = root.join(rel);
        if !matches!(std::fs::symlink_metadata(&abs), Ok(m) if m.is_dir()) {
            continue;
        }
        for old in recorded.keys().filter(|p| p.starts_with(rel)) {
            let path = root.join(old);
            if let Ok(Some(disk)) = hash_existing_file(&path) {
                if !ours(old.as_path(), &disk) {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        remove_empty_folders(&abs);
        if std::fs::symlink_metadata(&abs).is_ok() {
            let copy = keep_as_conflict_copy(root, rel, me_short, now)?;
            tracing::warn!(path = %rel.display(), copy = %copy.display(),
                "a folder is now a file on the other side: kept what was ours in it as a conflict copy");
            kept = true;
        } else {
            tracing::info!(path = %rel.display(), "removed a folder that is now a file");
        }
    }
    Ok(kept)
}

/// Remove `dir` and the folders in it, as far as they are empty.
fn remove_empty_folders(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                remove_empty_folders(&entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn hash_existing_file(path: &Path) -> Result<Option<[u8; 32]>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(None),
        // Not there, or a folder on the way to it is now a file.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(anyhow!("checking {path:?}: {e}")),
    }
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {path:?}"))?;
    let mut h = blake3::Hasher::new();
    std::io::copy(&mut file, &mut h).with_context(|| format!("hashing {path:?}"))?;
    Ok(Some(*h.finalize().as_bytes()))
}

/// Move `rel` to a free conflict-copy name beside it.
fn keep_as_conflict_copy(
    root: &Path,
    rel: &Path,
    me_short: &str,
    when: DateTime<Utc>,
) -> Result<PathBuf> {
    let copy = conflict_copy_name(rel, me_short, when, |p| {
        std::fs::symlink_metadata(root.join(p)).is_ok()
    });
    let (from, to) = (root.join(rel), root.join(&copy));
    std::fs::rename(&from, &to).with_context(|| format!("renaming {from:?} -> {to:?}"))?;
    tracing::warn!(path = %rel.display(), copy = %copy.display(),
        "concurrent change: kept our version as a conflict copy");
    Ok(copy)
}

/// `dir/name (conflict from <peer> <YYYY-MM-DD HHMMSS> UTC).ext`, with
/// `-2`, `-3`, ... before the extension if that is `taken`. The suffix goes
/// before the last extension; a dotfile (`.bashrc`) keeps its whole name
/// as the stem.
fn conflict_copy_name(
    rel: &Path,
    me_short: &str,
    when: DateTime<Utc>,
    taken: impl Fn(&Path) -> bool,
) -> PathBuf {
    let name = rel
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name.as_str(), ""),
    };
    let tag = format!(
        "{stem} (conflict from {me_short} {})",
        when.format("%Y-%m-%d %H%M%S UTC")
    );
    let parent = rel.parent().unwrap_or(Path::new(""));
    let mut n = 1;
    loop {
        let candidate = if n == 1 {
            parent.join(format!("{tag}{ext}"))
        } else {
            parent.join(format!("{tag}-{n}{ext}"))
        };
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// LWW tiebreak: later timestamp wins; on tie, lexicographically larger
/// version_hash wins (deterministic — both peers compute the same answer).
fn lww_we_win(
    local_ts: DateTime<Utc>,
    local_vhash: &str,
    remote_ts: DateTime<Utc>,
    remote_vhash: &str,
) -> bool {
    match local_ts.cmp(&remote_ts) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => local_vhash > remote_vhash,
    }
}

/// Watch the share root recursively. Returns the watcher (which must be kept
/// alive for events to flow) and an unbounded receiver of "something changed"
/// notifications. We don't care about event details — any change just means
/// "recompute the version hash."
/// The sender is handed back too, so the share loop can ask for a re-check
/// itself (after an apply that kept local files).
fn spawn_fs_watcher(
    root: &Path,
) -> Result<(
    notify::RecommendedWatcher,
    UnboundedSender<()>,
    UnboundedReceiver<()>,
)> {
    use notify::{RecommendedWatcher, RecursiveMode, Watcher};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let tx_loop = tx.clone();
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |res: notify::Result<notify::Event>| match res {
            Ok(ev) => {
                // Skip events fully inside the shadow dir — those are our
                // own writes; reacting would make us recompute and re-encrypt
                // forever.
                // Staged downloads are in there too (`.peerdup/staging`);
                // their rename into place still counts, since it names the
                // destination as well. `*.peerdup-tmp` is how older
                // versions staged, beside the destination.
                let all_in_shadow = !ev.paths.is_empty()
                    && ev.paths.iter().all(|p| {
                        p.components().any(|c| c.as_os_str() == PEERDUP_DIR_NAME)
                            || p.to_string_lossy().ends_with(OLD_STAGING_SUFFIX)
                    });
                if !all_in_shadow {
                    let _ = tx.send(());
                }
            }
            Err(e) => tracing::warn!(error = %e, "filesystem watch error"),
        })
        .context("creating notify watcher")?;
    watcher
        .watch(root, RecursiveMode::Recursive)
        .with_context(|| format!("watching {root:?}"))?;
    Ok((watcher, tx_loop, rx))
}

/// Resolves at `due`, or never if there is no change waiting.
async fn sleep_until_due(due: Option<tokio::time::Instant>) {
    match due {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// Announce `state`, signed, if we may: Readers' changes stay local, and
/// so does a version under a key epoch below `required` (it waits to be
/// re-encrypted once the rotated key arrives).
async fn publish_sync_announce(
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
async fn publish_msg(handle: &GossipHandle, msg: ShareMsg, share_id: &str, what: &str) {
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
async fn publish_ops(handle: &GossipHandle, ops: &[SignedOp], share_id: &str, what: &str) {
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

async fn publish_auth_ops(handle: &GossipHandle, auth_state: &AuthState, share_id: &str) {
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
async fn publish_pending_rotations(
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

/// Receive-side handler for `ShareMsg::KeyRotation`. Verifies, decrypts,
/// installs the new epoch key, then drains any buffered out-of-order
/// rotations whose dependencies are now satisfied.
// Each argument is a separate piece of per-share state owned by the share
// loop; bundling them into a struct would only move the list.
#[allow(clippy::too_many_arguments)]
async fn apply_key_rotation(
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

enum AppliedOrBuffered {
    Applied,
    Idempotent,
    Stale,
    Buffered,
}

#[allow(clippy::too_many_arguments)]
async fn try_install_rotation(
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
async fn drain_rotation_buffer(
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
fn buffer_push(buf: &mut Vec<SignedRotation>, rot: SignedRotation) {
    if buf.iter().any(|r| r.signature == rot.signature) {
        return;
    }
    if buf.len() >= ROTATION_BUFFER_CAP {
        buf.sort_by_key(|r| r.epoch);
        buf.remove(0);
    }
    buf.push(rot);
}

#[cfg(test)]
mod tests {
    //! Per-share IPC handler tests. Each test builds a tempdir, creates a
    //! fresh share with this peer as Owner, then exercises the
    //! `handle_invite`/`handle_revoke`/`handle_rotate_key` functions
    //! directly (no D-Bus, no JoinSet) so we can assert on the on-disk
    //! and in-memory side-effects.

    use super::*;
    use crate::auth::{group_id_for, AuthRole, AuthState, MemberId};
    use crate::crypto;
    use crate::share::{ShareConfig, ShareRole};

    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new(label: &str) -> Self {
            let nonce: u64 = rand::random();
            let p = std::env::temp_dir().join(format!("peerdup-ipc-{label}-{nonce:016x}"));
            std::fs::create_dir_all(&p).unwrap();
            TmpDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn me_of(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    fn bootstrap(
        label: &str,
    ) -> (
        TmpDir,
        ShareConfig,
        SigningKey,
        AuthState,
        Arc<RwLock<KeyRing>>,
    ) {
        let td = TmpDir::new(label);
        let identity = SigningKey::generate();
        let config = ShareConfig::create(
            format!("share-{label}"),
            td.path().join("share-root"),
            ShareRole::Sync,
        )
        .unwrap();
        config.save(td.path()).unwrap();
        let group = group_id_for(&config.id);
        let mut auth_state = AuthState::empty_for(group);
        auth_state.create_group(&identity, group).unwrap();
        auth::save(td.path(), &config.id, &auth_state).unwrap();
        let ring = crypto::load_or_create_keyring(td.path(), &config.id).unwrap();
        (
            td,
            config,
            identity,
            auth_state,
            Arc::new(RwLock::new(ring)),
        )
    }

    #[tokio::test]
    async fn invite_handler_appends_op_and_returns_ticket() {
        let (td, config, identity, mut auth_state, key) = bootstrap("invite-1");
        let bob = SigningKey::generate();
        let ticket = handle_invite(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            me_of(&bob),
            AuthRole::Writer,
            ShareRole::Sync,
            0,
            &mut None,
        )
        .await
        .unwrap();
        assert!(!ticket.is_empty(), "ticket must not be empty");

        // Auth log on disk should now contain Create + Add.
        let reloaded = auth::load(td.path(), &config.id).unwrap();
        assert_eq!(reloaded.ops().len(), 2);
        let group = group_id_for(&config.id);
        assert!(reloaded.is_member(group, me_of(&bob)));
    }

    #[tokio::test]
    async fn revoke_handler_rotates_keyring_and_writes_pending() {
        let (td, config, identity, mut auth_state, key) = bootstrap("revoke-1");
        let bob = SigningKey::generate();
        // First add bob.
        handle_invite(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            me_of(&bob),
            AuthRole::Writer,
            ShareRole::Sync,
            0,
            &mut None,
        )
        .await
        .unwrap();

        let mut pending = Vec::new();
        let new_epoch = handle_revoke(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            me_of(&bob),
            0,
        )
        .await
        .unwrap();
        assert_eq!(new_epoch, 2);

        // Pending in-memory queue should have one chunk; on disk too.
        assert_eq!(pending.len(), 1);
        let on_disk = rotation::load_pending(td.path(), &config.id).unwrap();
        assert_eq!(on_disk.len(), 1);
        assert_eq!(on_disk[0].epoch, 2);

        // Keyring on disk must have grown.
        let ring = crypto::load_or_create_keyring(td.path(), &config.id).unwrap();
        assert_eq!(ring.current_epoch(), 2);

        // The in-memory keyring (held via Arc<RwLock<...>>) must have the
        // new epoch too.
        assert_eq!(key.read().await.current_epoch(), 2);
    }

    const ME: &str = "abcd1234";

    fn at() -> DateTime<Utc> {
        "2026-11-26T01:38:00Z".parse().unwrap()
    }

    #[test]
    fn the_lww_winner_keeps_its_clock_so_the_loser_applies_concurrently() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let mut base = VectorClock::new();
        base.increment(&a);
        let mut ours = base.clone();
        ours.increment(&b);
        let mut theirs = base.clone();
        theirs.increment(&a);
        let mut local = state(FileMap::new(), FileMap::new());
        local.clock = ours.clone();
        local.timestamp = at() + chrono::TimeDelta::seconds(1);
        let theirs_remote = RemoteVersion {
            clock: theirs.clone(),
            ..remote()
        };
        // We are later: we win and change nothing.
        assert!(matches!(
            judge("s", Some(&local), &theirs_remote),
            Verdict::LocalWins
        ));
        // The other side, earlier, sees our version as concurrent (not
        // dominating), so its apply keeps conflict copies.
        let mut other = state(FileMap::new(), FileMap::new());
        other.clock = theirs;
        let ours_remote = RemoteVersion {
            clock: ours,
            timestamp: local.timestamp,
            ..remote()
        };
        assert!(matches!(
            judge("s", Some(&other), &ours_remote),
            Verdict::Fetch { concurrent: true }
        ));
    }

    #[test]
    fn conflict_copy_names() {
        let free = |_: &Path| false;
        let name = |p: &str| conflict_copy_name(Path::new(p), ME, at(), free);
        let tag = "(conflict from abcd1234 2026-11-26 013800 UTC)";
        assert_eq!(name("notes.txt"), PathBuf::from(format!("notes {tag}.txt")));
        assert_eq!(name("Makefile"), PathBuf::from(format!("Makefile {tag}")));
        assert_eq!(name(".bashrc"), PathBuf::from(format!(".bashrc {tag}")));
        assert_eq!(
            name("dir/archive.tar.gz"),
            PathBuf::from(format!("dir/archive.tar {tag}.gz"))
        );
        // Taken names get a counter before the extension.
        let first = PathBuf::from(format!("notes {tag}.txt"));
        let second = PathBuf::from(format!("notes {tag}-2.txt"));
        let taken = |p: &Path| p == first.as_path() || p == second.as_path();
        assert_eq!(
            conflict_copy_name(Path::new("notes.txt"), ME, at(), taken),
            PathBuf::from(format!("notes {tag}-3.txt"))
        );
        // Every generated name is a valid manifest path.
        for p in [
            "notes.txt",
            "Makefile",
            ".bashrc",
            "dir/archive.tar.gz",
            "a/b/.env",
        ] {
            let copy = name(p);
            let s = copy.to_str().unwrap();
            assert_eq!(transfer::manifest_path_to_rel(s).unwrap(), copy, "{s}");
        }
    }

    fn h(b: &[u8]) -> [u8; 32] {
        *blake3::hash(b).as_bytes()
    }

    fn files(entries: &[(&str, &[u8])]) -> FileMap {
        entries
            .iter()
            .map(|(p, b)| (PathBuf::from(p), h(b)))
            .collect()
    }

    fn remote() -> RemoteVersion {
        let mut clock = VectorClock::new();
        clock.increment(&"ee".repeat(32));
        RemoteVersion {
            manifest: "aa".repeat(32),
            provider: "ee".repeat(32),
            version_hash: "bb".repeat(32),
            clock,
            timestamp: at(),
        }
    }

    fn state(manifest: FileMap, base: FileMap) -> ShareState {
        ShareState {
            version_hash: "cc".repeat(32),
            manifest_hash: "dd".repeat(32),
            epoch: 1,
            clock: VectorClock::new(),
            timestamp: at(),
            manifest,
            base,
        }
    }

    fn write(root: &Path, rel: &str, b: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }

    fn copies(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().contains("(conflict from "))
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn fast_forward_keeps_unannounced_edits_as_conflict_copies() {
        let td = TmpDir::new("ff");
        let root = td.path();
        // We last had a=v1, b=v1, c=v1; a and c were edited since,
        // without being announced.
        write(root, "a.txt", b"local edit");
        write(root, "b.txt", b"v1");
        write(root, "c.txt", b"local edit of c");
        let current = state(
            files(&[("a.txt", b"v1"), ("b.txt", b"v1"), ("c.txt", b"v1")]),
            FileMap::new(),
        );
        // Their newer version changes a and drops b and c.
        let staged = transfer::staged_for_test(root, &[("a.txt", b"theirs")]);
        let mut cache = BlobCache::default();
        let (next, _, kept) = commit_remote(
            root,
            staged,
            &remote(),
            Some(&current),
            &mut cache,
            false,
            ME,
        )
        .unwrap();
        assert!(kept);
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"theirs");
        assert!(!root.join("b.txt").exists(), "unchanged orphan is removed");
        assert!(!root.join("c.txt").exists());
        let c = copies(root);
        assert_eq!(c.len(), 2, "{c:?}");
        assert!(c
            .iter()
            .any(|(n, b)| n.starts_with("a ") && b == b"local edit"));
        assert!(c
            .iter()
            .any(|(n, b)| n.starts_with("c ") && b == b"local edit of c"));
        assert_eq!(next.manifest, files(&[("a.txt", b"theirs")]));
        assert_eq!(next.base, next.manifest);
    }

    #[test]
    fn fast_forward_overwrites_files_we_did_not_change() {
        let td = TmpDir::new("ff-clean");
        let root = td.path();
        write(root, "a.txt", b"v1");
        let current = state(files(&[("a.txt", b"v1")]), FileMap::new());
        let staged = transfer::staged_for_test(root, &[("a.txt", b"v2")]);
        let (_, _, kept) = commit_remote(
            root,
            staged,
            &remote(),
            Some(&current),
            &mut BlobCache::default(),
            false,
            ME,
        )
        .unwrap();
        assert!(!kept);
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"v2");
        assert!(copies(root).is_empty());
    }

    /// Run `commit_remote` as a fast-forward of `staged` over `current`.
    fn fast_forward(
        root: &Path,
        staged: transfer::StagedVersion,
        current: &ShareState,
    ) -> (ShareState, bool) {
        let (next, _, kept) = commit_remote(
            root,
            staged,
            &remote(),
            Some(current),
            &mut BlobCache::default(),
            false,
            ME,
        )
        .unwrap();
        (next, kept)
    }

    /// Entries of `root` whose name marks a conflict copy.
    fn copy_names(root: &Path) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("(conflict from "))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_file_that_became_a_folder_is_replaced() {
        let td = TmpDir::new("file-to-folder");
        let root = td.path();
        write(root, "notes", b"v1");
        write(root, "keep.txt", b"v1");
        let current = state(
            files(&[("notes", b"v1"), ("keep.txt", b"v1")]),
            FileMap::new(),
        );
        let staged = transfer::staged_for_test(
            root,
            &[
                ("notes/a.txt", b"a"),
                ("notes/sub/b.txt", b"b"),
                ("keep.txt", b"v1"),
            ],
        );
        let (next, kept) = fast_forward(root, staged, &current);
        assert!(!kept);
        assert_eq!(std::fs::read(root.join("notes/a.txt")).unwrap(), b"a");
        assert_eq!(std::fs::read(root.join("notes/sub/b.txt")).unwrap(), b"b");
        assert!(copy_names(root).is_empty(), "{:?}", copy_names(root));
        assert_eq!(next.manifest.len(), 3);
    }

    #[test]
    fn a_changed_file_that_became_a_folder_is_kept_as_a_copy() {
        let td = TmpDir::new("file-to-folder-edit");
        let root = td.path();
        write(root, "notes", b"edited here, not announced");
        let current = state(files(&[("notes", b"v1")]), FileMap::new());
        let staged = transfer::staged_for_test(root, &[("notes/a.txt", b"a")]);
        let (_, kept) = fast_forward(root, staged, &current);
        assert!(kept);
        assert_eq!(std::fs::read(root.join("notes/a.txt")).unwrap(), b"a");
        let c = copies(root);
        assert_eq!(c.len(), 1, "{c:?}");
        assert!(
            c[0].0.starts_with("notes (conflict from ") && c[0].1 == b"edited here, not announced"
        );
    }

    #[test]
    fn a_folder_that_became_a_file_is_replaced() {
        let td = TmpDir::new("folder-to-file");
        let root = td.path();
        write(root, "notes/a.txt", b"a");
        write(root, "notes/sub/b.txt", b"b");
        let current = state(
            files(&[("notes/a.txt", b"a"), ("notes/sub/b.txt", b"b")]),
            FileMap::new(),
        );
        let staged = transfer::staged_for_test(root, &[("notes", b"now a file")]);
        let (next, kept) = fast_forward(root, staged, &current);
        assert!(!kept);
        assert_eq!(std::fs::read(root.join("notes")).unwrap(), b"now a file");
        assert!(copy_names(root).is_empty(), "{:?}", copy_names(root));
        assert_eq!(next.manifest, files(&[("notes", b"now a file")]));
    }

    #[test]
    fn what_was_ours_in_a_folder_that_became_a_file_is_kept() {
        let td = TmpDir::new("folder-to-file-keep");
        let root = td.path();
        write(root, "notes/a.txt", b"a");
        write(root, "notes/edited.txt", b"edited here");
        write(root, "notes/never-recorded.txt", b"mine");
        let current = state(
            files(&[("notes/a.txt", b"a"), ("notes/edited.txt", b"v1")]),
            FileMap::new(),
        );
        let staged = transfer::staged_for_test(root, &[("notes", b"now a file")]);
        let (_, kept) = fast_forward(root, staged, &current);
        assert!(kept);
        assert_eq!(std::fs::read(root.join("notes")).unwrap(), b"now a file");
        // The folder itself is the conflict copy, holding only what was ours.
        let names = copy_names(root);
        assert_eq!(names.len(), 1, "{names:?}");
        let copy = root.join(&names[0]);
        assert!(copy.is_dir() && names[0].starts_with("notes (conflict from "));
        assert!(!copy.join("a.txt").exists(), "an unchanged file goes");
        assert_eq!(
            std::fs::read(copy.join("edited.txt")).unwrap(),
            b"edited here"
        );
        assert_eq!(
            std::fs::read(copy.join("never-recorded.txt")).unwrap(),
            b"mine"
        );
    }

    #[test]
    fn a_reset_starts_a_new_clock_for_the_same_files() {
        let me = "cc".repeat(32);
        let mut s = state(files(&[("a.txt", b"v1")]), FileMap::new());
        s.clock.increment(&"aa".repeat(32));
        s.clock.increment(&"bb".repeat(32));
        let before = (s.version_hash.clone(), s.timestamp, s.manifest.clone());
        // Generation 0 is where every clock starts: nothing to do.
        assert!(!enter_generation(&mut s, 0, &me));
        assert_eq!(s.clock.0.len(), 2);

        assert!(enter_generation(&mut s, 2, &me));
        assert_eq!(s.clock.generation(), 2);
        // The generation and this node's one edit; the old counts are gone.
        assert_eq!(s.clock.0.len(), 2);
        assert_eq!(s.clock.0.get(&me), Some(&1));
        // The files and when they were made are what they were.
        assert_eq!(
            (s.version_hash.clone(), s.timestamp, s.manifest.clone()),
            before
        );
        // Already there, or past it: left alone.
        assert!(!enter_generation(&mut s, 2, &me));
        assert!(!enter_generation(&mut s, 1, &me));
        assert_eq!(s.clock.generation(), 2);
    }

    #[test]
    fn members_with_the_same_files_merge_their_clocks_without_a_fetch() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let mut ours = state(files(&[("a.txt", b"v1")]), FileMap::new());
        ours.clock = VectorClock::in_generation(1);
        ours.clock.increment(&a);
        // After a reset the other member has the same files and a clock
        // with only itself in it.
        let mut theirs = remote();
        theirs.version_hash = ours.version_hash.clone();
        theirs.clock = VectorClock::in_generation(1);
        theirs.clock.increment(&b);
        assert_eq!(ours.clock.compare(&theirs.clock), ClockOrdering::Concurrent);

        assert!(merge_same_files(&mut ours, &theirs));
        assert_eq!(
            ours.clock.compare(&theirs.clock),
            ClockOrdering::SelfDominates
        );
        assert_eq!(ours.clock.generation(), 1);
        assert_eq!(ours.base, ours.manifest);
        // The same announce again has nothing more to give.
        assert!(!merge_same_files(&mut ours, &theirs));

        // Different files are not merged: the usual rules decide.
        let mut other = remote();
        other.clock = VectorClock::in_generation(1);
        other.clock.increment(&b);
        other.clock.increment(&b);
        assert_ne!(other.version_hash, ours.version_hash);
        let clock_before = ours.clock.clone();
        assert!(!merge_same_files(&mut ours, &other));
        assert_eq!(ours.clock, clock_before);
    }

    #[test]
    fn concurrent_apply_measures_against_the_shared_base() {
        let td = TmpDir::new("concurrent");
        let root = td.path();
        // Both sides had a=v0, b=v0, gone=v0. We changed a and added
        // new; they changed b, and removed gone. Their version won.
        write(root, "a.txt", b"ours");
        write(root, "b.txt", b"v0");
        write(root, "gone.txt", b"v0");
        write(root, "new.txt", b"added by us");
        let base = files(&[("a.txt", b"v0"), ("b.txt", b"v0"), ("gone.txt", b"v0")]);
        let current = state(
            files(&[
                ("a.txt", b"ours"),
                ("b.txt", b"v0"),
                ("gone.txt", b"v0"),
                ("new.txt", b"added by us"),
            ]),
            base,
        );
        let staged = transfer::staged_for_test(root, &[("a.txt", b"v0"), ("b.txt", b"theirs")]);
        let (_, _, kept) = commit_remote(
            root,
            staged,
            &remote(),
            Some(&current),
            &mut BlobCache::default(),
            true,
            ME,
        )
        .unwrap();
        assert!(kept);
        // Our edit to a survives as a copy; theirs keeps the name.
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"v0");
        let c = copies(root);
        assert_eq!(c.len(), 1, "{c:?}");
        assert!(c[0].0.starts_with("a (conflict from abcd1234 ") && c[0].1 == b"ours");
        // Only they changed b: no copy, their content.
        assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"theirs");
        // Unchanged since the base and dropped by them: removed.
        assert!(!root.join("gone.txt").exists());
        // Added by us, unknown to them: kept under its own name.
        assert_eq!(std::fs::read(root.join("new.txt")).unwrap(), b"added by us");
    }

    #[tokio::test]
    async fn rotate_key_handler_appends_epoch_and_sends_it_to_the_members() {
        let (td, config, identity, mut auth_state, key) = bootstrap("rotate-1");
        let bob = SigningKey::generate();
        handle_invite(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            me_of(&bob),
            AuthRole::Reader,
            ShareRole::Sync,
            0,
            &mut None,
        )
        .await
        .unwrap();
        assert_eq!(key.read().await.current_epoch(), 1);
        let mut pending = Vec::new();
        let new_epoch = handle_rotate_key(
            &config,
            td.path(),
            &identity,
            &key,
            &auth_state,
            &mut pending,
            0,
        )
        .await
        .unwrap();
        assert_eq!(new_epoch, 2);
        assert_eq!(key.read().await.current_epoch(), 2);
        // Bob gets the new key; it is queued on disk and in memory.
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].epoch, 2);
        let group = group_id_for(&config.id);
        match rotation::verify_and_decrypt(&pending[0], &auth_state, group, &bob) {
            VerifyOutcome::OkForUs(k) => {
                assert_eq!(&k, key.read().await.key_for_epoch(2).unwrap())
            }
            other => panic!("expected OkForUs, got {other:?}"),
        }
        assert_eq!(
            rotation::load_pending(td.path(), &config.id).unwrap().len(),
            1
        );
        // A rotation is not a removal.
        assert_eq!(auth_state.required_epoch(), 1);
    }

    #[tokio::test]
    async fn only_owners_rotate() {
        let (td, config, identity, mut auth_state, key) = bootstrap("rotate-owner");
        let bob = SigningKey::generate();
        let group = group_id_for(&config.id);
        auth_state
            .add_member(&identity, group, me_of(&bob), AuthRole::Writer)
            .unwrap();
        let err = handle_rotate_key(
            &config,
            td.path(),
            &bob,
            &key,
            &auth_state,
            &mut Vec::new(),
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("Owner"), "{err}");
        assert_eq!(key.read().await.current_epoch(), 1);
    }

    /// An Owner that knows of a removal but hasn't got its rotated key
    /// must not revoke, rotate or invite: a revocation would mint a second
    /// epoch-2 key, and nothing may be authored without its rotation.
    #[tokio::test]
    async fn an_owner_behind_on_keys_refuses_to_mint_or_invite() {
        let (td, config, identity, mut auth_state, key) = bootstrap("behind");
        let group = group_id_for(&config.id);
        let (bob, carol, dave) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        for m in [&bob, &carol] {
            auth_state
                .add_member(&identity, group, me_of(m), AuthRole::Writer)
                .unwrap();
        }
        // Another Owner's removal arrived; its key (epoch 2) didn't.
        auth_state
            .remove_member(&identity, group, me_of(&bob))
            .unwrap();
        assert_eq!(auth_state.required_epoch(), 2);
        let ops_before = auth_state.ops().len();

        let err = handle_revoke(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut Vec::new(),
            me_of(&carol),
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("fork"), "{err}");
        assert_eq!(
            auth_state.ops().len(),
            ops_before,
            "no Remove without a rotation"
        );
        assert!(auth_state.is_member(group, me_of(&carol)));
        assert_eq!(key.read().await.current_epoch(), 1);

        let err = handle_invite(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            me_of(&dave),
            AuthRole::Writer,
            ShareRole::Sync,
            0,
            &mut None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("epoch 2"), "{err}");
        assert!(!auth_state.is_member(group, me_of(&dave)));

        // A rotation to epoch 2 is allowed: it is what heals a fork, and
        // here it gives this node the epoch the removal requires.
        let epoch = handle_rotate_key(
            &config,
            td.path(),
            &identity,
            &key,
            &auth_state,
            &mut Vec::new(),
            0,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 2);
        // A fork floor of 4 still refuses a revocation from epoch 2.
        assert!(handle_revoke(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut Vec::new(),
            me_of(&carol),
            4,
        )
        .await
        .is_err());
    }

    fn add(
        state: &mut AuthState,
        owner: &SigningKey,
        group: MemberId,
        m: &SigningKey,
        r: AuthRole,
    ) {
        state.add_member(owner, group, me_of(m), r).unwrap();
    }

    /// A Reader leaves: the Owner mints epoch 2 for the remaining members
    /// (not the leaver), and then has nothing left to do. Two more leaves
    /// before a rotation need two more epochs.
    #[tokio::test]
    async fn an_owner_rotates_once_a_member_leaves() {
        let (td, config, identity, mut auth_state, key) = bootstrap("leave-rotate");
        let group = group_id_for(&config.id);
        let (writer, reader) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
        auth_state.leave(&reader, group).unwrap();
        assert_eq!(auth_state.required_epoch(), 2);
        let me = me_of(&identity);
        assert_eq!(
            auto_rotation(&auth_state, group, me, 1, false, Duration::ZERO),
            AutoRotate::Now
        );

        let mut pending = Vec::new();
        let epoch = auto_rotate(
            &config,
            td.path(),
            &identity,
            &key,
            &auth_state,
            &mut pending,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 2);
        assert_eq!(key.read().await.current_epoch(), 2);
        assert_eq!(pending.len(), 1);
        match rotation::verify_and_decrypt(&pending[0], &auth_state, group, &writer) {
            VerifyOutcome::OkForUs(k) => {
                assert_eq!(&k, key.read().await.key_for_epoch(2).unwrap())
            }
            other => panic!("expected OkForUs, got {other:?}"),
        }
        assert!(matches!(
            rotation::verify_and_decrypt(&pending[0], &auth_state, group, &reader),
            VerifyOutcome::NotForUs
        ));
        assert_eq!(
            auto_rotation(&auth_state, group, me, 2, false, Duration::ZERO),
            AutoRotate::Nothing
        );

        let (r2, r3) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
        add(&mut auth_state, &identity, group, &r3, AuthRole::Reader);
        auth_state.leave(&r2, group).unwrap();
        auth_state.leave(&r3, group).unwrap();
        assert_eq!(
            auto_rotation(&auth_state, group, me, 2, false, Duration::ZERO),
            AutoRotate::Now
        );
        let epoch = auto_rotate(
            &config,
            td.path(),
            &identity,
            &key,
            &auth_state,
            &mut pending,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 4);
        assert_eq!(pending.len(), 3);
        assert_eq!(
            rotation::load_pending(td.path(), &config.id).unwrap().len(),
            3
        );
    }

    #[test]
    fn a_non_owner_never_rotates_for_a_leave() {
        let (_td, config, identity, mut auth_state, _key) = bootstrap("leave-writer");
        let group = group_id_for(&config.id);
        let (writer, reader) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
        auth_state.leave(&reader, group).unwrap();
        for age in [Duration::ZERO, LEAVE_ROTATE_GRACE * 10] {
            for m in [&writer, &reader] {
                assert_eq!(
                    auto_rotation(&auth_state, group, me_of(m), 1, false, age),
                    AutoRotate::Nothing
                );
            }
        }
    }

    /// Two Owners: the one with the lower id rotates at once, the other
    /// only after the grace period. Neither mints while a rotation for a
    /// later epoch is buffered (the missing one is on its way).
    #[test]
    fn the_lowest_owner_rotates_first_and_the_others_wait() {
        let (_td, config, identity, mut auth_state, _key) = bootstrap("leave-order");
        let group = group_id_for(&config.id);
        let (owner2, reader) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
        add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
        auth_state.leave(&reader, group).unwrap();
        let (low, high) = {
            let (a, b) = (me_of(&identity), me_of(&owner2));
            (a.min(b), a.max(b))
        };
        let decide = |m, buffered, age| auto_rotation(&auth_state, group, m, 1, buffered, age);
        assert_eq!(decide(low, false, Duration::ZERO), AutoRotate::Now);
        assert_eq!(decide(high, false, Duration::ZERO), AutoRotate::Wait);
        assert_eq!(
            decide(high, false, LEAVE_ROTATE_GRACE - Duration::from_secs(1)),
            AutoRotate::Wait
        );
        assert_eq!(decide(high, false, LEAVE_ROTATE_GRACE), AutoRotate::Now);
        assert_eq!(decide(low, true, Duration::ZERO), AutoRotate::Wait);
        assert_eq!(decide(high, true, LEAVE_ROTATE_GRACE * 2), AutoRotate::Wait);

        // The designated rotator itself leaves: the other Owner is now
        // the lowest, and rotates at once.
        let leaver = if low == me_of(&identity) {
            &identity
        } else {
            &owner2
        };
        auth_state.leave(leaver, group).unwrap();
        assert_eq!(auth_state.required_epoch(), 3);
        assert_eq!(
            auto_rotation(&auth_state, group, high, 1, false, Duration::ZERO),
            AutoRotate::Now
        );
    }

    /// A revocation rotates synchronously, so the revoking Owner has no
    /// gap left to fill; and a gap from another Owner's revocation is
    /// that Owner's to fill (its key comes with the Remove), so nobody
    /// auto-rotates for it.
    #[tokio::test]
    async fn no_auto_rotation_for_a_revocation() {
        let (td, config, identity, mut auth_state, key) = bootstrap("leave-revoke");
        let group = group_id_for(&config.id);
        let (owner2, writer, reader) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
        let me = me_of(&identity);

        let epoch = handle_revoke(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut Vec::new(),
            me_of(&writer),
            0,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 2);
        assert_eq!(
            auto_rotation(&auth_state, group, me, 2, false, LEAVE_ROTATE_GRACE * 2),
            AutoRotate::Nothing
        );

        // The other Owner revokes the reader; its epoch-3 key hasn't
        // arrived here yet.
        auth_state
            .remove_member(&owner2, group, me_of(&reader))
            .unwrap();
        assert_eq!(auth_state.required_epoch(), 3);
        for m in [me, me_of(&owner2)] {
            assert_eq!(
                auto_rotation(&auth_state, group, m, 2, false, LEAVE_ROTATE_GRACE * 2),
                AutoRotate::Nothing
            );
        }
    }

    #[tokio::test]
    async fn revoking_yourself_points_to_share_leave() {
        let (td, config, identity, mut auth_state, key) = bootstrap("revoke-self");
        let group = group_id_for(&config.id);
        let owner2 = SigningKey::generate();
        add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
        let err = handle_revoke(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut Vec::new(),
            me_of(&identity),
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("share-leave"), "{err}");
        assert!(auth_state.is_member(group, me_of(&identity)));
    }

    /// Leaving keeps only a tombstone: the share's directory and shadow go,
    /// its files stay, and the only Owner is refused before anything is
    /// written.
    #[test]
    fn leaving_replaces_the_share_with_a_tombstone() {
        let (td, config, identity, mut auth_state, _key) = bootstrap("leave-tomb");
        let group = group_id_for(&config.id);
        let share_dir = crate::data_dir::shares_dir(td.path()).join(&config.id);
        std::fs::create_dir_all(config.root_path.join(PEERDUP_DIR_NAME)).unwrap();
        std::fs::write(config.root_path.join("notes.txt"), b"mine").unwrap();

        let err = leave_share(td.path(), &config, &identity, &mut auth_state).unwrap_err();
        assert!(format!("{err:#}").contains("only Owner"), "{err:#}");
        assert!(share_dir.exists());
        assert!(!tombstone::exists(td.path(), &config.id));

        let bob = SigningKey::generate();
        add(&mut auth_state, &identity, group, &bob, AuthRole::Writer);
        // Bob's own copy of the log, on Bob's machine.
        let mut bobs = AuthState::empty_for(group);
        for op in auth_state.ops() {
            bobs.apply_remote(op.clone()).unwrap();
        }
        let tomb = leave_share(td.path(), &config, &bob, &mut bobs).unwrap();
        assert_eq!(tomb.member_ids(), vec![me_of(&identity)]);
        assert!(!share_dir.exists(), "config, keys and caches are gone");
        assert!(!config.root_path.join(PEERDUP_DIR_NAME).exists());
        assert_eq!(
            std::fs::read(config.root_path.join("notes.txt")).unwrap(),
            b"mine"
        );
        let (back, ops) = tombstone::load(td.path(), &config.id).unwrap();
        assert_eq!(back.share.topic, config.topic);
        assert!(ops.has_left(group, me_of(&bob)));
        assert!(share::load_all(td.path()).unwrap().is_empty());
        // The leave arrives at the Owner, which then names the share when
        // it refuses or closes Bob's connections.
        let mut owners = auth_state;
        for op in ops.ops() {
            let _ = owners.apply_remote(op.clone()).unwrap();
        }
        assert_eq!(owners.departed(group), vec![me_of(&bob)]);
        assert_eq!(owners.designated_owner(group), Some(me_of(&identity)));
    }

    /// An auth.log that no longer replays (here the only Owner's
    /// self-removal, which an older version accepted) stops only its own
    /// share, with one error that names it and says what to do; another
    /// share in the same data dir loads as usual.
    #[test]
    fn a_log_that_no_longer_replays_breaks_only_its_share() {
        use p2panda_auth::group::{GroupAction, GroupMember};
        use p2panda_auth::traits::Operation;
        let (td, config, identity, auth_state, _key) = bootstrap("broken-log");
        let fine =
            ShareConfig::create("fine".into(), td.path().join("fine"), ShareRole::Sync).unwrap();
        fine.save(td.path()).unwrap();
        let g2 = group_id_for(&fine.id);
        let mut s2 = AuthState::empty_for(g2);
        s2.create_group(&identity, g2).unwrap();
        auth::save(td.path(), &fine.id, &s2).unwrap();

        let group = group_id_for(&config.id);
        let heads = auth_state.ops().iter().map(|o| o.id()).collect();
        let leave = auth::sign_op(
            &identity,
            heads,
            GroupAction::Remove {
                member: GroupMember::Individual(me_of(&identity)),
            },
            group,
        );
        let mut ops = auth_state.ops().to_vec();
        ops.push(leave);
        auth::save_ops_to(&auth::auth_log_path(td.path(), &config.id), &ops).unwrap();

        let Err(err) = load_share_auth(td.path(), &config) else {
            panic!("a log that doesn't replay loaded");
        };
        let err = format!("{err:#}");
        assert!(err.contains(&config.id), "{err}");
        assert!(err.contains("only Owner"), "{err}");
        assert!(err.contains("share-remove"), "{err}");
        assert!(share_problem(td.path(), &config).is_some());
        assert!(share_problem(td.path(), &fine).is_none());
        load_share_auth(td.path(), &fine).unwrap();
    }

    fn shared_state(epoch: u64) -> ShareState {
        let mut s = state(files(&[("a.txt", b"v1")]), FileMap::new());
        s.clock.increment(&"aa".repeat(32));
        s.epoch = epoch;
        s
    }

    #[test]
    fn republishing_unchanged_content_keeps_the_clock() {
        let current = shared_state(1);
        let later = at() + chrono::TimeDelta::hours(1);
        let next = next_state(
            Some(&current),
            current.version_hash.clone(),
            current.manifest.clone(),
            "ee".repeat(32),
            2,
            &"bb".repeat(32),
            later,
        );
        assert_eq!(next.clock, current.clock, "no clock bump");
        assert_eq!(
            next.timestamp, current.timestamp,
            "same version, same timestamp"
        );
        assert_eq!(next.version_hash, current.version_hash);
        assert_eq!(next.base, current.base);
        assert_eq!(next.epoch, 2);
        assert_eq!(next.manifest_hash, "ee".repeat(32));
        // Peers that have the version compare it Equal: nothing to fetch.
        let as_remote = RemoteVersion {
            manifest: next.manifest_hash.clone(),
            provider: "bb".repeat(32),
            version_hash: next.version_hash.clone(),
            clock: next.clock.clone(),
            timestamp: next.timestamp,
        };
        assert!(matches!(
            judge("s", Some(&current), &as_remote),
            Verdict::Ignore
        ));
    }

    #[test]
    fn a_content_change_is_a_new_version() {
        let current = shared_state(1);
        let me = "bb".repeat(32);
        let later = at() + chrono::TimeDelta::hours(1);
        let next = next_state(
            Some(&current),
            "ff".repeat(32),
            files(&[("a.txt", b"v2")]),
            "ee".repeat(32),
            2,
            &me,
            later,
        );
        assert_eq!(next.clock.0.get(&me), Some(&1));
        assert_eq!(
            current.clock.compare(&next.clock),
            ClockOrdering::OtherDominates
        );
        assert_eq!(next.timestamp, later);
        // First publish ever.
        let first = next_state(
            None,
            "ff".repeat(32),
            FileMap::new(),
            "ee".repeat(32),
            1,
            &me,
            later,
        );
        assert_eq!(first.clock.0.get(&me), Some(&1));
    }

    fn seen_with(members: &[MemberId], added: i64) -> LastSeen {
        let mut seen = LastSeen::default();
        seen.sync_members(members, added);
        seen
    }

    /// Two idle Readers go in one batch: one Remove each, then the two
    /// epochs those removals need, both minted after both Removes, so no
    /// key reaches either removed Reader. Nothing is left for the
    /// leave-only auto-rotation to do.
    #[tokio::test]
    async fn a_batch_removal_rotates_once_for_the_members_that_remain() {
        let (td, config, identity, mut auth_state, key) = bootstrap("idle-batch");
        let group = group_id_for(&config.id);
        let (writer, r1, r2) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
        add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
        let ops_before = auth_state.ops().len();

        let mut pending = Vec::new();
        let epoch = remove_members_live(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &[me_of(&r2), me_of(&r1), me_of(&r1)],
            0,
        )
        .await
        .unwrap();
        assert_eq!(auth_state.ops().len(), ops_before + 2, "one Remove each");
        assert_eq!(auth_state.required_epoch(), 3);
        assert_eq!(epoch, 3);
        assert_eq!(key.read().await.current_epoch(), 3);
        assert_eq!(pending.len(), 2, "one chunk per epoch, nothing else");
        for chunk in &pending {
            match rotation::verify_and_decrypt(chunk, &auth_state, group, &writer) {
                VerifyOutcome::OkForUs(k) => {
                    assert_eq!(&k, key.read().await.key_for_epoch(chunk.epoch).unwrap())
                }
                other => panic!("expected OkForUs, got {other:?}"),
            }
            for removed in [&r1, &r2] {
                assert!(matches!(
                    rotation::verify_and_decrypt(chunk, &auth_state, group, removed),
                    VerifyOutcome::NotForUs
                ));
            }
        }
        assert_eq!(
            rotation::load_pending(td.path(), &config.id).unwrap().len(),
            2
        );
        assert_eq!(
            auto_rotation(
                &auth_state,
                group,
                me_of(&identity),
                3,
                false,
                LEAVE_ROTATE_GRACE * 2
            ),
            AutoRotate::Nothing
        );
        // Owners and this node are never part of a batch.
        let me = me_of(&identity);
        assert!(remove_members(
            td.path(),
            &config.id,
            &identity,
            &mut auth_state,
            &[me],
            3,
            0
        )
        .is_err());
        assert!(remove_members(
            td.path(),
            &config.id,
            &identity,
            &mut auth_state,
            &[me_of(&r1)],
            3,
            0
        )
        .is_err());
        assert!(remove_members(
            td.path(),
            &config.id,
            &writer,
            &mut auth_state,
            &[me_of(&writer)],
            3,
            0
        )
        .is_err());
    }

    #[test]
    fn a_non_designated_owner_waits_for_the_grace() {
        let (_td, config, identity, mut auth_state, _key) = bootstrap("idle-grace");
        let group = group_id_for(&config.id);
        let (owner2, reader) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
        add(&mut auth_state, &identity, group, &reader, AuthRole::Reader);
        let (low, high) = {
            let (a, b) = (me_of(&identity), me_of(&owner2));
            (a.min(b), a.max(b))
        };
        let t = settings::PRODUCTION;
        let timeout = 30 * settings::DAY;
        let now = 1_800_000_000i64;
        let all = member_ids(&auth_state, group);
        let mut seen = seen_with(&all, now - 400 * 86_400);
        seen.observe(me_of(&reader), now - timeout as i64 - 3600, now);
        let due = |m, seen: &LastSeen| -> Vec<MemberId> {
            idle_due(&auth_state, group, m, seen, timeout, now, 0, &t)
                .into_iter()
                .map(|d| d.member)
                .collect()
        };
        assert_eq!(due(low, &seen), vec![me_of(&reader)]);
        assert!(due(high, &seen).is_empty(), "within the grace");
        seen = seen_with(&all, now - 400 * 86_400);
        seen.observe(
            me_of(&reader),
            now - (timeout + t.owner_grace) as i64 - 1,
            now,
        );
        assert_eq!(due(high, &seen), vec![me_of(&reader)]);
        // A member never seen counts from when it was added.
        let fresh = seen_with(&all, now - 3600);
        assert!(due(low, &fresh).is_empty());
    }

    /// While a leave's key (or another Owner's revocation's) hasn't
    /// arrived, the idle check holds and a batch is refused before any
    /// Remove is signed; minting would fork that epoch.
    #[tokio::test]
    async fn no_batch_removal_while_a_rotation_is_in_flight() {
        let (td, config, identity, mut auth_state, key) = bootstrap("idle-inflight");
        let group = group_id_for(&config.id);
        let (owner2, writer, r1, r2) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        add(&mut auth_state, &identity, group, &owner2, AuthRole::Owner);
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
        add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
        let situation = |current, required| idle::Situation {
            timeout: Some(30 * settings::DAY),
            is_owner: true,
            uptime: Duration::from_secs(3600),
            away: None,
            fresh_view: true,
            current_epoch: current,
            required_epoch: required,
            rotation_buffered: false,
            clock: Estimate::Within {
                offset: 0,
                peers: 2,
            },
        };

        // r1 leaves: epoch 2 is needed and nobody has minted it yet.
        auth_state.leave(&r1, group).unwrap();
        assert_eq!(
            idle::may_enforce(
                &situation(1, auth_state.required_epoch()),
                &settings::PRODUCTION
            ),
            Err(idle::Hold::KeyInFlight)
        );
        let ops = auth_state.ops().len();
        let mut pending = Vec::new();
        assert!(remove_members_live(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &[me_of(&writer)],
            0
        )
        .await
        .is_err());
        assert_eq!(auth_state.ops().len(), ops, "nothing signed");
        assert!(pending.is_empty());
        assert_eq!(key.read().await.current_epoch(), 1);

        // The leave's rotation runs; now a batch may go, and it mints only
        // its own epoch.
        auto_rotate(
            &config,
            td.path(),
            &identity,
            &key,
            &auth_state,
            &mut pending,
        )
        .await
        .unwrap();
        assert_eq!(key.read().await.current_epoch(), 2);
        let epoch = remove_members_live(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &[me_of(&writer)],
            0,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 3);

        // Another Owner revokes r2; its key hasn't arrived here.
        auth_state
            .remove_member(&owner2, group, me_of(&r2))
            .unwrap();
        assert_eq!(
            idle::may_enforce(
                &situation(3, auth_state.required_epoch()),
                &settings::PRODUCTION
            ),
            Err(idle::Hold::KeyInFlight)
        );
        assert!(remove_members(
            td.path(),
            &config.id,
            &identity,
            &mut auth_state,
            &[me_of(&owner2)],
            3,
            0
        )
        .is_err());
        // And it isn't a leave, so nobody auto-rotates for it.
        assert_eq!(
            auto_rotation(
                &auth_state,
                group,
                me_of(&identity),
                3,
                false,
                LEAVE_ROTATE_GRACE * 2
            ),
            AutoRotate::Nothing
        );
    }

    /// share-prune removes only members still idle in this node's view.
    #[tokio::test]
    async fn prune_refuses_a_member_that_is_not_idle() {
        let (td, config, identity, mut auth_state, key) = bootstrap("idle-prune");
        let group = group_id_for(&config.id);
        let (active, gone) = (SigningKey::generate(), SigningKey::generate());
        add(&mut auth_state, &identity, group, &active, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &gone, AuthRole::Reader);
        let now = Utc::now().timestamp();
        let mut seen = seen_with(&member_ids(&auth_state, group), now - 90 * 86_400);
        seen.observe(me_of(&active), now - 60, now);
        let mut pending = Vec::new();
        let limit = 30 * settings::DAY;
        let err = handle_prune(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &seen,
            limit,
            &[me_of(&active), me_of(&gone)],
            in_step(now),
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("not idle"), "{err}");
        assert!(auth_state.is_member(group, me_of(&gone)), "nothing removed");
        let epoch = handle_prune(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &seen,
            limit,
            &[me_of(&gone)],
            in_step(now),
            0,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 2);
        assert!(!auth_state.is_member(group, me_of(&gone)));
        assert!(auth_state.is_member(group, me_of(&active)));
    }

    fn in_step(now: i64) -> PruneClock {
        PruneClock {
            estimate: Estimate::Within {
                offset: 0,
                peers: 2,
            },
            ignore: false,
            now,
        }
    }

    /// An Owner whose clock runs a year fast sees every member as idle by
    /// its own clock. The members' presence messages say its clock is
    /// wrong, so it removes nobody, by the idle timeout or share-prune
    /// (unless told to ignore the clock); with the clock right, only the
    /// member that really is idle goes.
    #[tokio::test]
    async fn a_fast_clock_owner_removes_nobody() {
        let (td, config, identity, mut auth_state, key) = bootstrap("idle-fast-clock");
        let group = group_id_for(&config.id);
        let (writer, r1, r2) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        add(&mut auth_state, &identity, group, &writer, AuthRole::Writer);
        add(&mut auth_state, &identity, group, &r1, AuthRole::Reader);
        add(&mut auth_state, &identity, group, &r2, AuthRole::Reader);
        let me = me_of(&identity);
        let t = settings::PRODUCTION;
        let timeout = 30 * settings::DAY;
        let real = 1_800_000_000i64;
        let fast = real + 365 * 86_400;
        let all = member_ids(&auth_state, group);
        let others: Vec<MemberId> = all.iter().copied().filter(|m| *m != me).collect();

        // Everyone was added long ago; the writer and r1 are online now,
        // r2 was last seen 90 days ago (real time).
        let mut seen = seen_with(&all, real - 400 * 86_400);
        seen.observe(me_of(&writer), real - 60, fast);
        seen.observe(me_of(&r1), real - 60, fast);
        seen.observe(me_of(&r2), real - 90 * 86_400, fast);

        // Their presence messages, signed at the real time, arrive 1000 s
        // into this run (monotonic).
        let mono = Duration::from_secs(1000);
        let mut samples = ClockSamples::default();
        for k in [&writer, &r1] {
            let p = Presence::sign(k, group, real, vec![]);
            p.verify_sender(&auth_state, group).unwrap();
            samples.record(p.sender, p.sent_at, mono);
        }
        // A stranger's presence never gets this far.
        let stranger = Presence::sign(&SigningKey::generate(), group, fast, vec![]);
        assert!(stranger.verify_sender(&auth_state, group).is_err());

        // By its own clock all three members look idle.
        assert_eq!(
            idle_due(&auth_state, group, me, &seen, timeout, fast, 0, &t).len(),
            3
        );

        let estimate = samples.estimate(&others, fast, mono);
        assert_eq!(
            estimate,
            Estimate::Skewed {
                offset: -365 * 86_400,
                peers: 2
            }
        );
        let situation = |clock| idle::Situation {
            timeout: Some(timeout),
            is_owner: true,
            uptime: Duration::from_secs(3600),
            away: None,
            fresh_view: true,
            current_epoch: 1,
            required_epoch: 1,
            rotation_buffered: false,
            clock,
        };
        assert_eq!(
            idle::may_enforce(&situation(estimate), &t),
            Err(idle::Hold::ClockSkewed)
        );
        // With only the writer's sample, three others need two: unchecked.
        let mut one = ClockSamples::default();
        one.record(me_of(&writer), real, mono);
        assert_eq!(
            idle::may_enforce(&situation(one.estimate(&others, fast, mono)), &t),
            Err(idle::Hold::ClockUnchecked)
        );

        // share-prune refuses too, before anything is signed.
        let ops = auth_state.ops().len();
        let mut pending = Vec::new();
        let skewed = PruneClock {
            estimate,
            ignore: false,
            now: fast,
        };
        let err = handle_prune(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &seen,
            timeout,
            &[me_of(&r2)],
            skewed,
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("ahead of") && err.contains("--ignore-clock"),
            "{err}"
        );
        assert_eq!(auth_state.ops().len(), ops, "nothing signed");
        assert!(pending.is_empty());
        // So does a clock it can't check.
        let err = handle_prune(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &seen,
            timeout,
            &[me_of(&r2)],
            PruneClock {
                estimate: Estimate::TooFew { peers: 1, need: 2 },
                ignore: false,
                now: real,
            },
            0,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("can't be checked") && err.contains("--ignore-clock"),
            "{err}"
        );
        assert_eq!(auth_state.ops().len(), ops, "nothing signed");

        // With the clock right, only r2 is due, by both clocks.
        let right = samples.estimate(&others, real, mono);
        assert_eq!(right.offset(), Some(0));
        let enforce = idle::may_enforce(&situation(right), &t).unwrap();
        let due: Vec<MemberId> = idle_due(
            &auth_state,
            group,
            me,
            &seen,
            enforce.timeout,
            real,
            enforce.offset,
            &t,
        )
        .into_iter()
        .map(|d| d.member)
        .collect();
        assert_eq!(due, vec![me_of(&r2)]);

        // share-prune --yes --ignore-clock goes ahead on the local clock.
        let epoch = handle_prune(
            &config,
            td.path(),
            &identity,
            &key,
            &mut auth_state,
            &mut pending,
            &seen,
            timeout,
            &[me_of(&r2)],
            PruneClock {
                ignore: true,
                ..skewed
            },
            0,
        )
        .await
        .unwrap();
        assert_eq!(epoch, 2);
        assert!(!auth_state.is_member(group, me_of(&r2)));
        assert!(auth_state.is_member(group, me_of(&r1)));
    }

    /// Both sides of a concurrent pair run `lww_we_win` with the arguments
    /// swapped. Exactly one of them must win, or both would keep their own
    /// version (or both fetch the other's) and never converge.
    #[test]
    fn last_writer_wins_picks_exactly_one_side() {
        use crate::testrand::Rng;
        let base = Utc::now();
        let hashes = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)];
        for seed in 1..=500u64 {
            let mut rng = Rng::new(seed);
            let ta = base + chrono::TimeDelta::seconds(rng.below(3) as i64);
            let tb = base + chrono::TimeDelta::seconds(rng.below(3) as i64);
            let ha = rng.pick(&hashes).clone();
            let hb = rng.pick(&hashes).clone();

            let a_wins = lww_we_win(ta, &ha, tb, &hb);
            let b_wins = lww_we_win(tb, &hb, ta, &ha);
            if ta == tb && ha == hb {
                // The same version on both sides: nobody "wins".
                assert!(!a_wins, "seed {seed}");
                assert!(!b_wins, "seed {seed}");
            } else {
                assert!(a_wins != b_wins, "seed {seed}: a {a_wins}, b {b_wins}");
            }
        }
    }
}
