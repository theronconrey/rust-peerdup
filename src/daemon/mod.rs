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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio::task::JoinSet;

mod commands;
mod fetch;
mod gossip;
mod keys;
mod leave;
mod membership;
mod status;
mod sync;
mod versions;

pub use commands::*;
use fetch::*;
use gossip::*;
use keys::*;
pub use leave::*;
pub use membership::*;
pub use status::*;
use sync::*;
use versions::*;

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
    /// What share loops tell whoever is watching (`status.rs`); the IPC
    /// layer sends these on as D-Bus signals.
    pub events: Events,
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
        events: tokio::sync::broadcast::channel(EVENTS_KEPT).0,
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
    let events = rt.events.clone();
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
            events,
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
        tracing::warn!(
            "no shares configured; daemon will idle. Add some with `peerdup add` (or via D-Bus)."
        );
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
    events: Events,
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
             re-create it with add to get a random one"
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
                events,
            )
            .await
        }
    }
}

/// Who this node is in one share, and where the share's state is: fixed
/// when the share starts. Functions that need several of these take the
/// context instead of each piece.
struct ShareCtx {
    config: ShareConfig,
    data_dir: PathBuf,
    /// This node's key, and the share's keyring.
    identity: SigningKey,
    key: Arc<RwLock<KeyRing>>,
    /// Derived from the two above: the identity in hex, the share's group
    /// in the membership log, and this node as a member of it.
    peer_id_hex: String,
    group_id: MemberId,
    me: MemberId,
}

impl ShareCtx {
    /// The four most functions want, with the types they had as
    /// separate arguments.
    fn parts(&self) -> (&ShareConfig, &Path, &SigningKey, &Arc<RwLock<KeyRing>>) {
        (&self.config, &self.data_dir, &self.identity, &self.key)
    }
}

#[cfg(test)]
mod tests;
