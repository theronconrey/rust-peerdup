// SPDX-License-Identifier: MIT
//! The per-share sync loop.

use super::*;

/// The share loop's state for the idle timeout: the settings record, the
/// last-seen times and the clock samples.
pub(super) struct IdleState {
    pub(super) settings: Option<SignedSettings>,
    pub(super) seen: LastSeen,
    pub(super) clock: ClockSamples,
    /// When the share loop started, on the monotonic clock the samples use.
    pub(super) started: tokio::time::Instant,
}

impl IdleState {
    pub(super) fn timeout(&self) -> Option<u64> {
        self.settings.as_ref().and_then(|s| s.idle_timeout_secs)
    }

    /// This node's clock by the fresh samples of the other current members.
    pub(super) fn clock_estimate(
        &self,
        auth_state: &AuthState,
        group_id: MemberId,
        me: MemberId,
    ) -> Estimate {
        let mut others = member_ids(auth_state, group_id);
        others.retain(|m| *m != me);
        self.clock
            .estimate(&others, skew::wall_now(), self.started.elapsed())
    }
}

/// The epoch new content must be encrypted under (`epochs`): from the auth
/// state and the floor, both of which only change on the share's loop.
fn required_now(auth: &AuthState, floor: u64) -> u64 {
    epochs::required(auth.required_epoch(), floor)
}

/// Everything one share's loop knows. `sync_loop` builds it and then only
/// waits for events; each event has a method here that handles it. What
/// the loop waits on (the receivers and timers) stays in `sync_loop`.
struct ShareLoop {
    // What the loop was given; none of it changes.
    ctx: ShareCtx,
    transfer: Arc<Transfer>,
    gossip: Gossip,
    address_book: AddressBook,
    access: Arc<Access>,
    shares: SharesMap,
    /// The share root, canonical.
    root: PathBuf,
    timing: Timing,
    /// When this run started, and how long the node was away before it.
    started: tokio::time::Instant,
    away: Option<u64>,
    lobby: GossipHandle,
    heard_tx: mpsc::Sender<HeardMsg>,
    fetch_tx: mpsc::Sender<FetchDone>,
    watch_tx: UnboundedSender<()>,

    // Membership and keys.
    auth_state: AuthState,
    pending_rotations: Vec<SignedRotation>,
    rotation_buffer: Vec<SignedRotation>,
    epoch_floor: u64,
    /// The required epoch as of the last `housekeeping`.
    required: u64,
    /// Removals no key covers yet (a member left): since when, whether the
    /// wait was logged, and when to try again after a failed rotation.
    gap_since: Option<tokio::time::Instant>,
    told_wait: bool,
    rotate_retry: Option<tokio::time::Instant>,

    // Topics.
    content: ContentTopic,
    /// The previous epoch's content topic, read (never written) for a
    /// short drain window after a move.
    draining: Option<(ContentTopic, Drain)>,
    told_lobby: bool,
    told_other_wire: bool,

    // The idle timeout (`idle.rs`).
    idle_state: IdleState,
    fresh_view: bool,
    presence_due: tokio::time::Instant,
    save_due: tokio::time::Instant,
    idle_hold: Option<idle::Hold>,

    // Versions.
    state: Option<ShareState>,
    cache: BlobCache,
    /// The share's clock generation (`clockgen.rs`): the Owner-signed
    /// record that started it.
    clock_reset: Option<ClockReset>,
    /// At most one fetch runs per share; the newest announce that arrives
    /// meanwhile waits in `waiting`. Dropping `fetch` aborts the task, and
    /// its staged files are removed. `fetch_seq` tags each fetch, so a
    /// superseded one's result is recognized.
    fetch: Option<FetchTask>,
    waiting: Option<RemoteVersion>,
    fetch_seq: u64,
    /// A local change (or the first run's content) waits for the rotated
    /// key: set when `publish_current` held something back.
    held_back: bool,
    /// The keyring epoch we last re-encrypted under (or tried to), so a
    /// republish is attempted once per epoch, not on every message.
    republished_at: u64,
    /// Manifests refused for their key epochs, and the required epoch the
    /// memo was built under.
    refused: HashSet<String>,
    refused_under: u64,

    // Watchers (`status.rs`): where events go, and what was already told.
    events: Events,
    told: Told,

    /// Paused (`pause.rs`): nothing is published, announced, fetched or
    /// served. Membership and keys carry on.
    paused: bool,
}

/// A share's members, in the order of their keys.
fn sorted_members(auth_state: &AuthState, group_id: MemberId) -> Vec<MemberId> {
    let mut members: Vec<MemberId> = auth_state
        .members(group_id)
        .into_iter()
        .map(|(m, _)| m)
        .collect();
    members.sort();
    members
}

/// Bidirectional sync. Both peers run this for the same share.
///
/// 3.3: vector clocks decide which announces dominate. Sequential edits in
/// either direction converge. Concurrent edits (each peer ahead on a
/// different counter) are detected and logged but not resolved — that's 3.4.
/// File deletions don't propagate yet — also 3.4.
#[allow(clippy::too_many_arguments)]
pub(super) async fn sync_loop(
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
    pending_rotations: Vec<SignedRotation>,
    mut cmd_rx: mpsc::Receiver<ShareCommand>,
    events: Events,
) -> Result<()> {
    let root = config.root_path.clone();
    tokio::fs::create_dir_all(&root)
        .await
        .with_context(|| format!("create_dir_all {root:?}"))?;
    let root = root
        .canonicalize()
        .with_context(|| format!("canonicalize {root:?}"))?;

    let group_id = auth::group_id_for(&config.id);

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

    let ctx = ShareCtx {
        config,
        data_dir,
        identity,
        key,
        peer_id_hex,
        group_id,
        me: me_now,
    };
    // The rest of the set-up reads these through the context.
    let (config, data_dir, identity, key) = ctx.parts();
    let peer_id_hex = ctx.peer_id_hex.as_str();

    seed_address_book(
        &address_book,
        data_dir,
        &config.id,
        topic,
        &auth_state,
        group_id,
        peer_id_hex,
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
    let content = {
        let (epoch, k) = {
            let ring = key.read().await;
            (ring.current_epoch(), *ring.current_key())
        };
        join_content(
            &gossip,
            &address_book,
            &ctx,
            &auth_state,
            epoch,
            &k,
            &heard_tx,
        )
        .await?
    };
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
        settings: settings::load(data_dir, &config.id).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load the share's settings; the idle timeout is off until an Owner's record arrives");
            None
        }),
        seen: LastSeen::load(data_dir, &config.id).unwrap_or_else(|e| {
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
    let mut idle_tick = tokio::time::interval(timing.check_every);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut cache = BlobCache::load(data_dir, &config.id);
    // The required epoch (`epochs`) is recomputed from the auth state and
    // the floor wherever it's used; both only change on this loop.
    let epoch_floor = crypto::load_epoch_floor(data_dir, &config.id);
    // A share paused before the daemon stopped starts paused: nothing is
    // published, so nothing is served (`pause.rs`).
    let paused = crate::pause::is_paused(data_dir, &config.id);
    let mut state = if paused {
        tracing::info!(share_id = %config.id, "this share is paused; no files are sent, fetched or served until it is resumed");
        recorded_unpublished(&ctx)?
    } else {
        let k = key.read().await;
        reconcile_on_start(
            &ctx,
            &transfer,
            &root,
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
    let clock_reset: Option<ClockReset> = clockgen::load(data_dir, &config.id)
        .unwrap_or_else(|e| {
            tracing::warn!(error = ?e, share_id = %config.id,
                "could not load the share's clock reset record; staying in generation 0 until an Owner's record arrives");
            None
        });
    if let Some(s) = state.as_mut() {
        let clock_gen = clockgen::generation_of(clock_reset.as_ref());
        if enter_generation(s, clock_gen, peer_id_hex) {
            tracing::info!(share_id = %config.id, generation = clock_gen,
                "the share's clocks were reset by an Owner; started a new clock for this node's files");
            if let Err(e) = persist(data_dir, &config.id, s) {
                tracing::warn!(error = ?e, "could not persist state");
            }
        }
    }
    if let Some(s) = state.as_ref().filter(|_| !paused) {
        publish_sync_announce(
            &content.handle,
            s,
            identity,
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
    // arrives meanwhile waits in `waiting`. Dropping `fetch` aborts the task,
    // and its staged files are removed.
    let (fetch_tx, mut fetch_rx) = mpsc::channel::<FetchDone>(1);
    const SETTLE: Duration = Duration::from_millis(500);
    let mut change_due: Option<tokio::time::Instant> = None;
    let held_back = state.is_none();
    let republished_at: u64 = state.as_ref().map_or(0, |s| s.epoch);
    let required = required_now(&auth_state, epoch_floor);
    let told = Told::starting(
        sorted_members(&auth_state, group_id),
        auth_state.ops().len(),
        state.as_ref(),
    );

    let mut this = ShareLoop {
        ctx,
        transfer,
        gossip,
        address_book,
        access,
        shares,
        root,
        timing,
        started,
        away,
        lobby,
        heard_tx,
        fetch_tx,
        watch_tx,
        auth_state,
        pending_rotations,
        rotation_buffer: Vec::new(),
        epoch_floor,
        required,
        gap_since: None,
        told_wait: false,
        rotate_retry: None,
        content,
        draining: None,
        told_lobby: false,
        told_other_wire: false,
        idle_state,
        fresh_view: false,
        presence_due: started,
        save_due: started,
        idle_hold: None,
        state,
        cache,
        clock_reset,
        fetch: None,
        waiting: None,
        fetch_seq: 0,
        held_back,
        republished_at,
        refused: HashSet::new(),
        refused_under: required,
        events,
        told,
        paused,
    };

    loop {
        this.housekeeping().await;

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
                this.on_settled().await;
            }
            _ = announce_tick.tick() => {
                this.on_announce_tick().await;
            }
            _ = idle_tick.tick() => {
                this.on_idle_tick().await;
            }
            Some(cmd) = cmd_rx.recv() => {
                match this.on_command(cmd).await {
                    AfterCommand::Continue => {}
                    AfterCommand::Exit => return Ok(()),
                    AfterCommand::Leave(notices) => {
                        return this.leave(_lobby_reader, &mut cmd_rx, notices).await;
                    }
                }
            }
            Some((heard, item)) = heard_rx.recv() => {
                if this.on_heard(heard, item).await {
                    break Ok(());
                }
            }
            Some(done) = fetch_rx.recv() => {
                this.on_fetch_done(done).await;
            }
        }
    }
}

impl ShareLoop {
    /// Before waiting for the next event: follow the keyring to a new
    /// epoch's content topic, mint the key a departure needs, and publish
    /// what waited for a key.
    async fn housekeeping(&mut self) {
        // The keyring has a new epoch (minted here, or a rotation that
        // arrived): content moves to its topic now, and the previous one
        // is only read until its drain window ends.
        let (have_epoch, have_key) = {
            let ring = self.ctx.key.read().await;
            (ring.current_epoch(), *ring.current_key())
        };
        if have_epoch != self.content.epoch {
            match join_content(
                &self.gossip,
                &self.address_book,
                &self.ctx,
                &self.auth_state,
                have_epoch,
                &have_key,
                &self.heard_tx,
            )
            .await
            {
                Ok(next) => {
                    let old = std::mem::replace(&mut self.content, next);
                    tracing::info!(share_id = %self.ctx.config.id, from = old.epoch, to = self.content.epoch,
                        "moved the share's gossip to the new key's content topic; the old one drains");
                    // A drain still running for an older epoch ends here.
                    self.draining = Some((old, Drain::new(std::time::Instant::now())));
                    publish_auth_ops(&self.content.handle, &self.auth_state, &self.ctx.config.id)
                        .await;
                }
                Err(e) => tracing::warn!(error = ?e, share_id = %self.ctx.config.id,
                    "could not join the new key's content topic; retrying"),
            }
        }
        if self
            .draining
            .as_ref()
            .is_some_and(|(_, d)| d.over(std::time::Instant::now()))
        {
            if let Some((old, _)) = self.draining.take() {
                tracing::info!(share_id = %self.ctx.config.id, epoch = old.epoch,
                    "left the previous key's content topic");
            }
        }
        // A member left and no key covers it yet: an Owner mints one, the
        // designated rotator at once, the others after a grace period
        // (`auto_rotation`). A revocation's key is minted with its Remove.
        {
            let have = self.ctx.key.read().await.current_epoch();
            let gap_age = if self.auth_state.required_epoch() > have {
                self.gap_since
                    .get_or_insert_with(tokio::time::Instant::now)
                    .elapsed()
            } else {
                self.gap_since = None;
                self.told_wait = false;
                Duration::ZERO
            };
            let buffered = self.rotation_buffer.iter().any(|r| r.epoch > have);
            let may_try = self
                .rotate_retry
                .is_none_or(|t| tokio::time::Instant::now() >= t);
            match auto_rotation(
                &self.auth_state,
                self.ctx.group_id,
                self.ctx.me,
                have,
                buffered,
                gap_age,
            ) {
                AutoRotate::Now if may_try => {
                    match auto_rotate(&self.ctx, &self.auth_state, &mut self.pending_rotations)
                        .await
                    {
                        Ok(epoch) => {
                            self.rotate_retry = None;
                            tracing::info!(share_id = %self.ctx.config.id, epoch,
                                "a member left: rotated the share key and queued it for the remaining members");
                        }
                        Err(e) => {
                            self.rotate_retry =
                                Some(tokio::time::Instant::now() + ANNOUNCE_INTERVAL);
                            tracing::warn!(error = ?e, share_id = %self.ctx.config.id,
                                "a member left, but rotating the share key failed; retrying");
                        }
                    }
                }
                AutoRotate::Wait if !self.told_wait => {
                    self.told_wait = true;
                    tracing::info!(share_id = %self.ctx.config.id, have, grace_secs = LEAVE_ROTATE_GRACE.as_secs(),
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
        self.required = required_now(&self.auth_state, self.epoch_floor);
        if self.required != self.refused_under {
            self.refused.clear();
            self.refused_under = self.required;
        }
        let have = self.ctx.key.read().await.current_epoch();
        let stale = self.state.as_ref().is_some_and(|s| {
            epochs::needs_republish(s.epoch, have, self.required)
                && announce::may_publish(&self.auth_state, self.ctx.group_id, &self.ctx.identity)
        });
        if !self.paused
            && epochs::may_encrypt(have, self.required)
            && (self.held_back || (stale && have > self.republished_at))
        {
            self.held_back = false;
            self.republished_at = have;
            let outcome = {
                let k = self.ctx.key.read().await;
                publish_current(
                    &self.ctx,
                    &self.transfer,
                    &self.root,
                    &k,
                    self.required,
                    self.state.as_ref(),
                    &mut self.cache,
                )
                .await
            };
            if let Some(s) = handle_published(
                outcome,
                &self.ctx,
                &self.content.handle,
                &self.auth_state,
                self.required,
                &mut self.held_back,
            )
            .await
            {
                self.state = Some(s);
            }
        }
        self.tell().await;
    }

    /// The share's state in a word, now (`sync_state`).
    async fn sync_state_now(&mut self) -> SyncState {
        let have = self.ctx.key.read().await.current_epoch();
        sync_state(
            self.paused,
            self.fetch.is_some(),
            self.held_back,
            epochs::may_encrypt(have, self.required),
            self.gap_since.is_some(),
        )
    }

    /// Tell whoever is watching what changed since the last pass: the
    /// state, who joined or went, and conflict copies that appeared.
    /// Runs at the end of `housekeeping`, so after every event.
    async fn tell(&mut self) {
        let state = self.sync_state_now().await;
        let (id, name) = (&self.ctx.config.id, &self.ctx.config.name);
        if self.told.state != Some(state) {
            self.told.state = Some(state);
            let _ = self.events.send(ShareEvent::State {
                id: id.clone(),
                name: name.clone(),
                state,
            });
        }
        let auth_ops = self.auth_state.ops().len();
        if auth_ops != self.told.auth_ops {
            let members = sorted_members(&self.auth_state, self.ctx.group_id);
            for (member, joined) in member_changes(&self.told.members, &members) {
                let _ = self.events.send(ShareEvent::Member {
                    id: id.clone(),
                    name: name.clone(),
                    member: member.to_hex(),
                    joined,
                });
            }
            self.told.members = members;
            self.told.auth_ops = auth_ops;
        }
        let version = self.state.as_ref().map(|s| s.version_hash.as_str());
        if version != self.told.version.as_deref() {
            let conflicts = self
                .state
                .as_ref()
                .map(|s| conflict_copies(&s.manifest))
                .unwrap_or_default();
            for path in conflicts.difference(&self.told.conflicts) {
                let _ = self.events.send(ShareEvent::Conflict {
                    id: id.clone(),
                    name: name.clone(),
                    path: path.display().to_string(),
                });
            }
            self.told.version = version.map(str::to_owned);
            self.told.conflicts = conflicts;
        }
    }

    /// The share root changed and has been quiet since: publish a new
    /// version if there is one.
    async fn on_settled(&mut self) {
        if self.paused {
            // Resuming looks at the folder again (`set_paused`).
            return;
        }
        tracing::debug!(share_id = %self.ctx.config.id, "filesystem changed; checking for a new version");
        let outcome = {
            let k = self.ctx.key.read().await;
            publish_current(
                &self.ctx,
                &self.transfer,
                &self.root,
                &k,
                self.required,
                self.state.as_ref(),
                &mut self.cache,
            )
            .await
        };
        if let Some(mut s) = handle_published(
            outcome,
            &self.ctx,
            &self.content.handle,
            &self.auth_state,
            self.required,
            &mut self.held_back,
        )
        .await
        {
            // A first version, made from nothing, starts in the
            // share's generation like any other.
            if enter_generation(
                &mut s,
                clockgen::generation_of(self.clock_reset.as_ref()),
                &self.ctx.peer_id_hex,
            ) {
                if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, &s) {
                    tracing::warn!(error = ?e, "could not persist state");
                }
            }
            self.state = Some(s);
        }
    }

    /// Every `ANNOUNCE_INTERVAL`: say again what we have and who is in, and
    /// note who is online.
    async fn on_announce_tick(&mut self) {
        // A paused share doesn't say what it has: nobody is to fetch it.
        if let Some(s) = self.state.as_ref().filter(|_| !self.paused) {
            publish_sync_announce(
                &self.content.handle,
                s,
                &self.ctx.identity,
                self.ctx.group_id,
                &self.auth_state,
                self.required,
            )
            .await;
        }
        publish_auth_ops(&self.content.handle, &self.auth_state, &self.ctx.config.id).await;
        // On the lobby: our rotations, and the ops that make us an
        // Owner, so a member that missed them can check our
        // rotations and follow us to the new content topic.
        if !self.pending_rotations.is_empty() {
            publish_ops(
                &self.lobby,
                &self
                    .auth_state
                    .owner_grant_past(self.ctx.group_id, self.ctx.me),
                &self.ctx.config.id,
                "lobby auth ops",
            )
            .await;
            publish_pending_rotations(&self.lobby, &self.pending_rotations, &self.ctx.config.id)
                .await;
        }
        if let Some(s) = &self.idle_state.settings {
            publish_msg(
                &self.content.handle,
                ShareMsg::Settings(s.clone()),
                &self.ctx.config.id,
                "settings",
            )
            .await;
        }
        if let Some(r) = &self.clock_reset {
            publish_msg(
                &self.content.handle,
                ShareMsg::ClockReset(r.clone()),
                &self.ctx.config.id,
                "clock reset",
            )
            .await;
        }
        // Members with an open connection through the gate are online.
        let now = skew::wall_now();
        for m in self.access.connected() {
            if self.auth_state.is_member(self.ctx.group_id, m) {
                self.idle_state.seen.observe(m, now, now);
            }
        }
        let tick_at = tokio::time::Instant::now();
        if tick_at >= self.presence_due {
            self.presence_due = tick_at + self.timing.presence_every;
            let p = Presence::sign(
                &self.ctx.identity,
                self.ctx.group_id,
                now,
                self.idle_state.seen.view(self.timing.view_granularity),
            );
            publish_msg(
                &self.content.handle,
                ShareMsg::Presence(p),
                &self.ctx.config.id,
                "presence",
            )
            .await;
        }
        if tick_at >= self.save_due {
            self.save_due = tick_at + self.timing.save_every;
            if let Err(e) = self
                .idle_state
                .seen
                .save(&self.ctx.data_dir, &self.ctx.config.id, now)
            {
                tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "could not save the last-seen times");
            }
        }
    }

    /// The idle timeout's check (`idle.rs`): re-sign records whose author is
    /// no longer an Owner, and remove the members who are due.
    async fn on_idle_tick(&mut self) {
        let now = skew::wall_now();
        let have = self.ctx.key.read().await.current_epoch();
        // A record whose author is no longer an Owner is refused by
        // anyone who hasn't accepted it yet: the designated Owner
        // signs the same value again.
        if self.auth_state.designated_owner(self.ctx.group_id) == Some(self.ctx.me) {
            if let Some(again) = settings::resign_if_stale(
                self.idle_state.settings.as_ref(),
                &self.auth_state,
                self.ctx.group_id,
                &self.ctx.identity,
            ) {
                match settings::save(&self.ctx.data_dir, &self.ctx.config.id, &again) {
                    Ok(()) => {
                        tracing::info!(share_id = %self.ctx.config.id,
                            "signed the share's settings again: their author is no longer an Owner");
                        self.idle_state.settings = Some(again);
                    }
                    Err(e) => {
                        tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "could not save the share's settings")
                    }
                }
            }
            if let Some(again) = clockgen::resign_if_stale(
                self.clock_reset.as_ref(),
                &self.auth_state,
                self.ctx.group_id,
                &self.ctx.identity,
            ) {
                match clockgen::save(&self.ctx.data_dir, &self.ctx.config.id, &again) {
                    Ok(()) => {
                        tracing::info!(share_id = %self.ctx.config.id, generation = again.generation,
                            "signed the share's clock reset again: its author is no longer an Owner");
                        self.clock_reset = Some(again);
                    }
                    Err(e) => {
                        tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "could not save the share's clock reset")
                    }
                }
            }
        }
        self.idle_state
            .clock
            .retain_members(&member_ids(&self.auth_state, self.ctx.group_id));
        let situation = idle::Situation {
            timeout: self.idle_state.timeout(),
            is_owner: self.auth_state.role_of(self.ctx.group_id, self.ctx.me)
                == Some(AuthRole::Owner),
            uptime: self.started.elapsed(),
            away: self.away,
            fresh_view: self.fresh_view,
            current_epoch: have,
            required_epoch: self.required,
            rotation_buffered: self.rotation_buffer.iter().any(|r| r.epoch > have),
            clock: self
                .idle_state
                .clock_estimate(&self.auth_state, self.ctx.group_id, self.ctx.me),
        };
        match idle::may_enforce(&situation, &self.timing) {
            Err(hold) => {
                // One line per share each time the reason changes;
                // the check runs again on the next tick.
                if self.idle_hold != Some(hold) {
                    self.idle_hold = Some(hold);
                    match hold {
                        idle::Hold::ClockSkewed => tracing::warn!(
                            share_id = %self.ctx.config.id,
                            offset_secs = situation.clock.offset().unwrap_or(0),
                            tolerance_secs = skew::CLOCK_TOLERANCE_SECS,
                            "not removing idle members: by the other members' clocks this node's clock is {} theirs; fix the clock (is NTP running?)",
                            skew::describe_offset(situation.clock.offset().unwrap_or(0))),
                        idle::Hold::ClockUnchecked => tracing::info!(
                            share_id = %self.ctx.config.id, clock = ?situation.clock,
                            "not removing idle members for now: too few members online to check this node's clock"),
                        idle::Hold::BackFromAbsence | idle::Hold::KeyInFlight => tracing::info!(
                            share_id = %self.ctx.config.id, ?hold, "not removing idle members for now"),
                        _ => {
                            tracing::debug!(share_id = %self.ctx.config.id, ?hold, "not removing idle members")
                        }
                    }
                }
            }
            Ok(idle::Enforce { timeout, offset }) => {
                self.idle_hold = None;
                let due = idle_due(
                    &self.auth_state,
                    self.ctx.group_id,
                    self.ctx.me,
                    &self.idle_state.seen,
                    timeout,
                    now,
                    offset,
                    &self.timing,
                );
                if !due.is_empty() {
                    let targets: Vec<MemberId> = due.iter().map(|d| d.member).collect();
                    match remove_members_live(
                        &self.ctx,
                        &mut self.auth_state,
                        &mut self.pending_rotations,
                        &targets,
                        self.epoch_floor,
                    )
                    .await
                    {
                        Ok(epoch) => {
                            for d in &due {
                                tracing::info!(share_id = %self.ctx.config.id, member = %d.member.to_hex(),
                                    last_seen = %lastseen::describe_time(d.last_seen),
                                    idle_timeout = %settings::format_duration(timeout),
                                    "removed an idle member");
                            }
                            tracing::info!(share_id = %self.ctx.config.id, removed = due.len(), epoch,
                                "rotated the share key once for the idle members removed");
                        }
                        Err(e) => {
                            tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "removing idle members failed")
                        }
                    }
                    self.access
                        .set_members(
                            &self.ctx.config.id,
                            member_ids(&self.auth_state, self.ctx.group_id),
                            &self.auth_state.departed(self.ctx.group_id),
                        )
                        .await;
                    self.idle_state
                        .seen
                        .sync_members(&member_ids(&self.auth_state, self.ctx.group_id), now);
                }
            }
        }
    }

    /// Pause or resume the share (`pause.rs`). Pausing stops the fetch
    /// that is running, forgets the one that waited, and stops serving
    /// this share's blobs; the loop keeps taking in membership changes
    /// and key rotations. Resuming does what starting does: it looks at
    /// the folder again (files may have changed meanwhile), publishes what
    /// is there, which makes it fetchable again, and announces it. What
    /// others changed meanwhile arrives with their next announce.
    async fn set_paused(&mut self, paused: bool) -> Result<()> {
        if paused == self.paused {
            return Ok(());
        }
        crate::pause::set(&self.ctx.data_dir, &self.ctx.config.id, paused)?;
        self.paused = paused;
        if paused {
            self.fetch = None;
            self.waiting = None;
            self.access.drop_blobs(&self.ctx.config.id);
            tracing::info!(share_id = %self.ctx.config.id, "paused: no files are sent, fetched or served until it is resumed");
            return Ok(());
        }
        tracing::info!(share_id = %self.ctx.config.id, "resumed");
        let reconciled = {
            let k = self.ctx.key.read().await;
            reconcile_on_start(
                &self.ctx,
                &self.transfer,
                &self.root,
                &k,
                self.required,
                &mut self.cache,
            )
            .await
        };
        match reconciled {
            Ok(state) => self.state = state,
            Err(e) => {
                // Resumed all the same; the next change in the folder, or
                // the next key, publishes.
                tracing::warn!(error = ?e, share_id = %self.ctx.config.id,
                    "resumed, but could not publish what is in the folder yet");
            }
        }
        if let Some(s) = self.state.as_mut() {
            let clock_gen = clockgen::generation_of(self.clock_reset.as_ref());
            if enter_generation(s, clock_gen, &self.ctx.peer_id_hex) {
                if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, s) {
                    tracing::warn!(error = ?e, "could not persist state");
                }
            }
        }
        // As at start: what couldn't be published waits for its key.
        self.held_back = self.state.is_none();
        self.republished_at = self.state.as_ref().map_or(0, |s| s.epoch);
        if let Some(s) = &self.state {
            publish_sync_announce(
                &self.content.handle,
                s,
                &self.ctx.identity,
                self.ctx.group_id,
                &self.auth_state,
                self.required,
            )
            .await;
        }
        // Catch a change that lands while this ran.
        let _ = self.watch_tx.send(());
        Ok(())
    }

    /// What a person is told about this share now (`status.rs`).
    async fn status(&mut self) -> ShareStatus {
        let members = sorted_members(&self.auth_state, self.ctx.group_id);
        let (others, online) = others_online(&members, &self.access.connected(), self.ctx.me);
        let state = self.sync_state_now().await;
        ShareStatus {
            state,
            others,
            online,
            changed_at: self.state.as_ref().map(|s| s.timestamp.timestamp()),
        }
    }

    /// A command from the CLI or D-Bus. On `Exit` the share is already out of
    /// the gate; on `Leave` the caller hands over to `leave`.
    async fn on_command(&mut self, cmd: ShareCommand) -> AfterCommand {
        let cmd = match cmd {
            ShareCommand::Status { reply } => {
                let _ = reply.send(Ok(self.status().await));
                return AfterCommand::Continue;
            }
            ShareCommand::SetPaused { paused, reply } => {
                let _ = reply.send(self.set_paused(paused).await);
                return AfterCommand::Continue;
            }
            other => other,
        };
        let after = handle_share_command(
            cmd,
            &self.access,
            &self.ctx,
            &mut self.auth_state,
            &mut self.pending_rotations,
            self.epoch_floor,
            &mut self.idle_state,
        )
        .await;
        match after {
            AfterCommand::Continue => {}
            AfterCommand::Exit => {
                self.access.remove_share(&self.ctx.config.id).await;
                return AfterCommand::Exit;
            }
            leave @ AfterCommand::Leave(_) => return leave,
        }
        // `share-reset-clocks` saved a new record: take it up.
        match clockgen::load(&self.ctx.data_dir, &self.ctx.config.id) {
            Ok(Some(r)) if r.generation > clockgen::generation_of(self.clock_reset.as_ref()) => {
                let clock_gen = r.generation;
                self.clock_reset = Some(r);
                // Whatever is being fetched is from the old generation.
                self.fetch = None;
                if let Some(s) = self.state.as_mut() {
                    if enter_generation(s, clock_gen, &self.ctx.peer_id_hex) {
                        if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, s) {
                            tracing::warn!(error = ?e, "could not persist state");
                        }
                    }
                }
                tracing::info!(share_id = %self.ctx.config.id, generation = clock_gen,
                    "reset the share's clocks; telling the members");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = ?e, share_id = %self.ctx.config.id,
                "could not read the share's clock reset record"),
        }
        // An invite or a revocation may have changed who's in.
        self.access
            .set_members(
                &self.ctx.config.id,
                member_ids(&self.auth_state, self.ctx.group_id),
                &self.auth_state.departed(self.ctx.group_id),
            )
            .await;
        self.idle_state.seen.sync_members(
            &member_ids(&self.auth_state, self.ctx.group_id),
            skew::wall_now(),
        );
        AfterCommand::Continue
    }

    /// We left: nothing is fetched, published or applied from here on; the
    /// share's state is gone, the tombstone stays and is sent until a member
    /// confirms.
    async fn leave(
        self,
        lobby_reader: Reader,
        cmd_rx: &mut mpsc::Receiver<ShareCommand>,
        notices: tokio::sync::broadcast::Receiver<(MemberId, String)>,
    ) -> Result<()> {
        let ShareLoop {
            fetch,
            access,
            ctx,
            content,
            draining,
            lobby,
            gossip,
            shares,
            ..
        } = self;
        drop(fetch);
        let (config, data_dir) = (&ctx.config, ctx.data_dir.as_path());
        access.drop_blobs(&config.id);
        let (tomb, ops) = tombstone::load(data_dir, &config.id)?;
        // Keep the topics we are on (no leave and re-join); the readers
        // stop, the tombstone reads them itself.
        let ContentTopic {
            handle: content_handle,
            _reader: content_reader,
            ..
        } = content;
        drop((content_reader, lobby_reader, draining));
        let content_handle = (tomb.content_topic.map(|t| Topic::from(t.0))
            == Some(content_handle.topic()))
        .then_some(content_handle);
        tombstone_loop(
            &tomb,
            &ops,
            &gossip,
            Some(lobby),
            content_handle,
            &access,
            &shares,
            data_dir,
            cmd_rx,
            notices,
        )
        .await
    }

    /// Something arrived on one of the share's topics (`None`: the topic
    /// closed). Returns true when the gossip layer is going away and the
    /// loop should end.
    async fn on_heard(&mut self, heard: Heard, item: Option<Vec<u8>>) -> bool {
        let Some(payload) = item else {
            // The lobby or the current content topic closed: the
            // gossip layer is going away. An old topic's reader
            // ending is expected.
            return heard == Heard::Lobby
                || heard
                    == (Heard::Content {
                        epoch: self.content.epoch,
                    });
        };
        let Some(msg) = wire::decode(&payload) else {
            match wire::foreign_version(&payload) {
                Some(theirs) if !self.told_other_wire => {
                    self.told_other_wire = true;
                    tracing::warn!(share_id = %self.ctx.config.id, theirs, ours = wire::WIRE_VERSION,
                        "a member runs a rust-peerdup with another gossip wire format and can't sync \
                         with this node; every member must run the same version");
                }
                _ => {
                    tracing::debug!(share_id = %self.ctx.config.id, len = payload.len(), "ignoring a message that isn't wire v6")
                }
            }
            return false;
        };
        #[cfg(feature = "topic-test-hooks")]
        tracing::info!(share_id = %self.ctx.config.id, topic = %heard, kind = topics::kind(&msg),
            "test hook: gossip message received");
        // The lobby carries only rotations and auth ops; anything
        // else there is from a node that doesn't follow the format.
        if heard == Heard::Lobby && !topics::lobby_accepts(&msg) {
            if !self.told_lobby {
                self.told_lobby = true;
                tracing::warn!(share_id = %self.ctx.config.id, kind = topics::kind(&msg),
                    "ignored a message on the share's lobby topic, which carries only key \
                     rotations and auth ops (a member on another rust-peerdup version?)");
            }
            return false;
        }
        if heard
            == (Heard::Content {
                epoch: self.content.epoch,
            })
        {
            if let Some((_, d)) = self.draining.as_mut() {
                d.saw_new_topic(std::time::Instant::now());
            }
        }
        match msg {
            ShareMsg::Announce(ann) => self.on_announce(ann).await,
            ShareMsg::AuthOps { ops } => self.on_auth_ops(ops).await,
            ShareMsg::Presence(p) => self.on_presence(p),
            ShareMsg::Settings(incoming) => self.on_settings(incoming),
            ShareMsg::ClockReset(incoming) => self.on_clock_reset(incoming),
            ShareMsg::KeyRotation(rot) => self.on_key_rotation(rot).await,
        }
        false
    }

    /// Membership ops from a member.
    async fn on_auth_ops(&mut self, ops: Vec<Vec<u8>>) {
        let before = self.auth_state.ops().len();
        match apply_auth_ops(
            &mut self.auth_state,
            ops,
            &self.ctx.data_dir,
            &self.ctx.config.id,
        ) {
            Ok(0) => {}
            Ok(_) => {
                self.access
                    .set_members(
                        &self.ctx.config.id,
                        member_ids(&self.auth_state, self.ctx.group_id),
                        &self.auth_state.departed(self.ctx.group_id),
                    )
                    .await;
                // Authoring an op is activity; counted when the
                // op is first applied here.
                let now = skew::wall_now();
                let authors: Vec<MemberId> = self.auth_state.ops()[before..]
                    .iter()
                    .map(|op| op.author)
                    .collect();
                self.idle_state
                    .seen
                    .sync_members(&member_ids(&self.auth_state, self.ctx.group_id), now);
                for a in authors {
                    if self.auth_state.is_member(self.ctx.group_id, a) {
                        self.idle_state.seen.observe(a, now, now);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "auth apply failed")
            }
        }
    }

    /// A member is online, with what it has seen of the others.
    fn on_presence(&mut self, p: Presence) {
        if p.sender == self.ctx.me {
            return;
        }
        let now = skew::wall_now();
        // A member's signed send time is a clock sample
        // (`skew.rs`), even one too far ahead to count as
        // activity: that is how a slow clock here shows.
        let checked = p
            .verify_sender(&self.auth_state, self.ctx.group_id)
            .map(|()| {
                self.idle_state.clock.record(
                    p.sender,
                    p.sent_at,
                    self.idle_state.started.elapsed(),
                );
            })
            .and_then(|()| p.check_sent_at(now));
        match checked {
            Ok(()) => {
                p.apply(
                    &mut self.idle_state.seen,
                    &self.auth_state,
                    self.ctx.group_id,
                    now,
                );
                self.fresh_view = true;
            }
            Err(e) => tracing::debug!(error = %e, share_id = %self.ctx.config.id,
                sender = %p.sender.to_hex(), "ignoring a presence message"),
        }
    }

    /// The share's settings record.
    fn on_settings(&mut self, incoming: SignedSettings) {
        match settings::accept(
            self.idle_state.settings.as_ref(),
            &incoming,
            &self.auth_state,
            self.ctx.group_id,
        ) {
            Ok(true) => {
                if let Err(e) = settings::save(&self.ctx.data_dir, &self.ctx.config.id, &incoming) {
                    tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "could not save the share's settings");
                }
                tracing::info!(share_id = %self.ctx.config.id, author = %incoming.author.to_hex(),
                    idle_timeout = %settings::describe(incoming.idle_timeout_secs),
                    "share settings changed");
                self.idle_state.settings = Some(incoming);
            }
            Ok(false) => {}
            Err(e) => {
                tracing::debug!(error = %e, share_id = %self.ctx.config.id, "ignoring share settings")
            }
        }
    }

    /// An Owner's record that the share's clocks start again.
    fn on_clock_reset(&mut self, incoming: ClockReset) {
        match clockgen::accept(
            self.clock_reset.as_ref(),
            &incoming,
            &self.auth_state,
            self.ctx.group_id,
        ) {
            Ok(true) => {
                if let Err(e) = clockgen::save(&self.ctx.data_dir, &self.ctx.config.id, &incoming) {
                    tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "could not save the share's clock reset");
                }
                let went_up =
                    incoming.generation > clockgen::generation_of(self.clock_reset.as_ref());
                let clock_gen = incoming.generation;
                let author = incoming.author;
                self.clock_reset = Some(incoming);
                if went_up {
                    // Whatever is being fetched or waits is
                    // from the old generation.
                    self.fetch = None;
                    self.waiting = None;
                    if let Some(s) = self.state.as_mut() {
                        if enter_generation(s, clock_gen, &self.ctx.peer_id_hex) {
                            if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, s) {
                                tracing::warn!(error = ?e, "could not persist state");
                            }
                        }
                    }
                    tracing::info!(share_id = %self.ctx.config.id, generation = clock_gen, author = %author.to_hex(),
                        "the share's clocks were reset by an Owner; started a new clock for this node's files");
                }
            }
            Ok(false) => {}
            Err(e) => {
                tracing::debug!(error = %e, share_id = %self.ctx.config.id, "ignoring a clock reset")
            }
        }
    }

    /// One chunk of a key rotation.
    async fn on_key_rotation(&mut self, rot: SignedRotation) {
        if let Err(e) = apply_key_rotation(
            rot,
            &self.ctx,
            &self.auth_state,
            &mut self.rotation_buffer,
            &mut self.epoch_floor,
        )
        .await
        {
            tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "key rotation handler failed");
        }
    }

    /// A member announced a version: ignore it, merge its clock, or fetch it.
    async fn on_announce(&mut self, ann: Announce) {
        if ann.provider == self.ctx.peer_id_hex {
            return; // our own, echoed back
        }
        if let Err(e) = ann.verify(&self.auth_state, self.ctx.group_id) {
            tracing::warn!(error = %e, share_id = %self.ctx.config.id, provider = %ann.provider, "ignoring announce");
            return;
        }
        // A signed announce is activity, at the version's time.
        if let Ok(signer) = MemberId::from_hex(&ann.provider) {
            let now = skew::wall_now();
            self.idle_state
                .seen
                .observe(signer, ann.timestamp.timestamp(), now);
        }
        if self.paused {
            // Not fetched and not merged: when the share resumes, the
            // member's next announce is handled as any other.
            return;
        }
        let Announce {
            manifest,
            provider,
            version_hash,
            clock,
            timestamp,
            ..
        } = ann;
        let remote = RemoteVersion {
            manifest,
            provider,
            version_hash,
            clock,
            timestamp,
        };
        let clock_gen = clockgen::generation_of(self.clock_reset.as_ref());
        let action = announce_action(
            &self.ctx.config.id,
            self.state.as_ref(),
            &remote,
            clock_gen,
            &self.refused,
            self.fetch.is_some(),
            self.waiting.as_ref(),
        );
        match action {
            AnnounceAction::OtherGeneration => {
                tracing::debug!(share_id = %self.ctx.config.id, provider = %remote.provider,
                    theirs = remote.clock.generation(), ours = clock_gen,
                    "ignoring an announce from another clock generation");
            }
            AnnounceAction::Refused => {
                tracing::debug!(share_id = %self.ctx.config.id, manifest = %remote.manifest,
                    "ignoring a re-announce of a version refused for its key epoch");
            }
            AnnounceAction::Confirms { new_base: true } => {
                if let Some(s) = self.state.as_mut() {
                    s.base = s.manifest.clone();
                    if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, s) {
                        tracing::warn!(error = ?e, "could not persist state");
                    }
                }
            }
            AnnounceAction::SameFiles => {
                if let Some(s) = self.state.as_mut() {
                    merge_same_files(s, &remote);
                    tracing::info!(share_id = %self.ctx.config.id, provider = %remote.provider, clock = ?s.clock.0,
                        "a member has the same files as this node: merged its clock, nothing to fetch");
                    if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, s) {
                        tracing::warn!(error = ?e, "could not persist state");
                    }
                }
            }
            AnnounceAction::Confirms { new_base: false }
            | AnnounceAction::Keep
            | AnnounceAction::Superseded => {}
            AnnounceAction::Queue => {
                tracing::debug!(share_id = %self.ctx.config.id, "a fetch is running; queued the announce");
                self.waiting = Some(remote);
            }
            AnnounceAction::Fetch => {
                self.fetch = Some(
                    start_fetch(
                        &mut self.fetch_seq,
                        remote,
                        &self.ctx,
                        &self.transfer,
                        &self.root,
                        self.required,
                        &self.fetch_tx,
                    )
                    .await,
                );
            }
        }
    }

    /// A fetch finished: commit the staged version if it is still wanted,
    /// then start on the announce that waited.
    async fn on_fetch_done(&mut self, done: FetchDone) {
        if self.fetch.as_ref().map(|f| f.generation) != Some(done.generation) {
            tracing::debug!(share_id = %self.ctx.config.id, "discarding the result of a superseded fetch");
            return;
        }
        self.fetch = None;
        let FetchDone { remote, result, .. } = done;
        // Check the key epoch again against the required epoch as
        // it is *now*: a revocation may have arrived mid-fetch.
        let result = result.and_then(|staged| {
            transfer::check_version_epochs(staged.epoch, std::iter::empty::<u64>(), self.required)?;
            Ok(staged)
        });
        match result {
            Err(e) => match e.downcast_ref::<transfer::EpochRefused>() {
                Some(refusal) => {
                    tracing::warn!(share_id = %self.ctx.config.id, provider = %remote.provider,
                        manifest = %remote.manifest, version_hash = %remote.version_hash,
                        "refused a remote version: {refusal}");
                    remember_refused(&mut self.refused, &remote.manifest);
                }
                None => {
                    tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "apply_remote failed")
                }
            },
            // The share may have moved on while the fetch ran (a
            // local edit, or a version applied in between), so
            // decide again before touching the root.
            Ok(staged) => match judge(&self.ctx.config.id, self.state.as_ref(), &remote) {
                Verdict::Ignore => {
                    tracing::info!(share_id = %self.ctx.config.id, version_hash = %remote.version_hash,
                        "fetched version is no longer newer; discarding");
                }
                Verdict::LocalWins => drop(staged),
                Verdict::Fetch { concurrent } => match commit_remote(
                    &self.root,
                    staged,
                    &remote,
                    self.state.as_ref(),
                    &mut self.cache,
                    concurrent,
                    &self.ctx.peer_id_hex[..8],
                ) {
                    Ok((new_state, blobs, rescan)) => {
                        // We serve it from now on (we announce it
                        // below): its blobs become fetchable by
                        // this share's members.
                        self.access.record_version(&self.ctx.config.id, blobs);
                        if rescan {
                            // Conflict copies or files kept from our
                            // side: publish them as a newer version.
                            let _ = self.watch_tx.send(());
                        }
                        tracing::info!(share_id = %self.ctx.config.id, version_hash = %new_state.version_hash,
                            epoch = new_state.epoch, "applied remote version");
                        if let Err(e) = persist(&self.ctx.data_dir, &self.ctx.config.id, &new_state)
                        {
                            tracing::warn!(error = ?e, "could not persist state");
                        }
                        if let Err(e) = self.cache.save(&self.ctx.data_dir, &self.ctx.config.id) {
                            tracing::warn!(error = ?e, "could not save blob cache");
                        }
                        publish_sync_announce(
                            &self.content.handle,
                            &new_state,
                            &self.ctx.identity,
                            self.ctx.group_id,
                            &self.auth_state,
                            self.required,
                        )
                        .await;
                        self.state = Some(new_state);
                    }
                    Err(e) => {
                        tracing::warn!(error = ?e, share_id = %self.ctx.config.id, "apply_remote failed")
                    }
                },
            },
        }
        let clock_gen = clockgen::generation_of(self.clock_reset.as_ref());
        if let Some(queued) = self.waiting.take() {
            if fetch_waiting(
                &self.ctx.config.id,
                self.state.as_ref(),
                &queued,
                clock_gen,
                &self.refused,
            ) {
                self.fetch = Some(
                    start_fetch(
                        &mut self.fetch_seq,
                        queued,
                        &self.ctx,
                        &self.transfer,
                        &self.root,
                        self.required,
                        &self.fetch_tx,
                    )
                    .await,
                );
            }
        }
    }
}

/// Log and announce what `publish_current` did, and return the new state
/// if there is one. A held-back change sets `held_back`, so the loop
/// publishes it once the rotated key arrives.
pub(super) async fn handle_published(
    outcome: Result<Published>,
    ctx: &ShareCtx,
    topic_handle: &GossipHandle,
    auth_state: &AuthState,
    required: u64,
    held_back: &mut bool,
) -> Option<ShareState> {
    let (share_id, identity, group_id) = (ctx.config.id.as_str(), &ctx.identity, ctx.group_id);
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

/// Watch the share root recursively. Returns the watcher (which must be kept
/// alive for events to flow) and an unbounded receiver of "something changed"
/// notifications. We don't care about event details — any change just means
/// "recompute the version hash."
/// The sender is handed back too, so the share loop can ask for a re-check
/// itself (after an apply that kept local files).
pub(super) fn spawn_fs_watcher(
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
pub(super) async fn sleep_until_due(due: Option<tokio::time::Instant>) {
    match due {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}
