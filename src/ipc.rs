// SPDX-License-Identifier: MIT
//! Phase 7: D-Bus IPC surface.
//!
//! Exposes `io.github.theronconrey.Peerdup1` on the user session bus. Other processes
//! (CLI, GNOME extension, etc.) drive share lifecycle and inspection live,
//! replacing the Phase 2 "edit files on disk and restart the daemon"
//! pattern. Modeled on Fedora conventions: thin CLI, D-Bus activation,
//! session bus.
//!
//! The interface name is `io.github.theronconrey.Peerdup1` and the object path is
//! `/io/github/theronconrey/Peerdup1`. zbus exposes `snake_case` Rust method names
//! as `PascalCase` on the wire (matching `nmcli`/`firewall-cmd`).
//!
//! Auth gate: none. Session bus is already user-scoped, and this matches
//! the pre-existing data-dir threat model.

use crate::auth::{self, MemberId};
use crate::daemon::{
    spawn_share_task, DaemonRuntime, ShareCommand, ShareEvent, StatusRow, PROBLEM,
};
use crate::share::{self, ShareConfig, ShareRole};
use crate::sharename;
use crate::{identity, share_state};
use anyhow::Context;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::oneshot;
use zbus::interface;
use zbus::object_server::SignalEmitter;

pub const BUS_NAME: &str = "io.github.theronconrey.Peerdup1";
pub const OBJECT_PATH: &str = "/io/github/theronconrey/Peerdup1";

/// The D-Bus-exposed object. Holds an `Arc<DaemonRuntime>` so each method
/// dispatch can look at shared state (the per-share command channels, the
/// data dir, etc.) without serializing on a single mutex.
pub struct Daemon1Iface {
    rt: Arc<DaemonRuntime>,
}

impl Daemon1Iface {
    pub fn new(rt: Arc<DaemonRuntime>) -> Self {
        Self { rt }
    }
}

/// Map an `anyhow::Error` to `zbus::fdo::Error::Failed`. The full chain is
/// preserved in the message so callers see the underlying cause.
fn fdo_err(e: anyhow::Error) -> zbus::fdo::Error {
    zbus::fdo::Error::Failed(format!("{e:#}"))
}

/// How long `Status` waits for one share's answer.
const STATUS_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[interface(name = "io.github.theronconrey.Peerdup1")]
impl Daemon1Iface {
    /// Return the daemon's identity public key as 64-char hex.
    async fn whoami(&self) -> zbus::fdo::Result<String> {
        Ok(self.rt.identity.verifying_key().to_hex())
    }

    /// Return all configured shares as `(id, name, root_path, role,
    /// created_at_rfc3339)` tuples. The second field was the topic string
    /// before ticket v4; it is the share's name now, never its secret. Reads from disk (single source of
    /// truth for share configs); the running daemon's spawned-task map
    /// is a subset of this list (shares may exist on disk but not yet be
    /// running, e.g. immediately after `share-add` before the spawn task
    /// has registered).
    async fn share_list(&self) -> zbus::fdo::Result<Vec<(String, String, String, String, String)>> {
        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        let tombstones = crate::tombstone::load_all(&self.rt.data_dir);
        let mut out = Vec::with_capacity(configs.len() + tombstones.len());
        for c in configs {
            if tombstones.iter().any(|(t, _)| t.share.id == c.id) {
                continue;
            }
            // "broken": its auth.log doesn't replay, so it can't run.
            let role = match c.role {
                _ if crate::daemon::share_problem(&self.rt.data_dir, &c).is_some() => "broken",
                ShareRole::Seed => "seed",
                ShareRole::Leech => "leech",
                ShareRole::Sync => "sync",
            };
            out.push((
                c.id,
                c.name,
                c.root_path.display().to_string(),
                role.to_string(),
                c.created_at.to_rfc3339(),
            ));
        }
        // Shares this node left, waiting for a member to confirm it.
        for (t, _) in tombstones {
            out.push((
                t.share.id,
                t.share.name,
                t.share.root_path.display().to_string(),
                "leaving".to_string(),
                t.share.created_at.to_rfc3339(),
            ));
        }
        out.sort();
        Ok(out)
    }

    /// A share's state changed; `state` is one of `Status`' words. Also
    /// sent when a share starts.
    #[zbus(signal)]
    async fn share_state_changed(
        emitter: &SignalEmitter<'_>,
        id: &str,
        name: &str,
        state: &str,
    ) -> zbus::Result<()>;

    /// `member` (its key in hex) joined the share (`joined`), or is no
    /// longer in it.
    #[zbus(signal)]
    async fn member_changed(
        emitter: &SignalEmitter<'_>,
        id: &str,
        name: &str,
        member: &str,
        joined: bool,
    ) -> zbus::Result<()>;

    /// A conflict copy appeared in the share, at `path` relative to its
    /// folder: two sides changed the same file.
    #[zbus(signal)]
    async fn conflict(
        emitter: &SignalEmitter<'_>,
        id: &str,
        name: &str,
        path: &str,
    ) -> zbus::Result<()>;

    /// What a person wants to know about each share this node is in
    /// (`StatusRow`): its state in a word (`synced`, `syncing`, `waiting
    /// for a key`, or `problem` with the reason in the next field), the
    /// other members and how many are online, and when its files last
    /// changed. Shares this node is leaving aren't listed.
    async fn status(&self) -> zbus::fdo::Result<Vec<StatusRow>> {
        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        let tombstones = crate::tombstone::load_all(&self.rt.data_dir);
        let mut out = Vec::with_capacity(configs.len());
        for c in configs {
            if tombstones.iter().any(|(t, _)| t.share.id == c.id) {
                continue;
            }
            let path = c.root_path.display().to_string();
            let status = match crate::daemon::share_problem(&self.rt.data_dir, &c) {
                Some(why) => Err(why),
                None => self.share_status(&c.id).await,
            };
            out.push(match status {
                Ok(s) => (
                    c.id,
                    c.name,
                    path,
                    s.state.as_str().to_string(),
                    String::new(),
                    s.others,
                    s.online,
                    s.changed_at.unwrap_or(0),
                ),
                Err(why) => (c.id, c.name, path, PROBLEM.to_string(), why, 0, 0, 0),
            });
        }
        out.sort();
        Ok(out)
    }

    /// Add a new share to disk and spawn its share task. Returns the
    /// allocated share id. The share is bootstrapped with this daemon as
    /// auth-group Owner, mirroring the Phase 5c CLI's `share-add` body.
    async fn share_add(&self, name: &str, path: &str, role: &str) -> zbus::fdo::Result<String> {
        let role = ShareRole::from_str(role)
            .map_err(|e| fdo_err(anyhow::anyhow!("invalid role {role:?}: {e}")))?;
        let path = PathBuf::from(path);
        if matches!(role, ShareRole::Seed) && !path.exists() {
            return Err(fdo_err(anyhow::anyhow!(
                "seed path does not exist: {path:?}"
            )));
        }

        // Hold both runtime locks together while we check for an existing
        // share with the same id and spawn the new task. This avoids the
        // race where two concurrent ShareAdd calls for the same id both
        // pass the existence check (ids are random now, so that takes a
        // collision; the check stays cheap insurance).
        let mut shares_guard = self.rt.shares.lock().await;
        let mut tasks_guard = self.rt.tasks.lock().await;

        let config = ShareConfig::create(name.to_string(), path, role).map_err(fdo_err)?;
        let share_id = config.id.clone();

        if shares_guard.contains_key(&share_id) {
            return Err(fdo_err(anyhow::anyhow!(
                "share {share_id} is already running"
            )));
        }

        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        if configs.iter().any(|c| c.id == share_id) {
            return Err(fdo_err(anyhow::anyhow!(
                "share {share_id} is already configured"
            )));
        }
        sharename::refuse_taken(
            &config.name,
            &sharename::of_configs(&configs),
            sharename::ADD_ANOTHER,
        )
        .map_err(|e| fdo_err(anyhow::anyhow!(e)))?;

        // Bootstrap auth group with us as Owner. Auth log first,
        // share.json last.
        let group_id = auth::group_id_for(&config.id);
        let mut auth_state = auth::AuthState::empty_for(group_id);
        auth_state
            .create_group(&self.rt.identity, group_id)
            .map_err(fdo_err)?;
        auth::save(&self.rt.data_dir, &config.id, &auth_state).map_err(fdo_err)?;
        config.save(&self.rt.data_dir).map_err(fdo_err)?;

        // Spawn the share task and register the sender.
        let cmd_tx = spawn_share_task(&self.rt, &mut tasks_guard, config.clone())
            .await
            .map_err(fdo_err)?;
        shares_guard.insert(share_id.clone(), cmd_tx);

        Ok(share_id)
    }

    /// Consume an invitation ticket: register the share locally, import
    /// its keyring and auth log, spawn the share task. Returns the share
    /// id from the ticket. The share keeps the name in the ticket.
    async fn share_join(&self, ticket: &str, path: &str) -> zbus::fdo::Result<String> {
        self.join(ticket, path, None).await
    }

    /// `ShareJoin`, calling the share `name` on this machine.
    async fn share_join_as(
        &self,
        ticket: &str,
        path: &str,
        name: &str,
    ) -> zbus::fdo::Result<String> {
        share::validate_name(name).map_err(fdo_err)?;
        self.join(ticket, path, Some(name)).await
    }

    /// Author a signed `Add` op for `invitee_pubkey`, append to the local
    /// auth log, and return a base64 ticket containing the keyring + log
    /// snapshot so the receiver can join.
    async fn share_invite(
        &self,
        id: &str,
        invitee_pubkey: &str,
        role: &str,
        auth_role: &str,
    ) -> zbus::fdo::Result<String> {
        let role = ShareRole::from_str(role)
            .map_err(|e| fdo_err(anyhow::anyhow!("invalid role {role:?}: {e}")))?;
        let auth_role = parse_auth_role(auth_role).map_err(fdo_err)?;
        let invitee = MemberId::from_hex(invitee_pubkey)
            .context("parsing invitee public key")
            .map_err(fdo_err)?;

        // Run via the share's command channel so per-share auth/keyring
        // mutations stay serialised on the share loop's stack.
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Invite {
            invitee,
            auth_role,
            suggested_role: role,
            reply: reply_tx,
        })
        .await
        .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let ticket = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(ticket)
    }

    /// Revoke a member: append `Remove`, rotate keyring, queue per-member
    /// rotation envelopes. Returns the new epoch.
    async fn share_revoke(&self, id: &str, peer_pubkey: &str) -> zbus::fdo::Result<u64> {
        let target = MemberId::from_hex(peer_pubkey)
            .context("parsing peer public key")
            .map_err(fdo_err)?;
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Revoke {
            target,
            reply: reply_tx,
        })
        .await
        .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let new_epoch = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(new_epoch)
    }

    /// Current ACL members: `(hex_pubkey, role)`. Reads the local replay
    /// of the share's auth log via the share task.
    async fn share_members(&self, id: &str) -> zbus::fdo::Result<Vec<(String, String)>> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Members { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let members = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(members
            .into_iter()
            .map(|(m, r)| (m.to_hex(), r.to_string()))
            .collect())
    }

    /// Activity-based peer list (vector clock entries): `(hex_pubkey,
    /// version_count)`. This is the same data shown by `share-peers` in
    /// the CLI, served from the share task so a running daemon's freshly
    /// observed peer counts are reflected without the CLI needing to poke
    /// at on-disk state.
    async fn share_peers(&self, id: &str) -> zbus::fdo::Result<Vec<(String, u64)>> {
        // share_peers is a read; we can serve it from disk rather than
        // round-tripping through the share task. The share loop only
        // mutates state.json on its own ticks, and that file is what the
        // CLI used to read pre-Phase-7. Disk-side keeps this method
        // consistent across "share is running" and "share is paused".
        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        if !configs.iter().any(|c| c.id == id) {
            return Err(fdo_err(anyhow::anyhow!("share {id} not found")));
        }
        let state = share_state::load(&self.rt.data_dir, id).map_err(fdo_err)?;
        let Some(state) = state else {
            return Ok(Vec::new());
        };
        let mut peers: Vec<(String, u64)> = state
            .clock
            .0
            .iter()
            .filter(|(k, _)| k.as_str() != crate::clock::GENERATION_KEY)
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        peers.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ok(peers)
    }

    /// Pause a share: until `ShareResume` it sends and fetches no files
    /// and serves none, across restarts of the daemon. Membership changes
    /// and key rotations still reach it. Pausing a paused share succeeds.
    async fn share_pause(&self, id: &str) -> zbus::fdo::Result<()> {
        self.set_paused(id, true).await
    }

    /// Resume a paused share: what is in its folder now is published,
    /// and what the others changed meanwhile is fetched.
    async fn share_resume(&self, id: &str) -> zbus::fdo::Result<()> {
        self.set_paused(id, false).await
    }

    /// Append a fresh epoch key to the keyring. Returns the new epoch.
    async fn share_rotate_key(&self, id: &str) -> zbus::fdo::Result<u64> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::RotateKey { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let new_epoch = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(new_epoch)
    }

    /// Start the share's version clocks again in a new generation. Owners
    /// only. Returns the new generation; the share task tells the members
    /// on its next announce tick.
    async fn share_reset_clocks(&self, id: &str) -> zbus::fdo::Result<u64> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::ResetClocks { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)
    }

    /// Set a share's idle timeout in seconds; 0 turns it off. Owners
    /// only. The share task signs a new settings record and sends it to
    /// the members on its next announce tick.
    async fn share_set(&self, id: &str, idle_timeout_secs: u64) -> zbus::fdo::Result<()> {
        let secs = (idle_timeout_secs > 0).then_some(idle_timeout_secs);
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::SetIdleTimeout {
            secs,
            reply: reply_tx,
        })
        .await
        .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)
    }

    /// A share's idle timeout in seconds, 0 if off. Read from disk.
    async fn share_idle_timeout(&self, id: &str) -> zbus::fdo::Result<u64> {
        share::validate_id(id).map_err(fdo_err)?;
        let s = crate::settings::load(&self.rt.data_dir, id).map_err(fdo_err)?;
        Ok(s.and_then(|s| s.idle_timeout_secs).unwrap_or(0))
    }

    /// Every member of a share: `(hex_pubkey, role, last_seen, added)`,
    /// the times in Unix seconds or -1 when unknown. `last_seen` merges
    /// every member's view; `added` is when this node first knew it.
    async fn share_activity(&self, id: &str) -> zbus::fdo::Result<Vec<crate::idle::WireRow>> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Activity { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let rows = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(rows.iter().map(crate::idle::to_wire).collect())
    }

    /// This node's clock by the other members' presence messages:
    /// `(state, offset, peers, need)`. The state is `within` or `skewed`
    /// (more than 10 minutes off), with `offset` their clocks minus ours in
    /// seconds (negative: ours is ahead) over `peers` members; or
    /// `too-few`, with fewer than `need` members online to tell.
    async fn share_clock(&self, id: &str) -> zbus::fdo::Result<crate::skew::WireEstimate> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Clock { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        let estimate = reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)?;
        Ok(estimate.to_wire())
    }

    /// Remove `members` (hex) from a share in one batch, with one key
    /// rotation pass, if each is still idle for longer than `idle_secs`.
    /// Owners only. Refused while this node's clock looks wrong or can't
    /// be checked (`ShareClock` skewed or too-few); with it in step, each
    /// member must be idle by both clocks. Returns the new epoch.
    async fn share_prune(
        &self,
        id: &str,
        idle_secs: u64,
        members: Vec<String>,
    ) -> zbus::fdo::Result<u64> {
        self.prune(id, idle_secs, members, false).await
    }

    /// `SharePrune` that goes ahead on this node's clock even if the other
    /// members' clocks say it is wrong (`share-prune --yes --ignore-clock`).
    async fn share_prune_ignoring_clock(
        &self,
        id: &str,
        idle_secs: u64,
        members: Vec<String>,
    ) -> zbus::fdo::Result<u64> {
        self.prune(id, idle_secs, members, true).await
    }

    /// Leave a share: the share task signs this node's own `Remove`,
    /// replaces the share's state with a tombstone (the files in the share
    /// root stay) and sends the `Remove` until a member confirms it. An
    /// Owner's daemon rotates the key for the remaining members. Refused
    /// for the only Owner.
    async fn share_leave(&self, id: &str) -> zbus::fdo::Result<()> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Leave { reply: reply_tx })
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)
    }

    /// Stop the share task and remove the share's directory + shadow. Local
    /// only: the other members aren't told (see `share_leave`).
    async fn share_remove(&self, id: &str) -> zbus::fdo::Result<()> {
        // Look up the share root before tearing down state, so we can clean
        // the .peerdup shadow afterwards.
        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        let root = configs
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.root_path.clone());

        // Remove the sender + ask the share task to shut down. We hold the
        // shares lock briefly so a concurrent share_add for the same id
        // can't interleave.
        let maybe_tx = {
            let mut shares = self.rt.shares.lock().await;
            shares.remove(id)
        };
        if let Some(tx) = maybe_tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            // If the task already exited, send may fail — treat as a
            // successful early shutdown.
            if tx
                .send(ShareCommand::Shutdown { reply: reply_tx })
                .await
                .is_ok()
            {
                let _ = reply_rx.await;
            }
        }

        if crate::tombstone::exists(&self.rt.data_dir, id) {
            crate::tombstone::remove(&self.rt.data_dir, id).map_err(fdo_err)?;
            tracing::warn!(share_id = %id,
                "dropped a share this node was leaving before a member confirmed it; \
                 the other members still list this node");
            return Ok(());
        }
        share::remove(&self.rt.data_dir, id).map_err(fdo_err)?;

        if let Some(root) = root {
            let shadow_parent = root.join(".peerdup");
            if shadow_parent.exists() {
                if let Err(e) = std::fs::remove_dir_all(&shadow_parent) {
                    tracing::warn!(error = %e, path = %shadow_parent.display(),
                        "could not remove shadow dir during share_remove");
                }
            }
        }
        Ok(())
    }
}

impl Daemon1Iface {
    /// `ShareJoin` and `ShareJoinAs`: everything in the ticket is checked
    /// before anything is written.
    async fn join(
        &self,
        ticket: &str,
        path: &str,
        name: Option<&str>,
    ) -> zbus::fdo::Result<String> {
        use crate::ticket;
        // Everything in the ticket is checked before anything is written.
        let t = ticket::Ticket::decode(ticket).map_err(fdo_err)?;
        let me = MemberId(*self.rt.identity.verifying_key().as_bytes());
        let auth_state = t.verified_auth_state(me).map_err(fdo_err)?;

        let path = PathBuf::from(path);
        let path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()
                .context("resolving cwd for relative join path")
                .map_err(fdo_err)?
                .join(path)
        };

        let mut shares_guard = self.rt.shares.lock().await;
        let mut tasks_guard = self.rt.tasks.lock().await;

        // Reject duplicate joins.
        if shares_guard.contains_key(&t.share_id) {
            return Err(fdo_err(anyhow::anyhow!(
                "share {} is already running",
                t.share_id
            )));
        }
        let configs = share::load_all(&self.rt.data_dir).map_err(fdo_err)?;
        if configs.iter().any(|c| c.id == t.share_id) {
            return Err(fdo_err(anyhow::anyhow!(
                "share {} is already configured locally",
                t.share_id
            )));
        }
        let name = name.unwrap_or(&t.name).to_string();
        sharename::refuse_taken(
            &name,
            &sharename::of_configs(&configs),
            sharename::JOIN_ANOTHER,
        )
        .map_err(|e| fdo_err(anyhow::anyhow!(e)))?;

        std::fs::create_dir_all(&path).map_err(|e| fdo_err(anyhow::Error::new(e)))?;
        let mut cfg =
            ticket::install_join(&self.rt.data_dir, &t, &auth_state, path).map_err(fdo_err)?;
        if cfg.name != name {
            // The name is this machine's label for the share; nothing
            // else in what the ticket installed depends on it.
            cfg.name = name;
            cfg.save(&self.rt.data_dir).map_err(fdo_err)?;
        }

        let cmd_tx = spawn_share_task(&self.rt, &mut tasks_guard, cfg.clone())
            .await
            .map_err(fdo_err)?;
        shares_guard.insert(t.share_id.clone(), cmd_tx);

        Ok(t.share_id)
    }

    /// `SharePrune` and `SharePruneIgnoringClock`.
    async fn prune(
        &self,
        id: &str,
        idle_secs: u64,
        members: Vec<String>,
        ignore_clock: bool,
    ) -> zbus::fdo::Result<u64> {
        let members = members
            .iter()
            .map(|m| MemberId::from_hex(m))
            .collect::<anyhow::Result<Vec<_>>>()
            .context("parsing member public keys")
            .map_err(fdo_err)?;
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Prune {
            idle: idle_secs,
            members,
            ignore_clock,
            reply: reply_tx,
        })
        .await
        .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)
    }

    /// Look up the per-share command sender. Returns a `not found` fdo
    /// error if the share isn't currently running.
    /// `SharePause` and `ShareResume`.
    async fn set_paused(&self, id: &str, paused: bool) -> zbus::fdo::Result<()> {
        let tx = self.share_sender(id).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::SetPaused {
            paused,
            reply: reply_tx,
        })
        .await
        .map_err(|_| zbus::fdo::Error::Failed("share task no longer running".to_string()))?;
        reply_rx
            .await
            .map_err(|_| zbus::fdo::Error::Failed("share task dropped reply".to_string()))?
            .map_err(fdo_err)
    }

    /// A running share's status from its loop, or why there is none.
    async fn share_status(&self, id: &str) -> Result<crate::daemon::ShareStatus, String> {
        let tx = self
            .rt
            .shares
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| "not running".to_string())?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ShareCommand::Status { reply: reply_tx })
            .await
            .map_err(|_| "not running".to_string())?;
        // A share in the middle of a long step answers when it is done;
        // `status` is for a person and doesn't wait for that.
        match tokio::time::timeout(STATUS_WAIT, reply_rx).await {
            Ok(Ok(Ok(status))) => Ok(status),
            Ok(Ok(Err(e))) => Err(format!("{e:#}")),
            Ok(Err(_)) => Err("not running".to_string()),
            Err(_) => Err("busy: no answer yet".to_string()),
        }
    }

    async fn share_sender(
        &self,
        id: &str,
    ) -> zbus::fdo::Result<tokio::sync::mpsc::Sender<ShareCommand>> {
        let shares = self.rt.shares.lock().await;
        shares
            .get(id)
            .cloned()
            .ok_or_else(|| zbus::fdo::Error::Failed(format!("share {id} not running")))
    }
}

fn parse_auth_role(s: &str) -> anyhow::Result<auth::AuthRole> {
    match s.to_lowercase().as_str() {
        "owner" => Ok(auth::AuthRole::Owner),
        "writer" => Ok(auth::AuthRole::Writer),
        "reader" => Ok(auth::AuthRole::Reader),
        other => Err(anyhow::anyhow!("unknown auth role {other:?}")),
    }
}

impl FromStr for ShareRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "seed" => Ok(ShareRole::Seed),
            "leech" => Ok(ShareRole::Leech),
            "sync" => Ok(ShareRole::Sync),
            other => Err(format!("unknown role {other:?}")),
        }
    }
}

/// Build a session-bus connection, register `Daemon1Iface` at
/// `/io/github/theronconrey/Peerdup1`, and request the bus name. Holds the connection
/// alive by returning it; the caller must keep it in scope for the
/// daemon's lifetime.
pub async fn register(rt: Arc<DaemonRuntime>) -> anyhow::Result<zbus::Connection> {
    let events = rt.events.subscribe();
    let iface = Daemon1Iface::new(rt);
    let conn = zbus::connection::Builder::session()
        .context("opening session bus connection")?
        .name(BUS_NAME)
        .context("requesting bus name")?
        .serve_at(OBJECT_PATH, iface)
        .context("registering object at OBJECT_PATH")?
        .build()
        .await
        .context("building zbus connection")?;
    tracing::info!(
        bus_name = BUS_NAME,
        object_path = OBJECT_PATH,
        "registered on session bus"
    );
    tokio::spawn(send_signals(conn.clone(), events));
    Ok(conn)
}

/// Send what the share loops tell (`ShareEvent`) on as D-Bus signals,
/// for as long as the daemon runs.
async fn send_signals(
    conn: zbus::Connection,
    mut events: tokio::sync::broadcast::Receiver<ShareEvent>,
) {
    use tokio::sync::broadcast::error::RecvError;
    let emitter = match SignalEmitter::new(&conn, OBJECT_PATH) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "no D-Bus signals will be sent");
            return;
        }
    };
    loop {
        let event = match events.recv().await {
            Ok(e) => e,
            Err(RecvError::Lagged(missed)) => {
                tracing::warn!(missed, "D-Bus signals fell behind; some were not sent");
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        let sent = match &event {
            ShareEvent::State { id, name, state } => {
                Daemon1Iface::share_state_changed(&emitter, id, name, state.as_str()).await
            }
            ShareEvent::Member {
                id,
                name,
                member,
                joined,
            } => Daemon1Iface::member_changed(&emitter, id, name, member, *joined).await,
            ShareEvent::Conflict { id, name, path } => {
                Daemon1Iface::conflict(&emitter, id, name, path).await
            }
        };
        if let Err(e) = sent {
            tracing::debug!(error = %e, "could not send a D-Bus signal");
        }
    }
}

/// Quick auto-detect: is there a session bus we can plausibly use? Used by
/// the daemon to skip IPC registration when running in a headless container
/// (no Containerfile churn needed).
pub fn session_bus_likely_available() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return true;
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        if std::path::Path::new(&runtime).join("bus").exists() {
            return true;
        }
    }
    false
}

// We deliberately keep `identity::*` and `share_state::*` imports referenced
// even when most paths flow through the per-share loop, so future
// refactorings don't drop them by accident.
#[allow(dead_code)]
fn _keep_imports(_: &dyn Fn(&std::path::Path) -> anyhow::Result<()>) {
    let _ = identity::load_or_create;
    let _ = share_state::load;
}
