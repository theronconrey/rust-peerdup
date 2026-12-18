// SPDX-License-Identifier: MIT
mod access;
mod announce;
mod auth;
mod bootstrap;
mod client;
mod clock;
mod clockgen;
mod crypto;
mod daemon;
mod data_dir;
mod epochs;
mod identity;
mod idle;
mod ipc;
mod lastseen;
mod lock;
mod pause;
mod rotation;
mod settings;
mod share;
mod share_state;
mod sharename;
mod skew;
#[cfg(test)]
mod testrand;
mod ticket;
mod tombstone;
mod topics;
mod transfer;
mod wire;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use share::{ShareConfig, ShareRole};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "rust-peerdup",
    version,
    about = "p2panda + librqbit folder sync"
)]
struct Cli {
    /// Override data directory. Default: $XDG_DATA_HOME/rust-peerdup on Linux.
    ///
    /// **Routing semantics (Phase 7):**
    ///
    /// - With `serve`: tells the daemon where to keep its state.
    /// - With a client subcommand: opts out of D-Bus entirely and runs the
    ///   command directly against the on-disk state. Useful for headless
    ///   environments without a session bus (e.g. container test rigs).
    ///   Daemon-not-running notes about "running daemon will not see this
    ///   change until restart" apply in this mode.
    /// - With no flag and a client subcommand: routes through D-Bus to the
    ///   running daemon, auto-activating it on first call.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon: bring up p2panda gossip and the blob store, run all
    /// configured shares concurrently until SIGINT/SIGTERM. Registers
    /// `io.github.theronconrey.Peerdup1` on the session bus so the CLI can drive it live.
    Serve {
        /// Ignored. File transfer no longer uses a BitTorrent port; kept so
        /// existing units and scripts that pass it keep working.
        #[arg(long, hide = true)]
        bt_port: Option<u16>,
        /// Skip D-Bus session-bus registration. Useful for headless test
        /// rigs that don't have a session bus or want to avoid bus-name
        /// collisions across multiple in-process daemons. The daemon also
        /// auto-skips IPC when no session bus is detected.
        #[arg(long, default_value_t = false)]
        no_dbus: bool,
        /// Relay server for reaching peers behind NAT; repeat for more.
        /// Replaces the default, n0's public relays (rate-limited, meant
        /// for development). Relayed traffic is end-to-end encrypted.
        #[arg(long = "relay-url", value_name = "URL")]
        relay_urls: Vec<String>,
        /// Use no relay at all. Peers on other networks are then reachable
        /// only at a directly routable address.
        #[arg(long, default_value_t = false, conflicts_with = "relay_urls")]
        no_relay: bool,
    },
    /// Add a new share. With `--data-dir` set, writes to disk directly
    /// (Phase 2 semantics; daemon restart required to pick up). Without
    /// `--data-dir`, calls `ShareAdd` over D-Bus on the running daemon.
    #[command(name = "add", alias = "share-add")]
    ShareAdd {
        /// A name for the share, shown by share-list and carried in
        /// invites. Just a label: the share's id and gossip topic come from
        /// a random secret made here, so two machines can each have a
        /// different share with the same name. (--name NAME --path FOLDER
        /// is the older spelling and still works.)
        #[arg(value_name = "NAME", conflicts_with_all = ["name", "path"])]
        name_arg: Option<String>,
        /// The folder this share covers.
        #[arg(value_name = "FOLDER", requires = "name_arg")]
        path_arg: Option<PathBuf>,
        /// The older spelling of NAME (--topic is older still).
        #[arg(long, alias = "topic", hide = true)]
        name: Option<String>,
        /// The older spelling of FOLDER.
        #[arg(long, hide = true)]
        path: Option<PathBuf>,
        /// Role for this peer in the share. Only sync runs; seed and leech
        /// are disabled because they are not encrypted.
        #[arg(long, value_enum, default_value = "sync")]
        role: ShareRole,
        /// Remove members not seen for longer than this, like 30d, 12w or
        /// 6m (m = 30 days); at least 7d. An Owner's daemon removes them
        /// and rotates the key. Off by default; change it with share-set.
        #[arg(long, value_name = "DURATION")]
        idle_timeout: Option<String>,
    },
    /// Change a share's settings (Owners only). The daemon signs them and
    /// sends them to the members; invites carry them.
    ShareSet {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
        /// Remove members not seen for longer than this, like 30d, 12w or
        /// 6m (m = 30 days), at least 7d; or "off". Owners are never
        /// removed. Being offline that long counts as leaving.
        #[arg(long, value_name = "DURATION|off")]
        idle_timeout: String,
    },
    /// List members not seen for longer than --idle and remove them in one
    /// batch, with one key rotation (Owners only). Owners and this node
    /// are never listed. Asks first unless --yes. Works whether or not the
    /// share has an idle timeout. Refused while this node's clock is off by
    /// more than 10 minutes by the other members' clocks, or can't be
    /// checked (too few members online, or --data-dir with no daemon),
    /// unless --yes --ignore-clock.
    SharePrune {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
        /// How long a member must have gone unseen, like 30d or 12w; at
        /// least 1d.
        #[arg(long, value_name = "DURATION")]
        idle: String,
        /// Don't ask before removing.
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// With --yes: prune by this node's clock even if it is off or
        /// can't be checked against the other members' clocks. Means "I
        /// have checked my clock": members may only look idle because of it.
        #[arg(long, default_value_t = false)]
        ignore_clock: bool,
    },
    /// List configured shares.
    ShareList,
    /// Drop a share from this machine only. The other members are not told
    /// and still list you; to leave a share, use share-leave. The files in
    /// the share folder stay.
    ShareRemove {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Leave a share: sign your own removal and drop the share from this
    /// machine, keeping only a small tombstone; the daemon sends the
    /// removal until a member confirms it (across restarts), then forgets
    /// the share. The files in the share folder stay. An Owner of the
    /// share sends the remaining members a new key, so you can't read what
    /// they add later; you keep everything up to now. The only Owner of a
    /// share can't leave it. With --data-dir the daemon starts sending
    /// when it next starts.
    #[command(name = "leave", alias = "share-leave")]
    ShareLeave {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Pause a share: it sends and fetches no files, and serves none,
    /// until resume. It stays paused when the daemon restarts.
    /// Membership changes and new keys still reach it.
    #[command(name = "pause", alias = "share-pause")]
    SharePause {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Resume a paused share: what is in its folder now is shared, and
    /// what the others changed meanwhile is fetched.
    #[command(name = "resume", alias = "share-resume")]
    ShareResume {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Rotate the encryption key for a share. Generates a new key, appends
    /// it to the keyring (as a new epoch). Old ciphertexts encrypted under
    /// previous epochs remain decryptable.
    ShareRotateKey {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Start a share's version clocks again (Owners only). For a share
    /// that stopped syncing because of its clocks: every announce is
    /// refused, with "above the limit" or "never a member" in the log.
    /// Every member keeps its files and starts counting versions afresh.
    /// Members whose files are the same carry on without copying anything;
    /// where two members' files differ, the newer version wins and the
    /// other side's changes are kept as conflict copies.
    ShareResetClocks {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Print an invitation ticket for a share. Adds the invitee to the
    /// share's auth group as a side effect.
    #[command(name = "invite", alias = "share-invite")]
    ShareInvite {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
        /// Invitee's 64-char hex public key (from `peerdup whoami` on their
        /// machine). The new `Add` op binds this key as a member.
        invitee_pubkey: String,
        /// Transport role to suggest for the receiving peer. Only sync runs;
        /// seed and leech are disabled because they are not encrypted.
        #[arg(long, value_enum, default_value = "sync")]
        role: ShareRole,
        /// Auth-level role: owner (manage), writer, or reader. Default writer.
        #[arg(long, value_enum, default_value = "writer")]
        auth_role: auth::AuthRole,
    },
    /// Consume an invitation ticket: register the share locally, import
    /// its keyring, replay the auth log.
    #[command(name = "join", alias = "share-join")]
    ShareJoin {
        /// The folder for this machine's copy of the share. The ticket
        /// from invite is read from standard input: pipe it in, or
        /// paste it and press Ctrl-D. A ticket holds the share's keys; on
        /// a command line it would be visible to other local users and
        /// land in shell history. (The older spelling, with the ticket or
        /// - here and --path FOLDER, still works.)
        #[arg(value_name = "FOLDER")]
        first: String,
        /// The older spelling of FOLDER; with it, the argument is the
        /// ticket, or - to read it from standard input.
        #[arg(long, hide = true)]
        path: Option<PathBuf>,
        /// What to call the share on this machine. Default: the name in
        /// the ticket. Needed when this machine already has a share with
        /// that name.
        #[arg(long)]
        name: Option<String>,
    },
    /// List peers observed in this share's history. Activity-based, not
    /// ACL-based; for ACL membership use `share members`.
    SharePeers {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// List current ACL members, their roles and when each was last seen,
    /// and the share's idle timeout.
    ShareMembers {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
    },
    /// Revoke a member from a share's auth group.
    ShareRevoke {
        /// The share: its name, its id, or the start of its id.
        #[arg(value_name = "SHARE")]
        id: String,
        /// 64-char hex public key of the member to remove.
        peer_pubkey: String,
    },
    /// Print this daemon's identity public key.
    Whoami,
    /// Print the daemon's D-Bus interface as introspection XML, for
    /// writing a client. The same file is installed in
    /// /usr/share/dbus-1/interfaces.
    DbusInterface,
    /// Show each share's state, how many of its other members are online,
    /// and when its files last changed.
    Status,
    /// Print a line whenever a share's state changes, a member joins or
    /// is removed, or a conflict copy appears. Runs until interrupted.
    Watch,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rust_peerdup=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let direct_dir = cli.data_dir.clone();

    match cli.cmd {
        Cmd::Serve {
            bt_port,
            no_dbus,
            relay_urls,
            no_relay,
        } => {
            if bt_port.is_some() {
                tracing::warn!("--bt-port is ignored: file transfer now runs over iroh");
            }
            let data_dir = data_dir::resolve(direct_dir)?;
            let relays = if no_relay {
                Vec::new()
            } else if relay_urls.is_empty() {
                bootstrap::default_relay_urls()
            } else {
                relay_urls
                    .iter()
                    .map(|u| bootstrap::parse_relay_url(u))
                    .collect::<Result<Vec<_>>>()?
            };
            cmd_serve(data_dir, !no_dbus, relays).await
        }
        Cmd::ShareAdd {
            name_arg,
            path_arg,
            name,
            path,
            role,
            idle_timeout,
        } => {
            let (name, path) = add_args(name_arg, path_arg, name, path)?;
            let idle = match idle_timeout {
                Some(s) => settings::parse_idle_timeout(&s, &settings::timing())?,
                None => None,
            };
            match direct_dir {
                Some(dd) => cmd_share_add_direct(dd, name, path, role, idle),
                None => cmd_share_add(name, path, role, idle).await,
            }
        }
        Cmd::ShareSet { id, idle_timeout } => {
            let idle = settings::parse_idle_timeout(&idle_timeout, &settings::timing())?;
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_set_direct(dd, id, idle),
                None => cmd_share_set(id, idle).await,
            }
        }
        Cmd::SharePrune {
            id,
            idle,
            yes,
            ignore_clock,
        } => {
            let limit = settings::parse_prune_idle(&idle, &settings::timing())?;
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_prune_direct(dd, id, limit, yes, ignore_clock),
                None => cmd_share_prune(id, limit, yes, ignore_clock).await,
            }
        }
        Cmd::ShareList => match direct_dir {
            Some(dd) => cmd_share_list_direct(dd),
            None => cmd_share_list().await,
        },
        Cmd::ShareRemove { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_remove_direct(dd, id),
                None => cmd_share_remove(id).await,
            }
        }
        Cmd::ShareLeave { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_leave_direct(dd, id),
                None => cmd_share_leave(id).await,
            }
        }
        Cmd::SharePause { id: typed } => {
            let id = share_id(&direct_dir, typed.clone()).await?;
            cmd_share_set_paused(direct_dir, id, typed, true).await
        }
        Cmd::ShareResume { id: typed } => {
            let id = share_id(&direct_dir, typed.clone()).await?;
            cmd_share_set_paused(direct_dir, id, typed, false).await
        }
        Cmd::ShareRotateKey { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_rotate_key_direct(dd, id),
                None => cmd_share_rotate_key(id).await,
            }
        }
        Cmd::ShareResetClocks { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_reset_clocks_direct(dd, id),
                None => cmd_share_reset_clocks(id).await,
            }
        }
        Cmd::ShareInvite {
            id,
            invitee_pubkey,
            role,
            auth_role,
        } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_invite_direct(dd, id, invitee_pubkey, role, auth_role),
                None => cmd_share_invite(id, invitee_pubkey, role, auth_role).await,
            }
        }
        Cmd::ShareJoin { first, path, name } => {
            let (ticket, path) = join_args(first, path)?;
            let ticket = resolve_ticket_arg(ticket)?;
            if let Some(n) = &name {
                share::validate_name(n)?;
            }
            match direct_dir {
                Some(dd) => cmd_share_join_direct(dd, ticket, path, name),
                None => cmd_share_join(ticket, path, name).await,
            }
        }
        Cmd::SharePeers { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_peers_direct(dd, id),
                None => cmd_share_peers(id).await,
            }
        }
        Cmd::ShareMembers { id } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_members_direct(dd, id),
                None => cmd_share_members(id).await,
            }
        }
        Cmd::ShareRevoke { id, peer_pubkey } => {
            let id = share_id(&direct_dir, id).await?;
            match direct_dir {
                Some(dd) => cmd_share_revoke_direct(dd, id, peer_pubkey),
                None => cmd_share_revoke(id, peer_pubkey).await,
            }
        }
        Cmd::Whoami => match direct_dir {
            Some(dd) => cmd_whoami_direct(dd),
            None => cmd_whoami().await,
        },
        Cmd::DbusInterface => match direct_dir {
            Some(_) => Err(anyhow!(
                "dbus-interface asks a running daemon; it can't be used with --data-dir"
            )),
            None => {
                print!(
                    "{}",
                    client::DaemonClient::connect()
                        .await?
                        .interface_file()
                        .await?
                );
                Ok(())
            }
        },
        Cmd::Status => match direct_dir {
            Some(dd) => cmd_status_direct(dd),
            None => cmd_status().await,
        },
        Cmd::Watch => match direct_dir {
            Some(_) => Err(anyhow!(
                "watch listens to a running daemon; it can't be used with --data-dir"
            )),
            None => cmd_watch().await,
        },
    }
}

async fn cmd_status() -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let rows = client.status().await?;
    let now = chrono::Utc::now().timestamp();
    let mut lines = Vec::with_capacity(rows.len());
    for (_id, name, path, state, why, others, online, changed_at) in rows {
        lines.push(StatusLine {
            name,
            state: if why.is_empty() {
                state
            } else {
                format!("{state}: {why}")
            },
            peers: format!("{online} of {others}"),
            changed: format_ago(now, changed_at),
            path,
        });
    }
    print_status(lines);
    Ok(())
}

/// Where each share stands now, then a line for every signal the daemon
/// sends, each with the local time.
async fn cmd_watch() -> Result<()> {
    use futures_util::StreamExt;
    let stamp = || chrono::Local::now().format("%H:%M:%S");
    let client = client::DaemonClient::connect().await?;
    // Listen first, so nothing that happens while the status is read is
    // missed.
    let signals = client.signals().await?;
    tokio::pin!(signals);
    for (id, name, _path, state, why, _others, _online, _changed_at) in client.status().await? {
        let state = if why.is_empty() {
            state
        } else {
            format!("{state}: {why}")
        };
        let share = if name.is_empty() { id } else { name };
        println!(
            "{} {}",
            stamp(),
            client::watch_line(&client::Signal::State { share, state })
        );
    }
    while let Some(msg) = signals.next().await {
        if let Some(signal) = client::signal_of(&msg) {
            println!("{} {}", stamp(), client::watch_line(&signal));
        }
    }
    Ok(())
}

/// With `--data-dir` nothing is asked of a daemon, so there is no state
/// to show: only what is on disk.
fn cmd_status_direct(data_dir: PathBuf) -> Result<()> {
    eprintln!("--data-dir: no daemon is asked; showing what is on disk.");
    let now = chrono::Utc::now().timestamp();
    let leaving = tombstone::load_all(&data_dir);
    let mut lines = Vec::new();
    for c in share::load_all(&data_dir)? {
        if leaving.iter().any(|(t, _)| t.share.id == c.id) {
            continue;
        }
        let changed_at = share_state::load(&data_dir, &c.id)
            .ok()
            .flatten()
            .map_or(0, |s| s.timestamp.timestamp());
        lines.push(StatusLine {
            name: c.name,
            state: if pause::is_paused(&data_dir, &c.id) {
                "paused".to_string()
            } else {
                "-".to_string()
            },
            peers: "-".to_string(),
            changed: format_ago(now, changed_at),
            path: c.root_path.display().to_string(),
        });
    }
    print_status(lines);
    Ok(())
}

/// One share as `status` prints it.
struct StatusLine {
    name: String,
    state: String,
    peers: String,
    changed: String,
    path: String,
}

fn print_status(mut lines: Vec<StatusLine>) {
    if lines.is_empty() {
        println!("No shares configured.");
        return;
    }
    lines.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
    println!(
        "{:<20} {:<18} {:<8} {:<10} PATH",
        "NAME", "STATE", "PEERS", "CHANGED"
    );
    for l in lines {
        let name = if l.name.is_empty() {
            "-"
        } else {
            l.name.as_str()
        };
        println!(
            "{:<20} {:<18} {:<8} {:<10} {}",
            truncate(name, 20),
            l.state,
            l.peers,
            l.changed,
            l.path
        );
    }
}

/// How long ago `then` was, in the unit a person would say (Unix
/// seconds; `then` 0 or less: never).
fn format_ago(now: i64, then: i64) -> String {
    if then <= 0 {
        return "never".to_string();
    }
    let secs = (now - then).max(0);
    match secs {
        0..=59 => "just now".to_string(),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// The id of the share a command was given by name, id or the start of
/// its id (`sharename::resolve`), among the shares this machine has: the
/// daemon's list, or with `--data-dir` what is on disk.
async fn share_id(direct_dir: &Option<PathBuf>, typed: String) -> Result<String> {
    let shares = match direct_dir {
        Some(dd) => known_shares_on_disk(dd)?,
        None => client::DaemonClient::connect()
            .await?
            .share_list()
            .await?
            .into_iter()
            .map(|(id, name, path, _role, _created_at)| sharename::Known { id, name, path })
            .collect(),
    };
    Ok(sharename::resolve(&typed, &shares)?)
}

/// As `share-list` shows them: configured shares, and those this node is
/// leaving.
fn known_shares_on_disk(data_dir: &std::path::Path) -> Result<Vec<sharename::Known>> {
    let mut out = sharename::of_configs(&share::load_all(data_dir)?);
    for (t, _) in tombstone::load_all(data_dir) {
        if !out.iter().any(|k| k.id == t.share.id) {
            out.push(sharename::Known {
                id: t.share.id,
                name: t.share.name,
                path: t.share.root_path.display().to_string(),
            });
        }
    }
    Ok(out)
}

/// Direct mode (`--data-dir` with a client command) edits the same files
/// the daemon owns. Take the daemon's lock for the duration, so a running
/// daemon's next save can't silently overwrite the change.
fn lock_for_direct_write(data_dir: &std::path::Path) -> Result<std::fs::File> {
    lock::acquire(&data_dir::lock_path(data_dir)).map_err(|_| {
        anyhow!(
            "a rust-peerdup daemon is running on {data_dir:?}; run this without --data-dir to go through it, or stop the daemon first"
        )
    })
}

/// `-` reads the ticket from stdin; anything else is the ticket itself,
/// with a warning, since argv is readable by other users via /proc.
/// What `share-add` was given: NAME FOLDER, or the older --name NAME
/// --path FOLDER. (The parser already refuses a mix of the two.)
fn add_args(
    name_arg: Option<String>,
    path_arg: Option<PathBuf>,
    name: Option<String>,
    path: Option<PathBuf>,
) -> Result<(String, PathBuf)> {
    match (name_arg, path_arg, name, path) {
        (Some(n), Some(p), None, None) | (None, None, Some(n), Some(p)) => Ok((n, p)),
        _ => Err(anyhow!(
            "add takes a name and a folder: rust-peerdup add NAME FOLDER"
        )),
    }
}

/// What `share-join` was given, as the ticket argument (`-`: standard
/// input) and the folder. `share-join FOLDER` reads the ticket from
/// standard input; the older `share-join TICKET --path FOLDER` has the
/// ticket, or `-`, first.
fn join_args(first: String, path: Option<PathBuf>) -> Result<(String, PathBuf)> {
    match path {
        Some(folder) => Ok((first, folder)),
        None if first == "-" => Err(anyhow!(
            "join needs the folder: rust-peerdup join FOLDER \
             (the ticket is read from standard input)"
        )),
        // Someone used to the older spelling who left --path out: don't
        // make a folder named after a ticket and then wait for input.
        None if ticket::Ticket::decode(&first).is_ok() => Err(anyhow!(
            "that is a ticket, not a folder. Run rust-peerdup join FOLDER \
             and give the ticket on standard input, where other local users \
             can't see it"
        )),
        None => Ok(("-".to_string(), PathBuf::from(first))),
    }
}

fn resolve_ticket_arg(arg: String) -> Result<String> {
    if arg == "-" {
        use std::io::{IsTerminal, Read};
        if std::io::stdin().is_terminal() {
            eprintln!("Paste the ticket, then press Enter and Ctrl-D:");
        }
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("reading ticket from stdin")?;
        let ticket = buf.trim().to_string();
        if ticket.is_empty() {
            return Err(anyhow!("no ticket on stdin"));
        }
        Ok(ticket)
    } else {
        eprintln!(
            "warning: the ticket was passed on the command line, where other local users can see it; \
             next time use `join FOLDER` and give it on standard input"
        );
        Ok(arg)
    }
}

async fn cmd_serve(
    data_dir: PathBuf,
    register_dbus: bool,
    relays: Vec<p2panda_net::iroh_endpoint::RelayUrl>,
) -> Result<()> {
    std::fs::create_dir_all(&data_dir)?;
    let lock_file = lock::acquire(&data_dir::lock_path(&data_dir))?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let configs = share::load_all(&data_dir)?;
    let result = daemon::serve(data_dir, identity, configs, register_dbus, relays).await;
    drop(lock_file);
    result
}

// ── D-Bus client paths (default) ─────────────────────────────────────────────

async fn cmd_share_add(
    name: String,
    path: PathBuf,
    role: ShareRole,
    idle: Option<u64>,
) -> Result<()> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if matches!(role, ShareRole::Seed) && !path.exists() {
        return Err(anyhow!("seed path does not exist: {path:?}"));
    }
    let client = client::DaemonClient::connect().await?;
    let role_str = role_to_str(role);
    let share_id = client.share_add(&name, &path, role_str).await?;
    println!("Added share {share_id} ({name})");
    if let Some(secs) = idle {
        client.share_set(&share_id, secs).await?;
        println!("Idle timeout: {}", settings::format_duration(secs));
    }
    Ok(())
}

async fn cmd_share_set(id: String, idle: Option<u64>) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    client.share_set(&id, idle.unwrap_or(0)).await?;
    println!("Share {id}: idle timeout {}", settings::describe(idle));
    println!("The daemon sends the change to the members on the next announce tick.");
    Ok(())
}

async fn cmd_share_prune(id: String, limit: u64, yes: bool, ignore_clock: bool) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let me = auth::MemberId::from_hex(&client.whoami().await?)?;
    let rows = client
        .share_activity(&id)
        .await?
        .iter()
        .map(idle::from_wire)
        .collect::<Result<Vec<_>>>()?;
    let clock = skew::Estimate::from_wire(&client.share_clock(&id).await?)?;
    let ignoring = prune_clock_gate(&id, Some(clock), yes, ignore_clock)?;
    let now = skew::wall_now();
    let due = match clock {
        skew::Estimate::Within { offset, .. } => {
            idle::idle_by_both_clocks(&rows, me, limit, now, offset)
        }
        _ => idle::idle_members(&rows, me, limit, now),
    };
    if !confirm_prune(&id, limit, &due, yes)? {
        return Ok(());
    }
    let members: Vec<String> = due.iter().map(|d| d.member.to_hex()).collect();
    let epoch = client.share_prune(&id, limit, members, ignoring).await?;
    println!(
        "Removed {} member{} from share {id}; rotated the key to epoch {epoch}.",
        due.len(),
        if due.len() == 1 { "" } else { "s" }
    );
    println!("The daemon sends the new key to the remaining members on the next announce tick.");
    Ok(())
}

/// Check this node's clock before `share-prune`. Skewed by the other
/// members' clocks, or not checked at all (`None` in direct mode, or too
/// few members online): refused unless `yes` and `ignore_clock`, which
/// returns `true` (prune on this clock anyway). `--ignore-clock` always
/// means "I've checked my clock".
fn prune_clock_gate(
    id: &str,
    clock: Option<skew::Estimate>,
    yes: bool,
    ignore_clock: bool,
) -> Result<bool> {
    let problem = match clock {
        Some(skew::Estimate::Within { .. }) => return Ok(false),
        Some(skew::Estimate::Skewed { offset, peers }) => {
            let off = skew::describe_offset(offset);
            eprintln!(
                "Warning: by the clocks of {peers} other member{} of share {id}, this node's \
                 clock is {off} theirs (offset {offset}s; tolerance {} minutes). Members may \
                 look idle only because of it.",
                if peers == 1 { "" } else { "s" },
                skew::CLOCK_TOLERANCE_SECS / 60
            );
            format!("this node's clock is {off} the other members' (offset {offset}s)")
        }
        Some(skew::Estimate::TooFew { peers, need }) => format!(
            "this node's clock can't be checked: {peers} of the {need} other members \
             needed are online. It reads {}",
            lastseen::describe_time(Some(skew::wall_now()))
        ),
        None => format!(
            "this node's clock can't be checked: no daemon is running (--data-dir), so \
             there are no other members' clocks to compare. It reads {}",
            lastseen::describe_time(Some(skew::wall_now()))
        ),
    };
    if yes && ignore_clock {
        eprintln!("--ignore-clock: pruning share {id} by this node's clock; {problem}.");
        Ok(true)
    } else {
        Err(anyhow!(
            "not pruning share {id}: {problem}. Fix or check the clock, then run \
             share-prune again with --yes --ignore-clock"
        ))
    }
}

/// Print the members `share-prune` would remove and ask (unless `yes`).
/// `false` if there is nobody to remove or the answer is no.
fn confirm_prune(id: &str, limit: u64, due: &[idle::Idle], yes: bool) -> Result<bool> {
    let span = settings::format_duration(limit);
    if due.is_empty() {
        println!("No member of share {id} has gone unseen for longer than {span}.");
        return Ok(false);
    }
    println!("Members of share {id} not seen for longer than {span}:");
    let now = skew::wall_now();
    for d in due {
        let seen = match d.last_seen {
            Some(_) => lastseen::describe_ago(d.last_seen, now),
            None => format!(
                "never (member here since {})",
                lastseen::describe_ago(Some(d.since), now)
            ),
        };
        println!("  {}  last seen {seen}", d.member.to_hex());
    }
    if yes {
        return Ok(true);
    }
    use std::io::Write;
    eprint!(
        "Remove {} member{} and rotate the key? [y/N] ",
        due.len(),
        if due.len() == 1 { "" } else { "s" }
    );
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading the answer")?;
    if matches!(line.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        Ok(true)
    } else {
        println!("Nothing removed.");
        Ok(false)
    }
}

async fn cmd_share_list() -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let shares = client.share_list().await?;
    if shares.is_empty() {
        println!("No shares configured");
        return Ok(());
    }
    print_shares(
        shares
            .into_iter()
            .map(|(id, name, path, role, _created_at)| (id, role, name, path))
            .collect(),
    );
    Ok(())
}

/// Role shown for a share whose auth.log doesn't replay.
const BROKEN: &str = "broken";
/// Role shown for a share this node left, while its tombstone waits.
const LEAVING: &str = "leaving";

/// `(id, role, name, path)` rows, with a note after broken and leaving
/// shares.
fn print_shares(rows: Vec<(String, String, String, String)>) {
    println!("{:<20} {:<18} {:<8} PATH", "NAME", "ID", "ROLE");
    for (id, role, name, path) in rows {
        let note = match role.as_str() {
            LEAVING => "  leaving (waiting to reach a member)",
            BROKEN => "  broken: its auth.log doesn't replay; share-remove it and join again",
            _ => "",
        };
        // A share from before names existed may have none.
        let name = if name.is_empty() { "-" } else { name.as_str() };
        println!(
            "{:<20} {:<18} {:<8} {}{note}",
            truncate(name, 20),
            id,
            role,
            path
        );
    }
}

/// `share-pause` and `share-resume`. With `--data-dir` only the marker
/// is written: the daemon acts on it when it next starts.
async fn cmd_share_set_paused(
    direct_dir: Option<PathBuf>,
    id: String,
    typed: String,
    paused: bool,
) -> Result<()> {
    match direct_dir {
        Some(dd) => pause::set(&dd, &id, paused)?,
        None => {
            client::DaemonClient::connect()
                .await?
                .share_set_paused(&id, paused)
                .await?
        }
    }
    if paused {
        println!("Paused {typed}: no files are sent, fetched or served until resume.");
    } else {
        println!("Resumed {typed}.");
    }
    Ok(())
}

async fn cmd_share_rotate_key(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let new_epoch = client.share_rotate_key(&id).await?;
    println!("Rotated share {id}: new epoch is {new_epoch}");
    println!("The daemon sends the new key to the other members on the next announce tick.");
    Ok(())
}

async fn cmd_share_reset_clocks(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let generation = client.share_reset_clocks(&id).await?;
    println!("Reset the clocks of share {id}: they are now in generation {generation}");
    println!("The daemon tells the other members on the next announce tick.");
    Ok(())
}

async fn cmd_share_peers(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let me = client.whoami().await.ok();
    let peers = client.share_peers(&id).await?;
    if peers.is_empty() {
        println!("share {id}: no peer activity recorded yet");
        return Ok(());
    }
    println!("{:<66} {:>9} ", "PEER_ID", "VERSIONS");
    for (peer, ctr) in peers {
        let marker = if me.as_deref() == Some(&peer) {
            "(self)"
        } else {
            ""
        };
        println!("{:<66} {:>9} {}", peer, ctr, marker);
    }
    Ok(())
}

async fn cmd_share_members(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let me = client.whoami().await.ok();
    let rows = client
        .share_activity(&id)
        .await?
        .iter()
        .map(idle::from_wire)
        .collect::<Result<Vec<_>>>()?;
    if rows.is_empty() {
        println!("share {id}: no auth state on disk");
        return Ok(());
    }
    let timeout = client.share_idle_timeout(&id).await?;
    let me = me.and_then(|h| auth::MemberId::from_hex(&h).ok());
    let clock = client
        .share_clock(&id)
        .await
        .ok()
        .and_then(|w| skew::Estimate::from_wire(&w).ok());
    print_members((timeout > 0).then_some(timeout), clock, &rows, me);
    Ok(())
}

/// The share-members table: the idle timeout, this node's clock if the
/// other members' clocks say it is off (or, with a timeout, if it can't
/// be checked), then each member's key, role and last-seen time.
fn print_members(
    idle_timeout: Option<u64>,
    clock: Option<skew::Estimate>,
    rows: &[idle::MemberActivity],
    me: Option<auth::MemberId>,
) {
    match idle_timeout {
        Some(t) => println!(
            "Idle timeout: {} (members not seen for longer are removed; Owners never are)",
            settings::format_duration(t)
        ),
        None => println!("Idle timeout: off"),
    }
    match clock {
        Some(skew::Estimate::Skewed { offset, peers }) => println!(
            "Clock: {} the other members' by {peers} of their clocks (offset {offset}s, \
             tolerance {} minutes); idle members are not removed until it is fixed",
            skew::describe_offset(offset),
            skew::CLOCK_TOLERANCE_SECS / 60
        ),
        Some(skew::Estimate::TooFew { peers, need }) if idle_timeout.is_some() => println!(
            "Clock: not checked ({peers} of the {need} members needed online); \
             idle members are not removed until it is"
        ),
        _ => {}
    }
    let now = skew::wall_now();
    println!("{:<66} {:<8} {:<10}", "PEER_PUBKEY", "ROLE", "LAST_SEEN");
    for r in rows {
        let (seen, marker) = if Some(r.member) == me {
            ("now".to_string(), "(self)")
        } else {
            (lastseen::describe_ago(r.last_seen, now), "")
        };
        // AuthRole's Display ignores the width; pad a String instead.
        let role = r.role.to_string();
        println!(
            "{:<66} {:<8} {:<10} {marker}",
            r.member.to_hex(),
            role,
            seen
        );
    }
}

async fn cmd_share_revoke(id: String, peer_pubkey_hex: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let new_epoch = client.share_revoke(&id, &peer_pubkey_hex).await?;
    println!("Revoked {peer_pubkey_hex} from share {id}");
    println!("Rotated keyring to epoch {new_epoch}.");
    println!("Distribution queued for remaining members; the daemon will broadcast on the next announce tick.");
    Ok(())
}

async fn cmd_whoami() -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let pubkey = client.whoami().await?;
    println!("{pubkey}");
    Ok(())
}

async fn cmd_share_invite(
    id: String,
    invitee_pubkey_hex: String,
    role: ShareRole,
    auth_role: auth::AuthRole,
) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let role_str = role_to_str(role);
    let auth_role_str = match auth_role {
        auth::AuthRole::Owner => "owner",
        auth::AuthRole::Writer => "writer",
        auth::AuthRole::Reader => "reader",
    };
    let ticket = client
        .share_invite(&id, &invitee_pubkey_hex, role_str, auth_role_str)
        .await?;
    eprintln!("# Send this string to the joining peer over a secure channel");
    eprintln!("# (Signal, encrypted email, etc.). Anyone who has it can read");
    eprintln!("# the share's content under the current keyring.");
    eprintln!();
    println!("{ticket}");
    Ok(())
}

async fn cmd_share_join(ticket_str: String, path: PathBuf, name: Option<String>) -> Result<()> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    let idle = ticket::Ticket::decode(&ticket_str)
        .ok()
        .and_then(|t| t.settings)
        .and_then(|s| s.idle_timeout_secs);
    let client = client::DaemonClient::connect().await?;
    let share_id = client
        .share_join(&ticket_str, &path, name.as_deref())
        .await?;
    println!("Joined share {share_id} at {}", path.display());
    print_join_settings(idle);
    Ok(())
}

/// What a joiner agrees to: the share's idle timeout.
fn print_join_settings(idle: Option<u64>) {
    match idle {
        Some(t) => println!(
            "Idle timeout: {}. If this node isn't seen by the other members for longer, \
             an Owner removes it from the share.",
            settings::format_duration(t)
        ),
        None => println!("Idle timeout: off"),
    }
}

async fn cmd_share_leave(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    client.share_leave(&id).await?;
    println!("Left share {id}; its files stay in the share folder.");
    println!(
        "The daemon sends the leave until a member confirms it (across restarts), then \
         forgets the share. Until then share-list shows it as leaving."
    );
    Ok(())
}

const STILL_LISTED: &str = "warning: this node left the share but no member has confirmed it yet; \
     the other members still list you as a member until an Owner revokes you";

async fn cmd_share_remove(id: String) -> Result<()> {
    let client = client::DaemonClient::connect().await?;
    let leaving = client
        .share_list()
        .await?
        .iter()
        .any(|(i, _, _, role, _)| *i == id && role == LEAVING);
    client.share_remove(&id).await?;
    println!("Removed share {id}");
    if leaving {
        eprintln!("{STILL_LISTED}");
    }
    Ok(())
}

// ── Direct on-disk paths (when --data-dir is provided) ───────────────────────
//
// These mirror the Phase 2-6 behaviour: edit on-disk state, log a "daemon
// must restart" warning where applicable. Used by container test rigs and
// by anyone running without a session bus.

fn cmd_share_add_direct(
    data_dir: PathBuf,
    name: String,
    path: PathBuf,
    role: ShareRole,
    idle: Option<u64>,
) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if matches!(role, ShareRole::Seed) && !path.exists() {
        return Err(anyhow!("seed path does not exist: {path:?}"));
    }
    let config = ShareConfig::create(name, path, role)?;
    let configs = share::load_all(&data_dir)?;
    if configs.iter().any(|c| c.id == config.id) {
        return Err(anyhow!("share {} is already configured", config.id));
    }
    sharename::refuse_taken(
        &config.name,
        &sharename::of_configs(&configs),
        sharename::ADD_ANOTHER,
    )
    .map_err(|e| anyhow!(e))?;

    // Auth log first, share.json last: the daemon only starts shares that
    // have both.
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&config.id);
    let mut auth_state = auth::AuthState::empty_for(group_id);
    auth_state.create_group(&identity, group_id)?;
    auth::save(&data_dir, &config.id, &auth_state)?;
    if idle.is_some() {
        let s = settings::set_idle_timeout(&auth_state, group_id, &identity, None, idle)?;
        settings::save(&data_dir, &config.id, &s)?;
    }
    config.save(&data_dir)?;

    println!("Added share {} ({})", config.id, config.name);
    println!(
        "Auth group bootstrapped with {} as owner",
        identity.verifying_key().to_hex()
    );
    if let Some(secs) = idle {
        println!("Idle timeout: {}", settings::format_duration(secs));
    }
    Ok(())
}

fn cmd_share_set_direct(data_dir: PathBuf, id: String, idle: Option<u64>) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let configs = share::load_all(&data_dir)?;
    let cfg = configs
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| anyhow!("share {id} not found"))?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let auth_state = daemon::load_share_auth(&data_dir, cfg)?;
    let held = settings::load(&data_dir, &id)?;
    let s = settings::set_idle_timeout(
        &auth_state,
        auth::group_id_for(&id),
        &identity,
        held.as_ref(),
        idle,
    )?;
    settings::save(&data_dir, &id, &s)?;
    println!("Share {id}: idle timeout {}", settings::describe(idle));
    println!("The daemon sends the change to the members when it starts.");
    Ok(())
}

fn cmd_share_prune_direct(
    data_dir: PathBuf,
    id: String,
    limit: u64,
    yes: bool,
    ignore_clock: bool,
) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let configs = share::load_all(&data_dir)?;
    let cfg = configs
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| anyhow!("share {id} not found"))?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&id);
    let mut auth_state = daemon::load_share_auth(&data_dir, cfg)?;
    auth_state.require_owner(group_id, &identity)?;
    let seen = lastseen::LastSeen::load(&data_dir, &id)?;
    let me = auth::MemberId(*identity.verifying_key().as_bytes());
    let rows = idle::activity(auth_state.members(group_id), &seen);
    // No daemon here, so no clock samples: refused unless --ignore-clock.
    prune_clock_gate(&id, None, yes, ignore_clock)?;
    let due = idle::idle_members(&rows, me, limit, skew::wall_now());
    if !confirm_prune(&id, limit, &due, yes)? {
        return Ok(());
    }
    let targets: Vec<auth::MemberId> = due.iter().map(|d| d.member).collect();
    let (epoch, _chunks) = daemon::remove_members(
        &data_dir,
        &id,
        &identity,
        &mut auth_state,
        &targets,
        crypto::load_or_create_keyring(&data_dir, &id)?.current_epoch(),
        crypto::load_epoch_floor(&data_dir, &id),
    )?;
    println!(
        "Removed {} member{} from share {id}; rotated the key to epoch {epoch}.",
        targets.len(),
        if targets.len() == 1 { "" } else { "s" }
    );
    println!(
        "The new key is queued for the remaining members; the daemon sends it when it starts."
    );
    Ok(())
}

fn cmd_share_list_direct(data_dir: PathBuf) -> Result<()> {
    let configs = share::load_all(&data_dir)?;
    let tombstones = tombstone::load_all(&data_dir);
    if configs.is_empty() && tombstones.is_empty() {
        println!("No shares configured at {:?}", data_dir);
        return Ok(());
    }
    let mut rows: Vec<(String, String, String, String)> = configs
        .iter()
        .map(|c| {
            let role = if daemon::share_problem(&data_dir, c).is_some() {
                BROKEN.to_string()
            } else {
                role_to_str(c.role).to_string()
            };
            (
                c.id.clone(),
                role,
                c.name.clone(),
                c.root_path.display().to_string(),
            )
        })
        .collect();
    for (t, _) in tombstones {
        rows.retain(|r| r.0 != t.share.id);
        rows.push((
            t.share.id.clone(),
            LEAVING.to_string(),
            t.share.name.clone(),
            t.share.root_path.display().to_string(),
        ));
    }
    rows.sort();
    print_shares(rows);
    Ok(())
}

fn cmd_share_reset_clocks_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let configs = share::load_all(&data_dir)?;
    if !configs.iter().any(|c| c.id == id) {
        return Err(anyhow!("share {id} not found"));
    }
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&id);
    let auth_state = auth::load(&data_dir, &id)?;
    let held = clockgen::load(&data_dir, &id)?;
    let record = clockgen::next(held.as_ref(), &auth_state, group_id, &identity)?;
    clockgen::save(&data_dir, &id, &record)?;
    println!(
        "Reset the clocks of share {id}: they are now in generation {}",
        record.generation
    );
    println!("The daemon starts the new clock and tells the other members when it starts.");
    Ok(())
}

fn cmd_share_rotate_key_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let configs = share::load_all(&data_dir)?;
    if !configs.iter().any(|c| c.id == id) {
        return Err(anyhow!("share {id} not found"));
    }
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&id);
    let auth_state = auth::load(&data_dir, &id)?;
    auth_state.require_owner(group_id, &identity)?;
    let ring = crypto::load_or_create_keyring(&data_dir, &id)?;
    epochs::check_mint(
        ring.current_epoch(),
        epochs::required(
            auth_state.required_epoch(),
            crypto::load_epoch_floor(&data_dir, &id),
        ),
    )?;
    let me = auth::MemberId(*identity.verifying_key().as_bytes());
    let mut others: Vec<auth::MemberId> = auth_state
        .members(group_id)
        .into_iter()
        .map(|(m, _role)| m)
        .filter(|m| *m != me)
        .collect();
    others.sort_by_key(|m| m.0);
    let (new_epoch, _chunks) =
        rotation::mint_and_queue(&data_dir, &id, &identity, group_id, &others)?;
    println!("Rotated share {id}: new epoch is {new_epoch}");
    println!(
        "The new key is queued for {} other member{}; the daemon sends it when it starts.",
        others.len(),
        if others.len() == 1 { "" } else { "s" },
    );
    Ok(())
}

fn cmd_share_peers_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let configs = share::load_all(&data_dir)?;
    if !configs.iter().any(|c| c.id == id) {
        return Err(anyhow!("share {id} not found"));
    }
    let me = identity::load_or_create(&data_dir::identity_path(&data_dir))
        .map(|k| k.verifying_key().to_hex())
        .ok();
    let state = share_state::load(&data_dir, &id)?;
    let Some(state) = state else {
        println!("share {id}: no peer activity recorded yet");
        return Ok(());
    };
    let mut peers: Vec<(&String, &u64)> = state
        .clock
        .0
        .iter()
        .filter(|(k, _)| k.as_str() != clock::GENERATION_KEY)
        .collect();
    peers.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    println!("{:<66} {:>9} ", "PEER_ID", "VERSIONS");
    for (peer, ctr) in peers {
        let marker = if me.as_deref() == Some(peer) {
            "(self)"
        } else {
            ""
        };
        println!("{:<66} {:>9} {}", peer, ctr, marker);
    }
    Ok(())
}

fn cmd_share_members_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let configs = share::load_all(&data_dir)?;
    if !configs.iter().any(|c| c.id == id) {
        return Err(anyhow!("share {id} not found"));
    }
    let auth_state = auth::load(&data_dir, &id)?;
    if auth_state.is_empty() {
        println!("share {id}: no auth state on disk");
        return Ok(());
    }
    let group_id = auth::group_id_for(&id);
    let me = identity::load_or_create(&data_dir::identity_path(&data_dir))
        .map(|k| auth::MemberId(*k.verifying_key().as_bytes()))
        .ok();
    let seen = lastseen::LastSeen::load(&data_dir, &id).unwrap_or_default();
    let rows = idle::activity(auth_state.members(group_id), &seen);
    let timeout = settings::load(&data_dir, &id)?.and_then(|s| s.idle_timeout_secs);
    print_members(timeout, None, &rows, me);
    Ok(())
}

fn cmd_share_revoke_direct(data_dir: PathBuf, id: String, peer_pubkey_hex: String) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    let configs = share::load_all(&data_dir)?;
    if !configs.iter().any(|c| c.id == id) {
        return Err(anyhow!("share {id} not found"));
    }
    let target = auth::MemberId::from_hex(&peer_pubkey_hex).context("parsing peer public key")?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&id);
    let mut auth_state = auth::load(&data_dir, &id)?;
    if auth_state.is_empty() {
        return Err(anyhow!("share {id} has no auth state on disk"));
    }
    auth_state.require_owner(group_id, &identity)?;
    if target == auth::MemberId(*identity.verifying_key().as_bytes()) {
        return Err(anyhow!("to remove this node from a share, use leave"));
    }
    if !auth_state.is_member(group_id, target) {
        return Err(anyhow!(
            "{} is not a current member of share {id}",
            peer_pubkey_hex
        ));
    }
    // The key minted below must satisfy the required epoch after this
    // removal (see the daemon's handle_revoke).
    epochs::check_mint(
        crypto::load_or_create_keyring(&data_dir, &id)?.current_epoch(),
        epochs::required(
            auth_state.required_epoch() + 1,
            crypto::load_epoch_floor(&data_dir, &id),
        ),
    )?;
    auth_state.remove_member(&identity, group_id, target)?;
    auth::save(&data_dir, &id, &auth_state)?;

    let mut remaining: Vec<auth::MemberId> = auth_state
        .members(group_id)
        .into_iter()
        .map(|(m, _role)| m)
        .filter(|m| *m != target)
        .collect();
    remaining.sort_by_key(|m| m.0);

    let (new_epoch, _chunks) =
        rotation::mint_and_queue(&data_dir, &id, &identity, group_id, &remaining)?;

    println!("Revoked {} from share {id}", peer_pubkey_hex);
    println!("Rotated keyring to epoch {new_epoch}.");
    println!(
        "Distribution queued for {} remaining member{}.",
        remaining.len(),
        if remaining.len() == 1 { "" } else { "s" },
    );
    println!("(running daemon will not see this change until restart)");
    Ok(())
}

fn cmd_whoami_direct(data_dir: PathBuf) -> Result<()> {
    std::fs::create_dir_all(&data_dir)?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    println!("{}", identity.verifying_key().to_hex());
    Ok(())
}

fn cmd_share_invite_direct(
    data_dir: PathBuf,
    id: String,
    invitee_pubkey_hex: String,
    role: ShareRole,
    auth_role: auth::AuthRole,
) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    role.ensure_encrypted()?;
    let configs = share::load_all(&data_dir)?;
    let cfg = configs
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| anyhow!("share {id} not found"))?;
    let invitee =
        auth::MemberId::from_hex(&invitee_pubkey_hex).context("parsing invitee public key")?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let group_id = auth::group_id_for(&id);

    let mut auth_state = auth::load(&data_dir, &id)?;
    if auth_state.is_empty() {
        return Err(anyhow!(
            "share {id} has no auth state on disk; can only invite from the creator's machine"
        ));
    }
    auth_state.require_owner(group_id, &identity)?;
    let ring = crypto::load_or_create_keyring(&data_dir, &id)?;
    epochs::check_invite(
        ring.current_epoch(),
        epochs::required(
            auth_state.required_epoch(),
            crypto::load_epoch_floor(&data_dir, &id),
        ),
    )?;
    if auth_state.is_member(group_id, invitee) {
        return Err(anyhow!(
            "{} is already a member of share {id}",
            invitee_pubkey_hex
        ));
    }
    auth_state.add_member(&identity, group_id, invitee, auth_role)?;
    auth::save(&data_dir, &id, &auth_state)?;
    // As in the daemon: a record whose author is no longer an Owner is
    // signed again, or the joiner would refuse it.
    let mut share_settings = settings::load(&data_dir, &id)?;
    if let Some(again) =
        settings::resign_if_stale(share_settings.as_ref(), &auth_state, group_id, &identity)
    {
        settings::save(&data_dir, &id, &again)?;
        share_settings = Some(again);
    }

    let ticket = ticket::Ticket {
        version: ticket::TICKET_VERSION,
        share_id: cfg.id.clone(),
        name: cfg.name.clone(),
        topic: cfg.topic.clone(),
        keys: ring.export_keys(),
        auth_log: auth_state.ops().to_vec(),
        invitee_pubkey: invitee.0,
        role,
        inviter_addr: bootstrap::load_own_addr(&data_dir),
        settings: share_settings,
    };
    let encoded = ticket.encode()?;
    eprintln!("# Send this string to the joining peer over a secure channel");
    eprintln!("# (Signal, encrypted email, etc.). Anyone who has it can read");
    eprintln!("# the share's content under the current keyring.");
    eprintln!();
    println!("{encoded}");
    Ok(())
}

fn cmd_share_join_direct(
    data_dir: PathBuf,
    ticket_str: String,
    path: PathBuf,
    name: Option<String>,
) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    // Everything in the ticket is checked before anything is written.
    let ticket = ticket::Ticket::decode(&ticket_str)?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let auth_state =
        ticket.verified_auth_state(auth::MemberId(*identity.verifying_key().as_bytes()))?;
    let configs = share::load_all(&data_dir)?;
    if configs.iter().any(|c| c.id == ticket.share_id) {
        return Err(anyhow!(
            "share {} is already configured locally; remove it first if you want to re-join",
            ticket.share_id
        ));
    }
    let name = name.unwrap_or_else(|| ticket.name.clone());
    sharename::refuse_taken(
        &name,
        &sharename::of_configs(&configs),
        sharename::JOIN_ANOTHER,
    )
    .map_err(|e| anyhow!(e))?;

    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    std::fs::create_dir_all(&path)?;
    let mut cfg = ticket::install_join(&data_dir, &ticket, &auth_state, path)?;
    if cfg.name != name {
        // The name is this machine's label for the share; nothing else
        // in what the ticket installed depends on it.
        cfg.name = name;
        cfg.save(&data_dir)?;
    }

    println!(
        "Joined share {} ({}) at {}",
        cfg.id,
        cfg.name,
        cfg.root_path.display()
    );
    print_join_settings(ticket.settings.as_ref().and_then(|s| s.idle_timeout_secs));
    Ok(())
}

fn cmd_share_leave_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    if tombstone::exists(&data_dir, &id) {
        println!("Already leaving share {id}.");
        return Ok(());
    }
    let configs = share::load_all(&data_dir)?;
    let cfg = configs
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| anyhow!("share {id} not found"))?;
    let identity = identity::load_or_create(&data_dir::identity_path(&data_dir))?;
    let mut auth_state = daemon::load_share_auth(&data_dir, cfg)?;
    daemon::leave_share(&data_dir, cfg, &identity, &mut auth_state)
        .with_context(|| format!("leaving share {id}"))?;
    println!(
        "Left share {id}; its files stay in {}.",
        cfg.root_path.display()
    );
    println!(
        "The daemon sends the leave when it next starts, until a member confirms it \
         (across restarts), then forgets the share. Until then share-list shows it as leaving."
    );
    Ok(())
}

fn cmd_share_remove_direct(data_dir: PathBuf, id: String) -> Result<()> {
    let _lock = lock_for_direct_write(&data_dir)?;
    if tombstone::exists(&data_dir, &id) {
        tombstone::remove(&data_dir, &id)?;
        println!("Removed share {id}");
        eprintln!("{STILL_LISTED}");
        return Ok(());
    }
    let configs = share::load_all(&data_dir)?;
    let root = configs
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.root_path.clone());

    share::remove(&data_dir, &id)?;
    if let Some(root) = root {
        let shadow_parent = root.join(".peerdup");
        if shadow_parent.exists() {
            if let Err(e) = std::fs::remove_dir_all(&shadow_parent) {
                eprintln!("warning: could not remove {}: {e}", shadow_parent.display());
            }
        }
    }
    println!("Removed share {id}");
    println!("(running daemon will not see this change until restart)");
    Ok(())
}

fn role_to_str(role: ShareRole) -> &'static str {
    match role {
        ShareRole::Seed => "seed",
        ShareRole::Leech => "leech",
        ShareRole::Sync => "sync",
    }
}

/// At most `max` characters (not bytes: a name may be any UTF-8).
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
mod cli_tests {
    use super::Cli;
    use clap::{CommandFactory, Parser};

    /// share-prune with a skewed clock needs --yes and --ignore-clock.
    #[test]
    fn prune_refuses_a_skewed_clock_without_both_flags() {
        use super::{prune_clock_gate, skew::Estimate};
        let skewed = Some(Estimate::Skewed {
            offset: -3 * 3600,
            peers: 2,
        });
        for (yes, ignore) in [(false, false), (true, false), (false, true)] {
            let err = prune_clock_gate("s", skewed, yes, ignore)
                .unwrap_err()
                .to_string();
            assert!(err.contains("3h 0m ahead of"), "{err}");
            assert!(err.contains("--ignore-clock"), "{err}");
        }
        assert!(prune_clock_gate("s", skewed, true, true).unwrap());
        let within = Some(Estimate::Within {
            offset: 5,
            peers: 2,
        });
        assert!(!prune_clock_gate("s", within, false, false).unwrap());
        // A clock that can't be checked is refused the same way.
        let unchecked = Some(Estimate::TooFew { peers: 0, need: 1 });
        for clock in [unchecked, None] {
            for (yes, ignore) in [(false, false), (true, false), (false, true)] {
                let err = prune_clock_gate("s", clock, yes, ignore)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("can't be checked"), "{err}");
                assert!(err.contains("It reads "), "{err}");
                assert!(err.contains("--ignore-clock"), "{err}");
            }
            assert!(prune_clock_gate("s", clock, true, true).unwrap());
        }
        let err = prune_clock_gate("s", None, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no daemon"), "{err}");
        let err = prune_clock_gate("s", unchecked, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("0 of the 1"), "{err}");
        let cli = Cli::try_parse_from([
            "rust-peerdup",
            "share-prune",
            "abc",
            "--idle",
            "30d",
            "--yes",
            "--ignore-clock",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            super::Cmd::SharePrune {
                yes: true,
                ignore_clock: true,
                ..
            }
        ));
    }

    /// The RPM's man page is made by help2man, which Fedora builds without
    /// locale support: non-ASCII in --help comes out as a page that is not
    /// valid UTF-8 (rpmlint file-not-utf8). Keep every help string ASCII.
    #[test]
    fn help_text_is_ascii() {
        let mut cmd = Cli::command();
        cmd.build();
        let mut texts = vec![cmd.render_long_help().to_string()];
        for sub in cmd.get_subcommands_mut() {
            texts.push(sub.render_long_help().to_string());
        }
        for text in texts {
            if let Some(c) = text.chars().find(|c| !c.is_ascii()) {
                panic!("non-ASCII {c:?} in help text:\n{text}");
            }
        }
    }

    /// Each short name and its `share-` name are one command, and only
    /// the short one is in `--help`.
    #[test]
    fn short_names_and_share_names_are_the_same_commands() {
        let cases: [(&str, &[&str]); 6] = [
            ("add", &["demo", "/tmp/demo"]),
            ("invite", &["demo", "abcd"]),
            ("join", &["/tmp/demo"]),
            ("pause", &["demo"]),
            ("resume", &["demo"]),
            ("leave", &["demo"]),
        ];
        let listed: Vec<String> = Cli::command()
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(|c| c.get_name().to_string())
            .collect();
        for (short, args) in cases {
            let long = format!("share-{short}");
            let parse = |name: &str| {
                let mut all = vec!["rust-peerdup", name];
                all.extend_from_slice(args);
                let cli = Cli::try_parse_from(all).unwrap_or_else(|e| panic!("{name}: {e}"));
                std::mem::discriminant(&cli.cmd)
            };
            assert_eq!(parse(short), parse(&long), "{short} and {long} differ");
            assert!(
                listed.iter().any(|n| n == short),
                "{short} is not in --help"
            );
            assert!(!listed.contains(&long), "{long} is in --help");
        }
    }

    /// The quick start's spellings, and the older ones they replace.
    #[test]
    fn share_add_and_share_join_take_their_arguments_in_place() {
        use super::{add_args, join_args, Cmd};
        use std::path::PathBuf;
        let add = |args: &[&str]| {
            let mut all = vec!["rust-peerdup", "share-add"];
            all.extend_from_slice(args);
            match Cli::try_parse_from(all)?.cmd {
                Cmd::ShareAdd {
                    name_arg,
                    path_arg,
                    name,
                    path,
                    role,
                    ..
                } => {
                    assert_eq!(role, super::ShareRole::Sync);
                    add_args(name_arg, path_arg, name, path).map_err(|e| {
                        clap::Error::raw(clap::error::ErrorKind::MissingRequiredArgument, e)
                    })
                }
                _ => unreachable!(),
            }
        };
        let want = ("photos".to_string(), PathBuf::from("/srv/photos"));
        assert_eq!(add(&["photos", "/srv/photos"]).unwrap(), want);
        assert_eq!(
            add(&["--name", "photos", "--path", "/srv/photos"]).unwrap(),
            want
        );
        assert_eq!(
            add(&["--topic", "photos", "--path", "/srv/photos"]).unwrap(),
            want
        );
        assert_eq!(
            add(&[
                "photos",
                "/srv/photos",
                "--role",
                "sync",
                "--idle-timeout",
                "30d"
            ])
            .unwrap(),
            want
        );
        // Half of one, a mix of the two, or nothing.
        let bad: [&[&str]; 5] = [
            &["photos"],
            &["photos", "--path", "/srv/photos"],
            &["photos", "/srv/photos", "--name", "other"],
            &["--name", "photos"],
            &[],
        ];
        for args in bad {
            assert!(add(args).is_err(), "{args:?}");
        }

        let join = |args: &[&str]| {
            let mut all = vec!["rust-peerdup", "share-join"];
            all.extend_from_slice(args);
            match Cli::try_parse_from(all).unwrap().cmd {
                Cmd::ShareJoin { first, path, .. } => join_args(first, path),
                _ => unreachable!(),
            }
        };
        // The ticket comes from standard input ("-") unless it is given.
        let folder = PathBuf::from("/srv/photos");
        assert_eq!(
            join(&["/srv/photos"]).unwrap(),
            ("-".to_string(), folder.clone())
        );
        assert_eq!(
            join(&["-", "--path", "/srv/photos"]).unwrap(),
            ("-".to_string(), folder.clone())
        );
        assert_eq!(
            join(&["a-ticket", "--path", "/srv/photos", "--name", "mine"]).unwrap(),
            ("a-ticket".to_string(), folder)
        );
        let err = join(&["-"]).unwrap_err().to_string();
        assert!(err.contains("needs the folder"), "{err}");
    }

    #[test]
    fn how_long_ago_is_said_in_the_unit_a_person_would_use() {
        use super::format_ago;
        let now = 1_800_000_000;
        assert_eq!(format_ago(now, 0), "never");
        assert_eq!(format_ago(now, now), "just now");
        assert_eq!(format_ago(now, now - 59), "just now");
        assert_eq!(format_ago(now, now - 60), "1m ago");
        assert_eq!(format_ago(now, now - 3599), "59m ago");
        assert_eq!(format_ago(now, now - 3600), "1h ago");
        assert_eq!(format_ago(now, now - 86_399), "23h ago");
        assert_eq!(format_ago(now, now - 86_400), "1d ago");
        assert_eq!(format_ago(now, now - 30 * 86_400), "30d ago");
        // A version stamped by a clock ahead of ours isn't in the future.
        assert_eq!(format_ago(now, now + 500), "just now");
    }

    #[test]
    fn truncate_counts_characters_not_bytes() {
        assert_eq!(super::truncate("photos", 20), "photos");
        // Byte 19 is inside a two-byte character; slicing there panicked.
        let name = "a".repeat(18) + "\u{e9}\u{e9}\u{e9}";
        assert_eq!(
            super::truncate(&name, 20),
            "a".repeat(18) + "\u{e9}\u{2026}"
        );
        let long = "\u{e9}".repeat(30);
        assert_eq!(super::truncate(&long, 20).chars().count(), 20);
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
