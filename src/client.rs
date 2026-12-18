// SPDX-License-Identifier: MIT
//! Phase 7 CLI-side D-Bus client.
//!
//! Each CLI subcommand opens a session-bus `DaemonClient` and forwards
//! arguments to the running daemon's `io.github.theronconrey.Peerdup1` interface.
//! Pretty-printing stays in `main.rs`; this module is just method-call
//! plumbing and friendly error mapping for "daemon not registered" cases.
//!
//! The daemon is auto-started on first call by `dbus-broker` if the
//! activation `.service` file is installed under
//! `~/.local/share/dbus-1/services/`. Without that file, every method
//! call fails with `org.freedesktop.DBus.Error.ServiceUnknown` and we
//! map it back to a clear "run install.sh" message.

use crate::ipc::{BUS_NAME, OBJECT_PATH};
use anyhow::{anyhow, Context, Result};
use std::path::Path;

/// Thin handle over a `zbus::Proxy` for `io.github.theronconrey.Peerdup1`. Each method
/// awaits the proxy call and returns `anyhow::Result<T>` so the CLI can
/// keep using `?` and `with_context`.
pub struct DaemonClient {
    proxy: zbus::Proxy<'static>,
}

impl DaemonClient {
    /// Open a session-bus connection and build the proxy. Returns a
    /// human-readable error if no session bus is reachable.
    pub async fn connect() -> Result<Self> {
        let conn = zbus::Connection::session().await.map_err(|e| {
            // The most common failure here is "no DBUS_SESSION_BUS_ADDRESS
            // and no $XDG_RUNTIME_DIR/bus" — log the underlying detail
            // unchanged and add an actionable hint.
            anyhow!(
                "no D-Bus session bus available ({e}). Are you running outside a \
                 desktop session? On a server, wrap commands in `dbus-run-session` \
                 or run the daemon with `rust-peerdup serve --no-dbus`."
            )
        })?;
        let proxy = zbus::Proxy::new(&conn, BUS_NAME, OBJECT_PATH, BUS_NAME)
            .await
            .context("creating Daemon1 proxy")?;
        Ok(Self { proxy })
    }

    /// The daemon's interface as the introspection file that ships with
    /// it (`interface_file`): what `rust-peerdup dbus-interface` prints.
    pub async fn interface_file(&self) -> Result<String> {
        let xml = self
            .proxy
            .introspect()
            .await
            .map_err(|e| map_call_err(zbus::Error::from(e)))?;
        interface_file(&xml, crate::ipc::BUS_NAME).ok_or_else(|| {
            anyhow::anyhow!(
                "the daemon's introspection data has no interface {}",
                crate::ipc::BUS_NAME
            )
        })
    }

    pub async fn whoami(&self) -> Result<String> {
        self.call_no_args("Whoami").await
    }

    pub async fn share_list(&self) -> Result<Vec<(String, String, String, String, String)>> {
        self.call_no_args("ShareList").await
    }

    /// The daemon's signals from now on. Ask for this before reading
    /// `status`, so that nothing between the two is missed.
    pub async fn signals(&self) -> Result<zbus::proxy::SignalStream<'static>> {
        self.proxy.receive_all_signals().await.map_err(map_call_err)
    }

    pub async fn status(&self) -> Result<Vec<crate::daemon::StatusRow>> {
        self.call_no_args("Status").await
    }

    pub async fn share_add(&self, name: &str, path: &Path, role: &str) -> Result<String> {
        let path_str = path.to_string_lossy().into_owned();
        self.proxy
            .call("ShareAdd", &(name, path_str.as_str(), role))
            .await
            .map_err(map_call_err)
    }

    /// With a `name`, the share is called that on this machine and not
    /// what the ticket says (`ShareJoinAs`).
    pub async fn share_join(
        &self,
        ticket: &str,
        path: &Path,
        name: Option<&str>,
    ) -> Result<String> {
        let path_str = path.to_string_lossy().into_owned();
        match name {
            None => self
                .proxy
                .call("ShareJoin", &(ticket, path_str.as_str()))
                .await
                .map_err(map_call_err),
            Some(name) => self
                .proxy
                .call("ShareJoinAs", &(ticket, path_str.as_str(), name))
                .await
                .map_err(map_call_err),
        }
    }

    pub async fn share_invite(
        &self,
        id: &str,
        invitee_pubkey: &str,
        role: &str,
        auth_role: &str,
    ) -> Result<String> {
        self.proxy
            .call("ShareInvite", &(id, invitee_pubkey, role, auth_role))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_revoke(&self, id: &str, peer_pubkey: &str) -> Result<u64> {
        self.proxy
            .call("ShareRevoke", &(id, peer_pubkey))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_peers(&self, id: &str) -> Result<Vec<(String, u64)>> {
        self.proxy
            .call("SharePeers", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_set_paused(&self, id: &str, paused: bool) -> Result<()> {
        let method = if paused { "SharePause" } else { "ShareResume" };
        self.proxy.call(method, &(id,)).await.map_err(map_call_err)
    }

    pub async fn share_rotate_key(&self, id: &str) -> Result<u64> {
        self.proxy
            .call("ShareRotateKey", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_reset_clocks(&self, id: &str) -> Result<u64> {
        self.proxy
            .call("ShareResetClocks", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_set(&self, id: &str, idle_timeout_secs: u64) -> Result<()> {
        self.proxy
            .call("ShareSet", &(id, idle_timeout_secs))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_idle_timeout(&self, id: &str) -> Result<u64> {
        self.proxy
            .call("ShareIdleTimeout", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_activity(&self, id: &str) -> Result<Vec<crate::idle::WireRow>> {
        self.proxy
            .call("ShareActivity", &(id,))
            .await
            .map_err(map_call_err)
    }

    /// `ignore_clock`: go ahead even if this node's clock looks wrong.
    pub async fn share_prune(
        &self,
        id: &str,
        idle_secs: u64,
        members: Vec<String>,
        ignore_clock: bool,
    ) -> Result<u64> {
        let method = if ignore_clock {
            "SharePruneIgnoringClock"
        } else {
            "SharePrune"
        };
        self.proxy
            .call(method, &(id, idle_secs, members))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_clock(&self, id: &str) -> Result<crate::skew::WireEstimate> {
        self.proxy
            .call("ShareClock", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_leave(&self, id: &str) -> Result<()> {
        self.proxy
            .call("ShareLeave", &(id,))
            .await
            .map_err(map_call_err)
    }

    pub async fn share_remove(&self, id: &str) -> Result<()> {
        self.proxy
            .call("ShareRemove", &(id,))
            .await
            .map_err(map_call_err)
    }

    async fn call_no_args<R>(&self, method: &'static str) -> Result<R>
    where
        R: zbus::zvariant::Type + for<'de> serde::Deserialize<'de> + std::fmt::Debug,
    {
        self.proxy.call(method, &()).await.map_err(map_call_err)
    }
}

/// What every introspection file starts with.
const INTERFACE_FILE_HEAD: &str = "<!-- SPDX-License-Identifier: MIT -->
<!-- The daemon's D-Bus interface. Made with `rust-peerdup dbus-interface`;
     don't edit it by hand: tests/e2e-isolation.sh compares it with what a
     running daemon answers. -->
<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"
 \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">
<node>
";

/// The introspection file for the interface `name`, cut out of what an
/// object answers to `Introspect` (which lists the standard interfaces
/// too): the head, the one interface indented by two spaces, `</node>`.
/// `None` if the interface isn't there.
pub fn interface_file(introspection: &str, name: &str) -> Option<String> {
    let open = format!("<interface name=\"{name}\">");
    let mut lines = introspection.lines().skip_while(|l| l.trim() != open);
    let first = lines.next()?;
    let indent = first.len() - first.trim_start().len();
    let mut out = String::from(INTERFACE_FILE_HEAD);
    for line in std::iter::once(first).chain(lines) {
        // Lines are indented at least as far as the opening tag; anything
        // that isn't (a comment's text, say) keeps what it has.
        let cut = indent.min(line.len() - line.trim_start().len());
        if line.trim().is_empty() {
            out.push('\n');
        } else {
            out.push_str("  ");
            out.push_str(&line[cut..]);
            out.push('\n');
        }
        if line.trim() == "</interface>" {
            out.push_str("</node>\n");
            return Some(out);
        }
    }
    None
}

/// One of the daemon's signals, as `watch` shows it. `share` is the
/// share's name, or its id if it has none.
#[derive(Debug, PartialEq, Eq)]
pub enum Signal {
    State {
        share: String,
        state: String,
    },
    Member {
        share: String,
        member: String,
        joined: bool,
    },
    Conflict {
        share: String,
        path: String,
    },
}

fn share_label(id: String, name: String) -> String {
    if name.is_empty() {
        id
    } else {
        name
    }
}

/// The signal in `msg`, if it is one of ours and reads as it should. A
/// signal this build doesn't know (a newer daemon's) is skipped.
pub fn signal_of(msg: &zbus::Message) -> Option<Signal> {
    let header = msg.header();
    let body = msg.body();
    match header.member()?.as_str() {
        "ShareStateChanged" => {
            let (id, name, state): (String, String, String) = body.deserialize().ok()?;
            Some(Signal::State {
                share: share_label(id, name),
                state,
            })
        }
        "MemberChanged" => {
            let (id, name, member, joined): (String, String, String, bool) =
                body.deserialize().ok()?;
            Some(Signal::Member {
                share: share_label(id, name),
                member,
                joined,
            })
        }
        "Conflict" => {
            let (id, name, path): (String, String, String) = body.deserialize().ok()?;
            Some(Signal::Conflict {
                share: share_label(id, name),
                path,
            })
        }
        _ => None,
    }
}

/// What `watch` prints for a signal, after the time.
pub fn watch_line(signal: &Signal) -> String {
    match signal {
        Signal::State { share, state } => format!("{share}: {state}"),
        Signal::Member {
            share,
            member,
            joined,
        } => {
            // The start of the key is how `share-members` rows are told
            // apart at a glance; the whole key is there.
            let short: String = member.chars().take(8).collect();
            if *joined {
                format!("{share}: {short} joined")
            } else {
                format!("{share}: {short} was removed")
            }
        }
        Signal::Conflict { share, path } => format!("{share}: conflict copy: {path}"),
    }
}

/// Map zbus call errors to actionable CLI messages. `ServiceUnknown` is
/// the load-bearing case: it signals the activation `.service` file isn't
/// installed (or has a typo), so the bus cannot start the daemon.
fn map_call_err(e: zbus::Error) -> anyhow::Error {
    if let zbus::Error::FDO(boxed) = &e {
        if let zbus::fdo::Error::ServiceUnknown(_) = boxed.as_ref() {
            return anyhow!(
                "rust-peerdup daemon is not registered with the session bus. \
                 Run ./install.sh to set up D-Bus activation, or start the \
                 daemon manually with `rust-peerdup serve --bt-port 41000`."
            );
        }
        if let zbus::fdo::Error::SpawnFailed(msg) = boxed.as_ref() {
            return anyhow!(
                "session bus tried to activate rust-peerdup but the unit \
                 failed: {msg}. Check `journalctl --user -u rust-peerdup -n 50`."
            );
        }
    }
    anyhow::Error::new(e).context("D-Bus call failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_file_is_our_interface_and_nothing_else() {
        let answered = "<!DOCTYPE node PUBLIC \"x\" \"y\">
<node>
    <interface name=\"org.freedesktop.DBus.Peer\">
        <method name=\"Ping\">
        </method>
    </interface>
    <interface name=\"io.example.Thing1\">
        <!--
         What it says.
         -->
        <method name=\"Say\">
            <arg name=\"what\" type=\"s\" direction=\"in\"/>
        </method>

        <signal name=\"Said\">
        </signal>
    </interface>
    <interface name=\"org.freedesktop.DBus.Properties\">
    </interface>
</node>
";
        let file = interface_file(answered, "io.example.Thing1").unwrap();
        assert!(file.starts_with(INTERFACE_FILE_HEAD));
        let body = &file[INTERFACE_FILE_HEAD.len()..];
        assert_eq!(
            body,
            "  <interface name=\"io.example.Thing1\">
      <!--
       What it says.
       -->
      <method name=\"Say\">
          <arg name=\"what\" type=\"s\" direction=\"in\"/>
      </method>

      <signal name=\"Said\">
      </signal>
  </interface>
</node>
"
        );
        assert!(!file.contains("Ping") && !file.contains("Properties"));
        // Made from its own output, it comes out the same: the file can be
        // compared with what a daemon answers.
        assert_eq!(interface_file(&file, "io.example.Thing1").unwrap(), file);
        assert!(interface_file(answered, "io.example.Other1").is_none());
        assert!(interface_file(
            "<node>\n<interface name=\"io.example.Thing1\">\n",
            "io.example.Thing1"
        )
        .is_none());
    }

    #[test]
    fn watch_says_each_signal_in_a_line() {
        let state = Signal::State {
            share: "photos".into(),
            state: "syncing".into(),
        };
        assert_eq!(watch_line(&state), "photos: syncing");
        let key = "ab".repeat(32);
        let joined = Signal::Member {
            share: "photos".into(),
            member: key.clone(),
            joined: true,
        };
        assert_eq!(watch_line(&joined), "photos: abababab joined");
        let gone = Signal::Member {
            share: "photos".into(),
            member: key,
            joined: false,
        };
        assert_eq!(watch_line(&gone), "photos: abababab was removed");
        let conflict = Signal::Conflict {
            share: "photos".into(),
            path: "a/b (conflict from abababab 2026-12-16 101500 UTC).txt".into(),
        };
        assert_eq!(
            watch_line(&conflict),
            "photos: conflict copy: a/b (conflict from abababab 2026-12-16 101500 UTC).txt"
        );
        // A share with no name goes by its id.
        assert_eq!(share_label("aaaa1111".into(), String::new()), "aaaa1111");
        assert_eq!(share_label("aaaa1111".into(), "photos".into()), "photos");
    }
}
