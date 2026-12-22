# rust-peerdup

A folder-sync daemon built on [`p2panda`](https://p2panda.org/) for peer
discovery and gossip, and [`iroh-blobs`](https://github.com/n0-computer/iroh-blobs)
over [iroh](https://iroh.computer/) for content transfer. File contents and
names are encrypted end to end, multi-master, and it runs as a long-lived
daemon managing multiple shares.

## Why a separate Rust implementation

The original [`peerdup`](https://github.com/theronconrey/peerdup) is a
Python project. This repo is a parallel Rust implementation, kept side by
side rather than replacing it, for two reasons:

1. **Putting `p2panda` through its paces.** p2panda is a Rust-native
   ecosystem of crates for decentralised application building. Doing a
   real implementation against it — gossip, encryption, group auth, sync —
   surfaces things a sample app wouldn't. Findings live in
   [`INTEGRATION_NOTES.md`](INTEGRATION_NOTES.md).
2. **Cross-platform packaging flexibility.** The eventual goal includes
   a GNOME Shell extension on Linux and a native app on Windows (and
   probably macOS). Rust makes the Windows and macOS builds dramatically
   more tractable than the Python+libtorrent stack would have, and a
   single codebase that compiles for all three is easier to ship than
   per-platform variants.

This repo makes different design calls (iroh-blobs instead of libtorrent,
p2panda instead of a registry), and it has no registry or relay of its own
to run. What the Python `peerdup` gives a user (shares by name, `status`
and `watch`, a top-bar extension) is the measure for this one, and mostly
isn't here yet: see "Scope" in [`ROADMAP.md`](ROADMAP.md).

A share is for your own machines and people you trust: members are
trusted until they are revoked or leave ([`SECURITY.md`](SECURITY.md)).

## Status

Implementation phases follow [`ROADMAP.md`](ROADMAP.md). At time of
writing:

| Phase | Status |
|---|---|
| 1. Foundation (Hello-World transfer) | ✅ Done |
| 2. Persistent state & daemon | ✅ Done |
| 3. Multi-master sync (watcher, vector clocks, LWW, orphan deletion, conflict copies) | ⚠️ Partial: tested on one host; concurrent edits keep the losing side as a conflict copy |
| 4. Encryption at rest (file-level, KeyRing with epoch tagging, key rotation) | ✅ Contents and names encrypted on the wire |
| 5a. Invite/join via copy-paste tickets | ✅ Done |
| 5b. Peer activity listing (`share peers`) | ✅ Done |
| 5c. `p2panda-auth` group CRDT integration | ✅ Done |
| 5d. Auto key rotation on revocation | ✅ Done; new versions under pre-revocation keys are refused and the current version is re-encrypted |
| 5e. 4-peer revocation e2e test | ✅ Done |
| Members leave on their own (`leave`, an Owner rotates the key) | ✅ Done: `tests/e2e-leave.sh` |
| Idle-member timeout (`--idle-timeout`, `share-set`, `share-prune`) | ⚠️ In review (PR #27): `tests/e2e-idle.sh` |
| Write permission enforced on sync announces (readers, revoked members) | ✅ Done (signed announces) |
| 7. D-Bus IPC surface | ⚠️ Partial: CLI talks to the daemon over `io.github.theronconrey.Peerdup1`, which sends signals and ships its interface file; no stability policy yet |
| 6a. Transport: iroh-blobs over iroh | ✅ Done (spike checks open) |
| 6. Only members can connect (replaces the BitTorrent admission gate) | ✅ Done: a revoked member's open connections are closed, and blobs are served per share |
| 7.5. Sync across networks | ⚠️ In progress: works via relays; conflict copies and random share topics done |

Detailed design notes, including non-obvious gotchas about iroh and
p2panda, live in [`INTEGRATION_NOTES.md`](INTEGRATION_NOTES.md). Read it
before making changes — the "Things that look wrong but aren't" section
in particular saves an hour of unnecessary fixing.

## Install

On Fedora, from the
[theronconrey/peerdup](https://copr.fedorainfracloud.org/coprs/theronconrey/peerdup/)
Copr project (the same place as tamarack):

```bash
sudo dnf copr enable theronconrey/peerdup
sudo dnf install rust-peerdup
```

The package ships the binary, a man page, the `systemd --user` unit and the
D-Bus activation file. Nothing is enabled for you: the first CLI call starts
the daemon over D-Bus, or enable it at login with
`systemctl --user enable --now rust-peerdup`.

No firewall changes are needed. Peers connect out over iroh (QUIC over
UDP), punch through NATs where they can, and fall back to a relay where
they can't. On one LAN they find each other by mDNS; across networks, an
invite carries the inviter's address, so create invites while the
inviter's daemon is running (or has run once).

### Relays

Relayed traffic stays end-to-end encrypted, but a relay sees which nodes
talk to each other and how much. By default the daemon uses n0's public
relays, which are rate-limited and meant for development. To use your own
(for example a self-hosted `iroh-relay`), or none:

```bash
systemctl --user edit rust-peerdup
# [Service]
# ExecStart=
# ExecStart=/usr/bin/rust-peerdup serve --relay-url https://relay.example.org
#   (repeat --relay-url for more; --no-relay for none)
```

### From source (development)

The repo ships a shell installer that builds a release binary, drops it
at `~/.local/bin/rust-peerdup`, and installs a `systemd --user` unit:

```bash
git clone https://github.com/theronconrey/rust-peerdup
cd rust-peerdup
./install.sh
```

Re-run `install.sh` to upgrade in place. `./uninstall.sh` reverses both
the binary and unit (and leaves your data directory alone).

## Two-machine quick start

Once installed on both machines (call them **A** and **B**):

Four commands. On B, print its key, which is how A names B in the invite:

```bash
rust-peerdup whoami
```

On A, make a share from a folder and invite B with that key. The second
command prints a ticket; send it to B over a channel you trust, since it
holds the share's keys:

```bash
rust-peerdup add mydemo ~/Sync/mydemo
rust-peerdup invite mydemo <KEY-FROM-B>
```

On B, say where the share's files should go, then paste the ticket and
press Ctrl-D. The ticket is read from standard input so that it doesn't
show up in your shell history or to other users of the machine:

```bash
rust-peerdup join ~/Sync/mydemo
```

The daemon starts by itself the first time a command needs it. To have it
start with your session, and to follow what it does:

```bash
systemctl --user enable --now rust-peerdup
rust-peerdup watch
```

Edits in either folder reach the other within a second or two. B joins
as a writer; `invite --auth-role reader` invites someone who can
only read, and `--auth-role owner` someone who can invite and remove
others. The older spellings (`share-add`, `share-invite`, `share-join`
and the like, `add --name NAME --path FOLDER`, `join - --path FOLDER`)
still work.

`rust-peerdup status` shows how each share is doing:

```
NAME                 STATE              PEERS    CHANGED    PATH
mydemo               synced             1 of 1   5m ago     /home/you/Sync/mydemo
```

STATE is `synced`, `syncing`, `waiting for a key` (a member was removed
and the key that follows isn't here yet; local changes go out when it
is), `paused`, or `problem:` with the reason. PEERS is how many of the share's
other members are connected to this machine now.

`rust-peerdup pause mydemo` stops a share on this machine: it sends
and fetches no files and serves none to the other members, and shows as
`paused`. It stays paused when the daemon or the machine restarts, until
`rust-peerdup resume mydemo`. Changes to who is in the share, and
new keys, still reach a paused share, so a member removed elsewhere is
removed here too. On resume, what you changed in the folder is shared
and what the others changed is fetched; a file changed on both sides
meanwhile ends up as the newer version plus a conflict copy, as after any
time apart.

`rust-peerdup watch` starts with the same states and then prints a line,
with the time, whenever something changes:

```
10:15:02 mydemo: synced
10:17:40 mydemo: syncing
10:17:41 mydemo: synced
10:20:13 mydemo: 3f9a01bc joined
10:31:55 mydemo: conflict copy: notes (conflict from 3f9a01bc 2026-12-16 103154 UTC).txt
```

A member is shown by the start of its key (`share-members` has the whole
key). The same events are the D-Bus signals `ShareStateChanged`,
`MemberChanged` and `Conflict`, for anything else that wants to follow
along. `watch` needs the daemon; it doesn't work with `--data-dir`.

Every command that takes a share takes its name (`share-members mydemo`).
The name is a label for people: the share's id and gossip topic come from
a random secret, which the invite carries, so two machines can each have
a different share called `photos`. On one machine a name means one share:
`add` refuses a name already in use there, and so does `join`,
which takes `--name` to call the share something else on this machine.
Where a name won't do (two older shares with the same one, or a name cut
short by `share-list`), use the id from `share-list`, or the first few
characters of it.

Invites are ticket format v4; tickets from older builds are refused.
A share made before random topics keeps working with its old id and
lobby topic, which derive from its name and can be guessed (its content
topics derive from its keys); the daemon
warns about it at start. To move it to a random topic, create a new
share on the same folder and invite the members again.

For two daemons on the **same** machine (e.g. local smoke testing), give
each its own data dir (`tests/e2e-sync.sh` does exactly this):

```bash
rust-peerdup --data-dir /tmp/peerdup-a serve --no-dbus &
rust-peerdup --data-dir /tmp/peerdup-b serve --no-dbus &
```

Inspect membership and revoke peers:

```bash
rust-peerdup share-members <share-id>
rust-peerdup share-revoke  <share-id> <peer-pubkey-hex>
```

A revocation rotates the share key and sends the new key to the remaining
members. A revoked peer that is in none of your other shares is
disconnected at once (every open connection, not just new ones), and
each share's files are served only to that share's members. Until a member has it, that member publishes nothing new, and no
member accepts new content encrypted under an older key. Members that are
offline during a revocation still trust the revoked peer until they hear of
it (see `SECURITY.md`).

Any member can leave a share on its own; the only Owner can't:

```bash
rust-peerdup leave <share-id>
```

The share is removed from this machine at once (the files in the share
folder stay); a small tombstone stays until a member confirms the leave,
and `share-list` shows the share as `leaving` meanwhile. An Owner's daemon sends the
remaining members a new key, so the leaver can't read what is added
later. Leaving is not a revocation: the leaver keeps what it had.
`share-remove` only drops a share locally, without telling anyone.

A share can have an idle timeout (off by default; at least 7 days).
Members that nobody has seen for longer are removed by an Owner's
daemon, which rotates the key once for all of them; Owners are never
removed this way. Being offline that long counts as leaving.

```bash
rust-peerdup add photos ~/Photos --idle-timeout 90d
rust-peerdup share-set <share-id> --idle-timeout 30d     # or "off"; Owners only
rust-peerdup share-members <share-id>                    # shows the timeout and LAST_SEEN
rust-peerdup share-prune <share-id> --idle 60d           # lists, asks, removes in one batch
```

If a share stops syncing and every announce in the log is refused with
"above the limit" or "never a member", its version clocks have been driven
to their limit (a Writer can do that). An Owner starts them again; revoke
that Writer first:

```bash
rust-peerdup share-reset-clocks <share-id>               # Owners only
```

Every member keeps its files. Members whose files are the same carry on
without copying anything; where they differ, the newer version wins and
the other side's changes are kept as conflict copies.

Durations are a number and `d`, `w`, `m` (30 days) or `y`. Invites carry
the timeout, and `join` prints it. What last-seen times reveal, and
what a member can and can't do with them, is in `SECURITY.md`.

## D-Bus IPC

Since Phase 7, the daemon exposes its API on the user session bus as
`io.github.theronconrey.Peerdup1` at `/io/github/theronconrey/Peerdup1`. Client CLI subcommands
default to talking to the running daemon over D-Bus. With the activation
file (`~/.local/share/dbus-1/services/io.github.theronconrey.Peerdup1.service`,
installed by `install.sh`) the daemon auto-starts on first call — no
manual `systemctl --user start` needed.

```bash
busctl --user list | grep -i peerdup     # daemon registered?
busctl --user introspect io.github.theronconrey.Peerdup1 /io/github/theronconrey/Peerdup1
```

To write a client, `rust-peerdup dbus-interface` prints the interface
(methods, signals and what each is for) as introspection XML; the RPM
installs the same file as
`/usr/share/dbus-1/interfaces/io.github.theronconrey.Peerdup1.xml`. The
interface may still change before 1.0.

The name was `org.peerdup.Daemon1` until December 2026. After updating
from a build that used it, restart the daemon (`systemctl --user restart
rust-peerdup`; the RPM does it for you) so that it takes the new name;
`install.sh` removes the old activation file.

The `--data-dir` flag has dual semantics in Phase 7:

- With `serve`: tells the daemon where to keep state.
- With a client subcommand: opts the CLI out of D-Bus entirely and
  performs the operation directly against the on-disk state. Useful
  for headless test rigs (the daemons in the `tests/e2e-*.sh` scripts
  run this way), and matches the Phase 2–6 behaviour. The "running
  daemon will not see this change until restart" caveat from the older
  phases applies in this mode.
- With no flag: routes through D-Bus, and the running daemon picks up
  changes live.

When no session bus is detected at `serve` time (no
`DBUS_SESSION_BUS_ADDRESS` and no `$XDG_RUNTIME_DIR/bus`), the daemon
auto-skips IPC registration and runs in legacy mode without surface
churn — the container test rig depends on this.

## The desktop app

`peerdup-gtk` ("Peerdup" in the applications list) is a GTK 4 and
libadwaita window for the daemon, in the RPM's `rust-peerdup-gtk`
subpackage; the daemon installs without it and without GTK. It is early:
this version lists the shares with their folder, their state, who else
is online and when the files last changed, and follows the daemon as
those change. It can't change anything yet: shares are still managed
with the `rust-peerdup` command. What comes next is ROADMAP.md, "U6. The
UI".

Opening the app starts the daemon if it isn't running. If the daemon
stops while the app is open, the app says so and offers to try again; it
doesn't start it again by itself.

From source it is behind a cargo feature, since it needs GTK's and
libadwaita's headers (`dnf install gtk4-devel libadwaita-devel`):

```bash
cargo run --features gtk --bin peerdup-gtk
```

The app is a D-Bus client of the daemon and nothing more: it shares no
code with it and reads none of its files.

## Layout

```
ui/
├── main.rs           The desktop app, peerdup-gtk (the gtk feature): window, D-Bus calls
└── words.rs          Everything the window says; where translation will hook in

data/                 The app's .desktop file, AppStream metainfo, icon and man page

src/
├── main.rs           CLI: parsing, dispatch
├── daemon/           The running daemon; everything in it is reached as daemon::name
│   ├── mod.rs        DaemonRuntime, serve, start and stop, one task per share
│   ├── sync.rs       The per-share loop: its state (ShareLoop), one method per event
│   ├── versions.rs   A share's version state; judging a remote version
│   ├── fetch.rs      Fetching a version and committing it into the share root
│   ├── gossip.rs     Reading a share's topics, publishing to them
│   ├── keys.rs       Taking in key rotations
│   ├── membership.rs Applying membership ops, removals, the rotation after
│   ├── commands.rs   ShareCommand: what the CLI and D-Bus ask a running share
│   ├── leave.rs      Leaving a share; the tombstone
│   └── tests.rs      Unit tests for all of the above
├── wire.rs           Gossip wire format v4: versioned bincode envelope, chunking
├── ipc.rs            io.github.theronconrey.Peerdup1 D-Bus interface (Phase 7)
├── client.rs         Thin DaemonClient wrapping zbus::Proxy (Phase 7)
├── transfer.rs       iroh-blobs store, encrypted manifests, fetch + verify
├── share.rs          ShareConfig, ShareRole, on-disk layout
├── share_state.rs    Per-share runtime state (vhash, clock, manifest, timestamp)
├── clock.rs          VectorClock + ClockOrdering
├── crypto.rs         KeyRing + XChaCha20-Poly1305 encryption
├── auth.rs           Membership CRDT (p2panda-auth) + signed op log
├── rotation.rs       Phase 5d signed sealed-box key rotation envelopes
├── epochs.rs         Which key epochs new content may use after a revocation
├── ticket.rs         Invite ticket encode/decode
├── identity.rs       Ed25519 identity load/persist
├── data_dir.rs       Path resolution
└── lock.rs           Daemon exclusive-lock file

systemd/rust-peerdup.service       systemd user unit installed by install.sh
dbus-1/io.github.theronconrey.Peerdup1.service D-Bus session activation file
rust-peerdup.spec                  RPM spec (vendored crates; see CONTRIBUTING.md)
packaging/vendor.sh                makes the RPM's source and vendor tarballs
.packit.yaml                       Copr builds for PRs, main and releases
install.sh                          build + install (binary + unit + activation)
uninstall.sh                        remove binary + unit + activation (keeps data dir)
```

Tests are in-module (`#[cfg(test)] mod tests`); run with `cargo test`.

End-to-end tests, each a script that starts real daemons (CI runs them
against the binary from the RPM, except `e2e-idle.sh`, which needs a test
build: `cargo build --features idle-test-hooks`; with
`PEERDUP_TEST_IDLE_UNIT=seconds` its idle timeouts run in seconds. The
feature is never in the RPM, and CI checks the RPM's binary refuses it):

```bash
tests/e2e-sync.sh      target/debug/rust-peerdup   # two peers, one network
tests/e2e-revoke.sh    target/debug/rust-peerdup   # owner, writers, reader; revoke; old keys
tests/e2e-isolation.sh target/debug/rust-peerdup   # two shares; live revoke over D-Bus (needs dbus-daemon)
tests/e2e-leave.sh     target/debug/rust-peerdup   # a member leaves; the owner rotates the key
tests/e2e-idle.sh      /path/to/test-build         # idle member removed (needs --features idle-test-hooks)
tests/e2e-xnet.sh      target/debug/rust-peerdup   # two isolated networks (docker)
tests/ui-start.sh      target/debug/peerdup-gtk    # the app starts with no screen and quits (needs weston)
tests/ui-start.sh      target/debug/peerdup-gtk target/debug/rust-peerdup   # and follows a live share
```

`tests/ui-start.sh` shows that the app starts and, from its debug log,
what it says it is showing; not that its window looks right. Nothing in
CI sees the window.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md): everything here follows Fedora's
packaging guidelines, and pull requests are built in Copr and checked in a
Fedora container before they merge.

## License

MIT — see [`LICENSE`](LICENSE). The RPM also lists the licenses of the
crates it is built from.
