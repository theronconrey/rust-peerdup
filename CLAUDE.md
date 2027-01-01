# CLAUDE.md

Context for AI coding agents working in this repo. Read this file and
[`INTEGRATION_NOTES.md`](INTEGRATION_NOTES.md) before making changes.

## Fedora rules

All code, packaging and unit-file changes must follow Fedora best practices
as written in [`CONTRIBUTING.md`](CONTRIBUTING.md). Read it before making
changes, and treat its rules as requirements, not suggestions. In short:

- The RPM (`rust-peerdup.spec`) is how this ships, to the
  `theronconrey/peerdup` Copr project. A change that breaks the RPM build,
  rpmlint or the smoke test in `.github/workflows/fedora.yml` is not done.
- Crates are vendored as a documented exception (CONTRIBUTING.md, section
  3). A `Cargo.lock` change that brings in a new license means updating
  `License:` in the spec; one that brings in C code means updating
  `BuildRequires:` and saying so in the PR.
- Build with Fedora's rustc: nothing newer than `fedora:latest` ships.
- Assume SELinux enforcing; never suggest disabling it.
- Before finishing: `cargo fmt --check`, `cargo clippy --all-targets -- -D
  warnings` and `cargo test` must pass; new files get the SPDX header;
  commits are signed off (`git commit -s`).
- If a change can't follow a rule, stop and say so in the pull request
  instead of working around it.

Attribution:

- Commits end with `Co-Authored-By: Claude <noreply@anthropic.com>` and the
  `Signed-off-by:` line from `git commit -s`.
- Pull request descriptions end with "Co-authored with Claude, reviewed by
  Theron."
- No session links and no "Generated with Claude Code" lines anywhere.

## What this is

`rust-peerdup` is a Rust implementation of the peerdup folder-sync daemon,
built on `p2panda` (gossip, identity) and `iroh-blobs` over iroh (transfer).
It is a parallel implementation to the Python `peerdup` repo — both follow
the same [`ROADMAP.md`](ROADMAP.md) but make different technology choices.
See [`README.md`](README.md) for the user-facing rationale.

## Scope: members are trusted

Decided Dec 8, 2026 (ROADMAP.md, "Scope"; `SECURITY.md`, "Who is
trusted"). A share's members are trusted until they are revoked or leave;
outsiders, relays and former members never are. Don't add protocol to
defend a share against a member who is still in it, and don't remove the
defenses that exist without the owner deciding it. What comes first now is
what a user sees: shares by name, `status`, `watch`, a short quick start.
The plan is ROADMAP.md, "Current work: what a user sees": six stages
(U1 to U6), one at a time, each with the owner's decisions listed first
and the same gates. Read the stage you are on and its gates before
starting; don't start the next stage until the one before is merged.
U1 to U5 are merged. U6, the UI, goes in five pieces (U6.1 to U6.5)
under the same rule, with one more gate: the owner runs and looks at a
piece that changes what is seen before it is merged. You can't see a
window; don't call one right.

## Where to read first

1. **[`INTEGRATION_NOTES.md`](INTEGRATION_NOTES.md)** — the source of truth
   for non-obvious crate behavior (the iroh-blobs transfer design, the
   wire-only encryption threat model, p2panda's auth CRDT, etc.). The
   "Things that look wrong but aren't" section catches design choices that
   commonly get "fixed" by readers unfamiliar with the constraints. It
   describes the code as it is now; notes about code that is gone (the
   librqbit transport, for one) are in [`HISTORY.md`](HISTORY.md), which
   you don't need to read.
2. **[`ROADMAP.md`](ROADMAP.md)** — phase plan. The phases are in strict
   dependency order; skipping ahead generally doesn't work.
3. **[`README.md`](README.md)** — current phase status table, build/run
   instructions.

## Where the daemon's code is

`src/daemon/` is one module in several files, split by job (`mod.rs` lists
them; README.md, "Layout"). Every file starts with `use super::*;` and
`mod.rs` re-exports them all, so an item is `daemon::name` whichever file
it is in, and the notes name it that way. Items are `pub(super)`: visible
to the rest of `daemon`, not outside it. Put a new item in the file whose
job it is.

The share loop (`sync.rs`) is `sync_loop`, which sets a share up and then
only waits for events, and `ShareLoop`, which holds everything the loop
knows and has one method per event (`ShareLoop::on_announce`,
`ShareLoop::on_fetch_done`, `ShareLoop::housekeeping` before each wait, and
so on). New state is a field of `ShareLoop`; a new kind of event is a new
method and one line in the `select!`. Keep the handlers from growing: a
decision that needs no I/O belongs in a plain function that takes what it
needs and returns what to do, where a test can call it without a running
daemon. `announce_action` is the model: it returns an `AnnounceAction` and
`ShareLoop::on_announce` only carries that out (`judge`, `fetch_waiting`,
`auto_rotation` and `idle::may_enforce` are others).

What a share is given once and never changes (its config, the data dir,
this node's key, the keyring handle, and the ids derived from them) is a
`ShareCtx` in `mod.rs`. A function that needs several of those takes
`ctx: &ShareCtx`, not each piece; add an argument only for what changes.

## Behaviors worth knowing

### Versions are compared by `version_hash`
`version_hash` is blake3 over sorted `(rel_path, blake3(content))` pairs
(`transfer::version_hash_of`); same content gives the same hash on every
peer. Sync compares versions with it, and a receiver checks a fetched
manifest against the announced `version_hash` and every decrypted file
against its manifest hash before anything touches the share root. Don't
add a path that writes fetched data into the root before those checks.

### Transfer and the encryption boundary
The share root holds **plaintext**. What leaves the machine is blobs in
the iroh-blobs store under `<data_dir>/blobs`: one ciphertext blob per
file and one encrypted manifest (`transfer.rs`). Gossip carries only the
manifest hash and the provider's node id. The store is a cache, rebuilt
from the plaintext on start. Unchanged files reuse their ciphertext
(`BlobCache`) so their blob hash is stable; don't "simplify" that away, or
every edit re-sends the whole share.

`.peerdup` is peerdup's own name at any depth: `collect_files` and the
notify watcher skip it, and manifest paths containing it (or `..`, or
absolute ones) are refused. Fetched files are staged under
`<root>/.peerdup/staging/<random>/` and renamed in only after every
check passes. The walk and the watcher also skip names ending in
`.peerdup-tmp` (how versions before that staged, beside the destination),
and a manifest may not use such a name. If you add another filesystem walk
or watcher, apply the same filters.

A path may change kind between versions (a file becomes a folder of the
same name, or the reverse). `daemon::clear_the_way` moves what is in the
way before the commit, keeping anything of ours as a conflict copy; don't
create folders in the share root while staging, or that stops working.

### Vector clocks need a stable peer identity
The daemon's identity (`<data_dir>/identity.key`, an Ed25519 private key)
is the peer id used in vector-clock keys. If you regenerate the identity
between runs, you'll appear as a "new peer" in everyone else's clocks
and concurrent-edit detection breaks. The `identity::load_or_create`
helper handles this; don't bypass it.

A clock is also in a generation (the `"generation"` entry, absent for 0),
and clocks are only compared within one. An Owner starts the next with
`share-reset-clocks` when a share's clocks have been driven to their
limit (`clockgen.rs`; INTEGRATION_NOTES.md, "Clock generations"). If you
add a path that takes in a remote clock, keep the generation check that
the announce handler (`ShareLoop::on_announce`) does, or an old generation's
entries come back into the new clock.

### Encryption keys never delete
`KeyRing` (in `crypto.rs`) holds all keys ever generated for a share,
indexed by epoch. Each ciphertext blob carries its epoch in an 8-byte
header so receivers know which key to use. Rotation appends a new key;
nothing ever removes one. This is what makes "old ciphertext stays
readable after rotation" work; if you delete old keys you break that.

### Auth ops are append-only and signed (Phase 5c)
Each share has its own membership CRDT (`auth.rs`, built on
`p2panda-auth`). Operations (`Create`/`Add`/`Remove`/`Promote`/`Demote`)
are Ed25519-signed by the author using the daemon's `identity.key` and
stored in `<data_dir>/shares/<id>/auth.log` — bincode-encoded
`Vec<SignedOp>`, replaced atomically on update. Don't strip the
signature step or skip `apply_remote`'s `op.verify()` call when adding
a new ingestion path; those are the only thing keeping a malicious
peer from forging Add/Remove ops on the wire. Auth state and the
encryption keyring are *separate* — they're persisted under the same
share dir but have independent lifecycles. Phase 5d wires the rotation
trigger so a `Remove` op also produces a fresh epoch.

### Revocation triggers a key rotation (Phase 5d)
`share-revoke` does three things atomically on disk: (1) appends the
`Remove` op to `auth.log`, (2) appends a fresh 32-byte epoch key to
`keys.bin`, and (3) writes the signed rotation, one sealed-box envelope
per remaining member in chunks of `rotation::ENVELOPES_PER_CHUNK`, to
`<data_dir>/shares/<id>/pending_rotations/<epoch>-<n>.bin`. Since
Phase 7 the running daemon's revoke handler also pushes the rotation
into the in-memory `pending_rotations` vector so the next 10-second
announce tick broadcasts it without a daemon restart. Receivers verify
the rotator is a current Owner in their local auth state, decrypt the
envelope addressed to them, and `install_epoch_key` the result.
Out-of-order arrivals are buffered in memory (capped at 64). The KEM is
`crypto_box` (X25519 + XSalsa20-Poly1305) with the static recipient key
derived from their Ed25519 identity; see `INTEGRATION_NOTES.md`
"Phase 5d key distribution" for the tradeoff.

### CLI talks to daemon over D-Bus (Phase 7)
The CLI dispatches to `io.github.theronconrey.Peerdup1` on the session bus at
`/io/github/theronconrey/Peerdup1` by default. An activation `.service` file
installed at `~/.local/share/dbus-1/services/` lets the bus auto-start
the daemon on first call. `--data-dir` has dual semantics: with `serve`
it sets the daemon's data dir, with a client subcommand it opts out of
D-Bus and runs directly on disk (the container test rig depends on
this). When the daemon comes up without a session bus available
(`DBUS_SESSION_BUS_ADDRESS` unset and `$XDG_RUNTIME_DIR/bus` missing),
it logs a single info line and runs without IPC; this keeps headless
container peers working without Containerfile churn.

The IPC surface has no auth gate beyond the session bus's user scoping
— anyone with access to the user's bus can invoke any method. Acceptable
for v1 since the data dir already has the same scope; if a multi-user
or polkit-gated story becomes necessary, the gate is added in
`src/ipc.rs::Daemon1Iface`.

Per-share state mutations (`auth_state`, `keyring`, `pending_rotations`)
flow through the share loop's `mpsc::Sender<ShareCommand>` and are
serialised on the share task's stack. The IPC dispatcher only holds
the `runtime.shares` lock long enough to look up the sender; reads
that don't need a per-share task (`Whoami`, `ShareList`, `SharePeers`)
go directly off `runtime.data_dir` from disk.

### The interface file follows the code
`dbus-1/io.github.theronconrey.Peerdup1.xml` is the daemon's D-Bus
interface as introspection XML, installed in
`/usr/share/dbus-1/interfaces`. It is made, never written:
`rust-peerdup dbus-interface > dbus-1/io.github.theronconrey.Peerdup1.xml`
against a running daemon, and `tests/e2e-isolation.sh` fails when the
file differs from what the daemon answers. The doc comments on the
methods and signals in `src/ipc.rs` are part of it, so a change to a
method, a signal or one of those comments means making the file again
in the same pull request. If you can't run the daemon, the failing test
prints the daemon's interface in full between two `----` lines in the CI
log: that text is the file.

### Shares are named by people, ids are for the machine
A command takes a share as its name, its id, or the start of its id;
`sharename::resolve` turns that into the id in the CLI (`share_id` in
`main.rs`), for the D-Bus and `--data-dir` paths alike. Everything past
that point, the D-Bus interface included, takes ids only. A new command
that takes a share resolves it the same way. A name is unique on one
machine for new shares (`sharename::refuse_taken` in `add` and
`join`, both paths) and means nothing between machines: never
derive anything from it. `share-list` prints NAME, ID, ROLE, PATH; the
test scripts read the id from the second column.

### The quick start is tested
`add NAME FOLDER`, `invite NAME KEY` and `join FOLDER` (ticket on
standard input) are the README's quick start, and `tests/e2e-sync.sh`
runs exactly those and checks that the README still shows them. Change
the three together. The older spellings (`--name`/`--path`,
`join TICKET --path FOLDER`) are hidden from `--help` but must keep
working; the other test scripts use them, which is what covers that.
`join` tells its one argument apart by whether `--path` is there
(`join_args`), and refuses a ticket given as the folder.

Six commands have a short name, the word the UI uses for the same thing
(ROADMAP.md, U6): `add`, `invite`, `join`, `pause`, `resume`, `leave`.
Each was `share-add` and so on, and that name still works as a hidden
alias; the other test scripts use it, and a unit test holds the two
together. The remaining commands keep their `share-` names until the
owner decides otherwise: don't shorten more of them piecemeal.

### The desktop app is a D-Bus client and nothing else
`peerdup-gtk` (`ui/`, built only with the `gtk` feature, shipped in the
`rust-peerdup-gtk` subpackage) talks to the daemon through
`io.github.theronconrey.Peerdup1` with GLib's own D-Bus (`gio`), on
GTK's main loop: no zbus and no tokio in it. Don't `mod` or `#[path]`
anything from `src/` into it, and don't read the daemon's files from it;
if the app needs something, the interface grows (and its file with it).
Every string a person reads goes through `words::tr`, and what a string
says is decided in a plain function in `ui/words.rs` with a test, as in
the daemon. The daemon's package must not require or link GTK: CI checks
both, so a dependency moved from optional to always-on fails there.
The window is drawn from one thing: `words::view` of what `Status`
answered (`Ui::refresh`, `Ui::show`). A signal, the daemon coming or
going, and a 15-second timer all just ask again; don't patch the screen
from a signal's arguments, or the screen and the daemon drift apart.
Only the first question and "Try Again" may start the daemon
(`NO_AUTO_START` otherwise). `Ui::show` writes `words::debug_line` to
the debug log on every change, and `tests/ui-start.sh` reads it: that
script starts the app under a headless compositor, with a daemon if
given one, and shows that the app starts, says it is showing the right
thing and quits, never that a window looks right (the owner looks:
ROADMAP.md, U6). Change `debug_line`'s form and the script together.

### What a person is told about a share
`rust-peerdup status` and D-Bus `Status` (`daemon/status.rs`). The state
is one of `synced`, `syncing`, `waiting for a key`, `paused`, or
`problem` for a share that isn't running; the strings are part of the
interface, so don't reword them. `sync_state`
decides the word from five facts and `ShareLoop::status` gathers them;
a new reason to show a state goes into `sync_state` with a test. The
loop answers `ShareCommand::Status` itself, since only it holds those
facts; `Status` gives a share three seconds and reports `problem: busy`
past that, so a share stuck in a long step can't hang the command.

### Telling watchers what changed
At the end of every pass (`ShareLoop::tell`, called from `housekeeping`)
a share's loop compares three things with what it last told (`Told`) and
sends a `ShareEvent` for each difference: its state word, its members,
and the conflict copies in its version. Events go into a broadcast
channel (`DaemonRuntime::events`); `ipc::send_signals` turns them into
the D-Bus signals `ShareStateChanged`, `MemberChanged` and `Conflict`,
and `rust-peerdup watch` prints those. Something new to tell is a new
comparison in `tell` and a new signal, never a send from inside a
handler: that is what keeps one change from being told twice or not at
all. Nobody may be listening (no session bus), so a send's result is
ignored. A conflict copy is known by its name (`is_conflict_copy`, which
a test ties to `conflict_copy_name`): change the name's format in both.

### A paused share
`pause` and `resume` (`pause.rs`, `ShareLoop::set_paused`).
Paused means no file traffic either way (decided Dec 15, 2026): the
share doesn't publish, doesn't announce its version, doesn't fetch, and
its blobs are dropped from the gate (`Access::drop_blobs`) so nobody is
served. The loop keeps running and still applies membership ops and key
rotations. The flag is the marker file `shares/<id>/paused`, read at
start: a share that starts paused takes its version from the record on
disk and publishes nothing (`recorded_unpublished`). Resuming runs
`reconcile_on_start`, exactly as a start does. If you add a path that
publishes, announces a version, or starts a fetch, check `self.paused`
there; the guards are in `on_settled`, `housekeeping`,
`on_announce_tick` and `on_announce`. With `--data-dir` the two commands
only write or remove the marker, for the daemon's next start.

## How to build, test, run

```bash
cargo build              # debug
cargo build --release    # optimised
cargo test               # unit tests, next to the code they test
cargo test -- --list     # what there is (don't write a count in a doc)
tests/check-notes.sh     # the notes name nothing that is gone (CI runs it)
cargo check              # quick type-check without codegen
cargo clippy --all-targets --features gtk -- -D warnings   # the desktop app too (needs gtk4-devel, libadwaita-devel)
```

End-to-end test (two daemons on one machine; CI runs it against the RPM):

```bash
tests/e2e-sync.sh target/debug/rust-peerdup
```

The same by hand:

```bash
PEER_A=/tmp/peerdup-a
PEER_B=/tmp/peerdup-b
ROOT_A=/tmp/peerdup-share-a
ROOT_B=/tmp/peerdup-share-b
rm -rf $PEER_A $PEER_B $ROOT_A $ROOT_B
mkdir -p $ROOT_A
echo "hello" > $ROOT_A/test.txt

./target/debug/rust-peerdup --data-dir $PEER_A add demo $ROOT_A

./target/debug/rust-peerdup --data-dir $PEER_A \
    invite demo "$(./target/debug/rust-peerdup --data-dir $PEER_B whoami)" \
    | ./target/debug/rust-peerdup --data-dir $PEER_B join $ROOT_B

# Run each in a separate terminal (or via & + wait):
./target/debug/rust-peerdup --data-dir $PEER_A serve --no-dbus &
./target/debug/rust-peerdup --data-dir $PEER_B serve --no-dbus &

sleep 5 && diff -r $ROOT_A $ROOT_B --exclude=.peerdup
```

## Logging

`RUST_LOG` env var controls verbosity. The default filter is
`rust_peerdup=info`. Useful settings:

- `RUST_LOG=rust_peerdup=info` — peerdup events only (the default)
- `RUST_LOG=rust_peerdup=info,iroh_blobs=info` — peerdup + transfer progress
- `RUST_LOG=rust_peerdup=debug` — verbose per-share announce/poll detail

The crate's tracing target is `rust_peerdup` (with underscore — Cargo
package name `rust-peerdup` becomes module `rust_peerdup`).

## Commit style

One focused commit per coherent change. The subject is `area: what
changed`, lower case, where the area is the module or part touched
(`idle:`, `rotation:`, `tests:`, `docs:`); `git log --oneline` has
examples. Sign-off and attribution are under "Fedora rules" above.

## Keeping the notes true

If you discover a non-obvious crate behavior or a load-bearing design
choice while making changes, **add it to INTEGRATION_NOTES.md** rather
than only fixing the immediate problem. The notes file is the artifact
that compounds across sessions.

It only compounds if it stays true, so the other half is a requirement
too (CONTRIBUTING.md, section 7):

- A change that removes or replaces code moves the notes about that code
  to `HISTORY.md`, or rewrites them, **in the same pull request**. That
  includes this file.
- Don't write numbers that change with the code (test counts, line
  numbers of our own files, "currently N"). Give the command that prints
  them.
- `tests/check-notes.sh` must pass. If it flags a name that is right
  (another crate's constant, say), add the name to
  `tests/notes-allow.txt` with a comment; don't reword the note to hide
  it from the check.
