# peerdup roadmap to completion

A phase-by-phase plan from current state (Hello-World transfer working) to
"peerdup is a real product users install and rely on." Phases are listed in
strict dependency order — each one builds on the last. Skip a phase and the
later ones don't have what they need.

Time estimates assume one focused engineer, full-time. They are best-effort
guesses, not commitments. Add 50% if part-time, double for "with surprises."

---

## Scope: members are trusted (decided Dec 8, 2026)

A share is for your own machines and people you trust. A member is assumed
honest for as long as it is a member; it stops being trusted when it is
revoked or leaves. Everyone else is never trusted: the network, relays,
and anyone who doesn't hold an invite.

What follows from that:

- **Stays in scope:** contents and names encrypted end to end; only
  members connect and fetch; a revoked or departed member can read nothing
  written after it went (key rotation); signed membership ops, so nobody
  outside the share can change who is in it.
- **Out of scope:** defending the share against a member who is still in
  it. A Writer that announces nonsense, lies about what it saw, or floods
  the share is dealt with by revoking it, not by protocol. No new work
  goes into that.
- **Candidates to take out**, each a decision of its own, none made yet:
  the idle-member timeout with its last-seen views and clock check
  (`idle.rs`, `lastseen.rs`, `skew.rs`); how much of the clock-generation
  machinery to keep now that it is a recovery tool and not a defense;
  code that only reads formats from before the first release (old ticket
  and wire versions, name-derived topics, `.peerdup-tmp` staging names),
  since nobody has installed one.

The original [`peerdup`](https://github.com/theronconrey/peerdup) is the
measure of what a user should get: install, name a share, add a machine,
see that it syncs. This repo has the protocol and little of that. Until
the list below is done, it comes before anything else in the membership
or key protocol:

- shares addressed by name in the CLI, not by id;
- `status` and `watch` (needs the D-Bus signals of Phase 7);
- pause and resume a share;
- the two-machine quick start in the README down to a handful of commands;
- then the UI of Phase 8.

The phases below are unchanged and still describe the order things depend
on; where one asks for more defense against members than this section
does, this section wins.

---

## Current work: 0.1.0

Decided Jan 1, 2027, in a review of the project's state. 0.1.0 is the
release the Python peerdup's users move to, so "stable" means, for it:

- installable with `dnf` from the `theron/peerdup` Copr project;
- on-disk and wire formats versioned, and `bincode` replaced, so a share
  made on 0.1.0 survives every later upgrade;
- two real machines on different networks sync, one of them behind NAT;
- a guide for moving from the Python peerdup, whose repository is then
  archived.

It is a daemon and CLI release: the desktop app (U6) follows as 0.2. The
bar for v1.0 (Phase 10) is unchanged.

Six stages, R1 to R6, in order, each its own pull request or a short
series, with the gates of "How each stage goes" (below). Unlike U1 to U6,
R2 and R3 may change names, the wire format and tickets: that is what
they are for, and each lists its decisions first. What membership and
key rotation do stays out of bounds.

### R1. The documents say what is true (done)

*A user gets:* a README, ROADMAP and CLAUDE.md that describe today's
state and this plan; `.packit.yaml` and the install commands pointing at
`theron/peerdup`, the owner's Fedora account.

### R2. The name is peerdup

Package and subpackage (`peerdup`, `peerdup-gtk`), the command, the
systemd unit, the data directory, the man page and the GitHub
repository. The crate and the tracing target follow.

*Decided (Jan 2, 2027):* three collisions with the Python peerdup are
left to the migration guide, with no code for them. The owner knows of no
installs beyond his own, which are cleared.

1. The command: the Python one is `peerdup` in `~/.local/bin`, ahead of
   `/usr/bin` on most `PATH`s. Nothing checks for it; the guide says to
   uninstall it first.
2. The data directory is `~/.local/share/peerdup`, the same as the Python
   one's, whose uninstaller offers to delete it and whose key file has the
   same name. The guide says to uninstall the Python one, without keeping
   its data, first.
3. The repository name: the Python repository is renamed first (to
   `peerdup-python`), then this one becomes `peerdup`. The Python
   installer's `curl …/peerdup/main/install.sh | sh` then reaches this
   repository's `install.sh`, which builds from source; it gets no guard.

*Done in code:* the package and subpackage, the command, the unit, the
man page, the data directory, the crate and its tracing target. The key
and topic derivation contexts keep the old name (INTEGRATION_NOTES,
"Share identity and topics"). The GitHub repository and the links to it
follow once the owner renames it.

The Copr project's "Packit allowed forge projects" lists both names
already; the Packit app follows a renamed repository by itself.

### R3. Formats that last

The core of Phase 7.6, before anything is frozen.

*Owner decides, first:* each of the three candidates to take out (Scope),
one at a time, since what is removed isn't frozen into the formats.

- A version field on every on-disk format and every gossip message.
- `bincode` replaced (unmaintained, RUSTSEC-2025-0141), with the signed
  bytes defined explicitly. This invalidates every signature and
  `auth.log`, which costs nothing before 0.1.0 and strands users after.
- Old formats from before the first release dropped, not read.
- `chacha20poly1305` 0.11 (closed as Dependabot #32, redone here).
- `cargo deny` in CI, fuzzing of the ticket, gossip and auth decoders,
  and `rust-version` in `Cargo.toml`.
- A D-Bus API stability policy (Phase 7's last item).

### R4. What peerdup users would miss

*A user gets:* transfer rates in `status`; a `share info` command;
pause-and-ask on conflict, with commands to list conflicts and resolve
one (Phase 3, INTEGRATION_NOTES "Deferred work"). Bandwidth limits and
installers for Ubuntu, Debian and macOS wait until after 0.1.0.

### R5. Two real machines

The part of Phase 7.5's done bar that 0.1.0 needs: two machines on
different networks, one behind NAT, sync a share; the spike checks for
crash and resume (3) and store durability (4) pass; and moving a share
from the Python peerdup onto files that already match fetches nothing
again (an end-to-end test, since the guide promises it).

### R6. The release

A semver policy and a NEWS file; a signed tag `v0.1.0`; the GitHub release
that Packit builds into `theron/peerdup`; `dnf install peerdup` checked on
a clean Fedora; the migration guide published. Then the Python
repository gets a last commit pointing here and is archived.

## What a user sees (U1 to U6)

The plan for the list above, written Dec 11, 2026. Six stages, in order,
each its own pull request (U3 may be two). A stage starts when the one
before it is merged.

### How each stage goes (the gates)

1. **Decide first.** A stage lists the choices that are the owner's. Work
   starts when they are answered; the recommended answer is written down
   so "go" is enough.
2. **Draft pull request.** One stage, one purpose. A change that only
   moves code and a change in behaviour are never the same pull request.
3. **CI is the judge.** Format, clippy, unit tests, the RPM build and the
   end-to-end tests all green before the pull request leaves draft.
   Nothing is called done on a local check alone.
4. **Tests come with the behaviour.** A decision goes in a plain function
   with unit tests (CLAUDE.md, "Where the daemon's code is"); what a user
   types is exercised in `tests/e2e-sync.sh` or `tests/e2e-dbus.sh`.
5. **The documents stay true** in the same pull request: README,
   CLAUDE.md, INTEGRATION_NOTES.md, the man page's source (`--help`),
   and this section, where the stage is marked done.
6. **The owner merges**, or says to. Nothing merges on green alone.
7. **Stop and say so** when a stage can't follow a rule or turns out
   larger than written here, instead of working around it.

Out of bounds for all six: the wire format, tickets, membership and key
protocol. If a stage seems to need one of them, that is a stop (gate 7).

### U1. Shares by name (done)

Decided: a name this machine already uses is refused, and `share-join`
takes `--name`. Two things turned out differently from what is written
below. `share-join --name` needed one new D-Bus method, `ShareJoinAs`;
the existing ones are unchanged. And two tests had put two shares with
one name on one machine on purpose (the RPM smoke test and
`tests/e2e-isolation.sh`): they now check that this is refused, and the
isolation test's two `photos` shares are on two machines.

*A user gets:* every command that takes a share takes its name.
`share-list` leads with the name.

- A plain function resolves what was typed against the local shares:
  an exact id, else a name if exactly one share has it, else an id
  prefix if exactly one matches. Otherwise an error that lists the
  candidates with their ids and folders.
- Resolved in the CLI, for both the D-Bus and `--data-dir` paths. The
  D-Bus interface keeps taking ids, so it doesn't change.
- `tests/e2e-sync.sh` and the README stop piping `share-list` through
  `awk`.

*Owner decides:* whether `share-add` and `share-join` refuse a name this
machine already uses. Recommended: yes, with `--name` on `share-join` to
pick another; names stay non-unique between machines, as now.

### U2. `status` (done)

Decided: the state names below. A share that isn't running shows as
`problem` with the reason; `paused` arrives with U4. Differences from
what is written below: the loop answers when asked (a `ShareCommand`),
and publishing a snapshot on every change is left to U3, which is what
needs it. Shares this node is leaving aren't in `status`; `share-list`
shows those.

*A user gets:* `peerdup status`: one line per share with its name,
folder, state, members online, and when it last changed.

- The share loop publishes a small snapshot whenever something a user
  would see changes; the snapshot is computed by a plain function from
  the loop's state. States: `synced`, `syncing`, `waiting for a key`,
  `paused` (U4), `problem` with the reason.
- New D-Bus method `Status` (the one Phase 7 lists). With `--data-dir`
  and no daemon, `status` says so and shows what is on disk.

*Owner decides:* the state names, since they become part of the
interface. Recommended: the five above.

### U3. `watch` and the D-Bus signals (done)

The introspection XML came as a pull request of its own, with
`peerdup dbus-interface` to make it and a test that it is what the
daemon answers. What is built differs from the text below in two ways. A share's loop tells what
changed at the end of every pass (`ShareLoop::tell`), so the "snapshot"
is only what it last told. And a conflict copy is recognized by its name
when a version containing it appears, on whichever machine that is,
which reports the copies other members made as well as ours.

*A user gets:* `peerdup watch`, which prints a line when a share's state
changes, a member joins or goes, or a conflict copy is made. The same
events are what the UI will listen to.

- Signals `ShareStateChanged`, `MemberChanged` and `Conflict` (Phase 7's
  list), sent from the snapshots of U2.
- The introspection XML ships in `/usr/share/dbus-1/interfaces/`.

*Decided (Dec 16, 2026):* the final bus name is
`io.github.theronconrey.Peerdup1`, changed in a pull request of its own
before the signals, which are the first thing a client subscribes to.

### U4. Pause and resume (done)

One difference from what is written below: the flag is a marker file
beside the share's config (`shares/<id>/paused`), not a field in it. The
config is fixed for as long as a share runs, and this changes while it
does. Resuming does what starting does: it looks at the folder again and
publishes what is there, so edits made on both sides during a pause are
merged the way edits made while a machine was off are.

*A user gets:* `share-pause NAME` and `share-resume NAME`. A paused share
neither sends nor fetches files, stays paused across restarts, and shows
as `paused` in `status`.

- The flag lives in the share's config. The loop keeps running: it still
  takes in membership changes and key rotations, so a revocation reaches
  a paused machine and resuming needs no catching up on keys.

*Decided (Dec 15, 2026):* a paused share does not serve the versions it
has to other members. Paused means no file traffic either way.

### U5. A short quick start (done)

As written below. The older spellings are hidden from `--help`, not
removed. `share-join` with a ticket where the folder goes is refused,
so that someone used to the older spelling doesn't end up with a folder
named after a ticket. On a terminal it asks for the ticket to be pasted.

*A user gets:* two machines syncing in four commands, one of them
`whoami`, with nothing to copy but the key and the ticket.

- `--role` defaults to `sync` (the only role that runs). Name and folder
  become positional: `share-add NAME FOLDER`, `share-invite NAME KEY`,
  `share-join FOLDER` reading the ticket from standard input. The old
  spellings keep working.
- The README's quick start is rewritten around those commands, and the
  end-to-end test runs the same ones, so the README can't drift from
  what works.

*Decided (Dec 15, 2026):* no short command names (`add`, `invite`,
`join`, `list`) in U5. They are wanted eventually: settle them with the
UI's vocabulary in U6, and don't build U5 in a way that makes them
harder to add.

### U6. The UI (Phase 8)

*Parked (decided Jan 1, 2027) until after 0.1.0, which ships as a CLI
release; the app follows as 0.2. U6.3 waits in its pull request (#57).*


Planned Dec 17, 2026, against the interface U1 to U5 left. It goes in
five pieces, one pull request each, in this order, with the gates above
and one more: **a piece that changes what is seen is run and looked at by
the owner before it is merged.** CI can show that the app builds, starts
without a display server of its own and makes the right D-Bus calls; it
can't show that a window looks right, and the agent can't see one.

*Decided (Dec 17, 2026):*

1. **Toolkit and language:** GTK4 + libadwaita, in Rust (gtk4-rs), as
   Phase 8 says. It is an ordinary window, so it works on any desktop.
   No GNOME Shell extension in U6.
2. **Where it lives:** this repository, as a second binary (`ui/`) in
   its own RPM subpackage, so that installing the daemon doesn't install
   GTK. It shares no module with the daemon: it is a D-Bus client of
   `io.github.theronconrey.Peerdup1` and uses nothing else. (Written
   first as a second crate in a workspace; U6.2 says why it isn't.)
3. **App id:** `io.github.theronconrey.Peerdup`.
4. **The first version does:** list the shares with their state, live;
   show conflict copies; pause and resume; add a folder, invite, join.
5. **The first version leaves out:** member management and revoke, key
   rotation, settings, a tray or status icon, notifications, running in
   the background. The CLI keeps those. Of Phase 8's list that also
   leaves the portals, gettext and user help for after U6; every string
   a person reads goes through one function from the start, so that
   gettext is a change in one place.
6. **Short command names:** `add`, `invite`, `join`, `pause`, `resume`,
   `leave`, the words on the UI's buttons. The `share-` names keep
   working, hidden from `--help`, as the older spellings of U5 do.

The pieces:

**U6.1. Short command names (done).** No UI yet; it settles the words
first. As written; the `share-` names are hidden aliases, and messages
that name one of the six commands use the short name.

- The six names above, for the commands `share-add`, `share-invite`,
  `share-join`, `share-pause`, `share-resume` and `share-leave`.
- README's quick start, `tests/e2e-sync.sh` and the check that ties
  them change together (CLAUDE.md, "The quick start is tested"). The
  other test scripts keep the `share-` names, which is what covers
  those.

**U6.2. An app that builds, packages and starts (done).**

One thing turned out differently from what is written below. The app is
a second binary of the same crate behind a cargo feature (`gtk`), not a
second crate in a workspace: Fedora's cargo macros build, install,
test and list the licenses of one crate with its features, and a
workspace would have meant doing each of those by hand. What the
decision was for still holds and CI checks it: the daemon's package
neither requires nor links GTK. gtk4-rs builds with Fedora's rustc and
vendors once `packaging/vendor.sh` is told to take optional features.

*A user gets:* "Peerdup" in the applications list, opening a window
that says whether the daemon answers.

- The app in `ui/`, its `.desktop` file, AppStream metainfo and icon,
  and the RPM subpackage. CI runs `desktop-file-validate` and
  `appstreamcli validate`, and starts the app without a display.
- `Cargo.lock` grows: `License:` and `BuildRequires:` are updated and
  the pull request says what C libraries came in (CONTRIBUTING.md,
  section 3). GTK and libadwaita are linked from the system.
- This is the piece that finds out whether gtk4-rs builds with
  Fedora's rustc and vendors cleanly. If it doesn't, that is a stop
  (gate 7), with what was found.

**U6.3. The shares, live.**

*A user gets:* every share with its name, folder and state, changing
as the daemon's signals arrive, and a plain message when the daemon
isn't running.

- `Status` once at start; `ShareStateChanged`, `MemberChanged` and
  `Conflict` after that. What a row shows is decided by a plain
  function of a status row, with unit tests.

**U6.4. Pause, resume, and conflicts.**

*A user gets:* a pause or resume button on each share, and its
conflict copies listed, each opening in the file manager.

**U6.5. Add, invite, join.**

*A user gets:* the quick start without a terminal: pick a folder and
name it; paste a key and get a ticket to copy; paste a ticket and
pick a folder.

- This finishes Phase 8's "add a share and invite a second machine
  from it, see sync state change live". The rest of Phase 8 stays
  there, unmarked.

### Not part of this

The candidates to take out (above) are decided in R3 of 0.1.0. Phases
7.5 and 7.6 are taken up by 0.1.0 where it needs them; 9 and 10 stay
untouched, except where a stage finishes one of their items; that stage
then marks it done there.

---

## Status snapshot

| Phase | State | Estimate |
|---|---|---|
| 1. Foundation | ✅ Done | — |
| 2. Persistent state & daemon | ✅ Done | — |
| 3. Multi-master sync | ⚠️ Partial: works on one host; concurrent edits keep the losing content as a conflict copy (`tests/e2e-sync.sh`); multi-host and pause-and-ask still open | in 7.5 |
| 4. Encryption at rest | ⚠️ Partial: file contents and names encrypted (iroh-blobs manifests); sizes of individual blobs visible to members; `p2panda-encryption` deferred | in 7.5 |
| 5. ACL via p2panda-auth | ✅ Done: membership, invites, revocation, key rotation, members-only connections, signed announces applied only from Writers and Owners | — |
| 6a. Transport decision | ✅ Decided: iroh-blobs over iroh (see `INTEGRATION_NOTES.md`, "Transport: iroh-blobs"); spike checks open | — |
| 6. Swarm admission gate | ✅ Replaced: members-only connection gate on the iroh endpoint (`access.rs`); no librqbit hook needed | — |
| 7. D-Bus IPC surface | ⚠️ Partial: methods, signals, activation, final bus name and the interface file done (U1 to U3); no API stability policy | part of 7.6 |
| 7.5. Make it real across machines | 👉 In progress: the protocol items are done and in CI (containers, through a relay); tests on real networks and most spike checks are open. The part 0.1.0 needs is R5 | R5 |
| 7.6. Formats and release engineering | Planned: the core of 0.1.0 (R3, R6) | R3, R6 |
| 8. Linux UI (GTK4/libadwaita app) | ⚠️ Begun as U6 (U6.1, U6.2 done; U6.3 in review); parked until after 0.1.0 | 6–10 weeks |
| 9. Other platforms (Linux Flatpak GUI; Windows, macOS) | Planned | 8–12 weeks |
| 10. Production hardening | Planned | Ongoing |
| F. Fedora packaging | ✅ Packit builds every pull request and push to `main` in Copr (since Jan 1, 2027); releases go to `theron/peerdup`, empty until 0.1.0; Fedora proper is a parallel track | ongoing |

"Partial" means the phase's own done criteria below aren't met yet, even
where most of its deliverables have landed. The gaps are what Phase 7.5
closes; a UI on top of them would show them to users.

**Phase 5 substep tracking** (mirrors `README.md`):

| Substep | State |
|---|---|
| 5a. Invite/join via copy-paste tickets | ✅ Done |
| 5b. Peer activity listing (`share peers`) | ✅ Done |
| 5c. `p2panda-auth` group CRDT integration | ✅ Done (members/revoke CLI, gossip, signed ops, `auth.log` persistence) |
| 5d. Auto key rotation on revocation | ✅ Done |
| 5e. 4-peer revocation e2e test | ✅ Done (`tests/e2e-revoke.sh`) |
| Members leave on their own | ✅ Done: `share-leave`, auto-rotation by the lowest-id Owner (`tests/e2e-leave.sh`); two Owners leaving at once is a known gap |
| Idle-member timeout | ✅ Done (PR #27): per-share `--idle-timeout`, signed last-seen views, removal by the designated Owner in one batch, `share-prune`, and a clock-skew guard (PR #29) (`tests/e2e-idle.sh`). A candidate to take out (Scope) |

**Total to v1.0:** roughly 10–14 months of focused work from here. The
earlier 6–9 month figure left out cross-machine sync (7.5), format and
release work (7.6), the transport decision, a security audit and the
Fedora-proper track.

---

## Phases

### Phase 1 — Foundation (done)

**Goal:** prove the panda+rqbit integration shape works.

**What landed:** single Rust binary with `p2panda-net` for gossip discovery
and `librqbit` for BT data transfer. CLI dispatch (`seed` / `leech`).
Hello-World folder transfer between two terminals on one machine.
`INTEGRATION_NOTES.md` capturing the load-bearing API findings.

**Why it mattered:** every subsequent phase assumes this integration shape.
Without a working baseline, the encryption, ACL, and admission-gate work
would be theoretical.

---

### Phase 2 — Persistent state & daemon (done)

**Goal:** transform the one-shot demo into a long-running daemon that
manages multiple shares across restarts.

**Why this phase:** every phase from 3 onward needs a stable peerdup process
identity, persistent on-disk state, and the ability to manage more than one
share. Without this, you can't even test "does revoking a member rotate
the key" because there's no notion of a share that persists across two
runs.

**Key deliverables:**
- Persistent identity (keypair on disk, 0600 perms).
- Multi-share state directory layout.
- `peerdup serve` daemon mode managing N shares concurrently.
- CLI subcommands for share lifecycle (`add`, `list`, `remove`).
- Restart recovery: shares resume from disk state.

**Out of scope:**
- Encryption (Phase 4)
- ACL or membership (Phase 5)
- File watching for changes (Phase 3)
- IPC between CLI and daemon (Phase 7) — for now, CLI edits state files
  directly and changes take effect on daemon restart.

**Done criteria:** add two shares, start daemon, verify both transfer.
Stop daemon. Restart daemon. Verify both shares still work without
re-adding them.

**Detailed instructions:** see "Phase 2 detailed instructions" below.

---

### Phase 3 — Multi-master sync

**Goal:** turn the seed/leech split into bidirectional sync where every
peer is both seed and leech, with file changes propagating in both
directions.

**Why this phase:** the seed/leech distinction was a Hello-World scaffold.
peerdup's actual product is multi-master — any peer edits, all peers see.
This is where "BitTorrent for sync" stops being a metaphor and starts
being real.

**Key deliverables:**
- File watcher on each share's root path (use `notify` crate).
- Per-share monotonic version counter, per peer.
- Re-create torrent + announce on local change (debounced — bunch up
  rapid changes into a single new version).
- Receive announcements from other peers, fetch new torrents, apply changes
  to local filesystem.
- Conflict detection: when two peers advance from a common ancestor
  concurrently, surface a conflict.
- Conflict strategies: LWW (last-write-wins by timestamp), rename
  (keep both, rename one), pause-and-ask (mark conflicting and stop syncing
  until resolved).
- Rename optimization: detect file moves by name+size, avoid re-transferring
  bytes when a file just moved.

**Out of scope:**
- Encryption — content still goes over the wire as plaintext for now.
- Selective sync (sync only some files in a folder).
- Versioning / file history.

**Done criteria:** two peers, shared folder. Edit a file on peer A, see it
on peer B within seconds. Edit different files on both simultaneously, both
peers converge. Edit the same file on both, conflict surfaces according to
configured strategy.

**Why this is the biggest phase:** sync is hard. The actual peerdup product
lives or dies on whether this phase ships well. Budget more time than feels
right.

---

### Phase 4 — Encryption at rest

**Goal:** files are encrypted before being torrented; only group members
with the share key can decrypt.

**Why this phase:** without encryption, anyone who learns an info-hash can
leech the share. This is the first phase that gives peerdup a real
confidentiality story.

**Key deliverables:**
- `p2panda-encryption` integration for group key derivation.
- Per-share symmetric key with epoch counter.
- Encryption layer between peerdup's file representation and librqbit's
  torrent input. Files are encrypted to a per-share-key ciphertext blob
  before `create_torrent` sees them.
- Decryption on the receive side.
- Static placeholder for key rotation triggers (real triggers come in
  Phase 5).
- Epoch tracking: each torrent records which key epoch it was encrypted
  under, so old torrents stay readable after key rotation.

**Architecture decision to make early:** file-level encryption (encrypt each
file individually before torrenting, simpler, info-hash changes when key
rotates) vs. piece-level encryption (encrypt at librqbit's piece boundary,
deeper integration but better for incremental updates). **Recommendation:**
file-level for v1. Piece-level can come later as an optimization.

**Out of scope:**
- Member-triggered key rotation (Phase 5).
- Forward secrecy beyond what `p2panda-encryption` provides by default.
- Key escrow or recovery.

**Done criteria:** two peers with the same group key see normal sync. A
third peer with the wrong key (or no key) cannot decrypt anything even if
it learns the info-hash. Rotating the key (manually triggered for now)
produces a new info-hash for new content; old content remains readable
with the old key.

---

### Phase 5 — ACL via p2panda-auth

**Goal:** real membership management. Owners and writers can grant and
revoke members. Membership is a CRDT, not a registry row.

**Why this phase:** without ACL, "the share key" is just a shared secret
known by everyone who's ever joined. Revocation is impossible — once a
peer has the key, they have it forever. ACL gives you proper membership
semantics including post-compromise security.

**Key deliverables:**
- `p2panda-auth` group per share. Owner = share creator.
- Roles: owner, writer, reader. Writers can publish new versions; readers
  can only consume.
- `peerdup share invite <id>` produces a ticket that grants a role.
- `peerdup share join <ticket>` consumes a ticket to gain access.
- `peerdup share members <id>` lists current members.
- `peerdup share revoke <id> <peer>` removes a member.
- Revocation triggers a key rotation in the `p2panda-encryption` layer
  (Phase 4 placeholder gets wired up).
- Auth state synced over the same gossip topic.

**Out of scope:**
- Capability-based granularity beyond owner/writer/reader.
- Per-file ACL (some peers can read some files, not others).
- Time-limited invitations.

**Done criteria:** four-peer scenario. Peer A creates share, invites B and
C as writers. They sync. A revokes B. New content from A and C is unreadable
to B; B's continued participation in the swarm is rejected.
Last bit becomes real in Phase 6.

---

### Phase 6a — Transport decision (spike)

**Status: decided — iroh-blobs.** The design, the research behind it and
the spike's pass/fail list are in `INTEGRATION_NOTES.md`, "Transport:
iroh-blobs". The text below is the original framing.

**Goal:** decide, in writing, how file contents move between peers, before
building more on librqbit.

**Why now:** Phase 6 is blocked on a librqbit hook (rqbit#582), Phase 10
plans NAT hole-punching "via iroh", and cross-machine sync (7.5) is broken
today because BitTorrent endpoints are announced as `127.0.0.1`. iroh,
which p2panda already runs, gives connections that are authenticated by
Ed25519 node id (the same key as the member id), NAT-traversed and relayed.
Moving bulk transfer onto iroh would give the admission gate, NAT traversal
and relay fallback in one step.

**Options to compare:**
- Keep librqbit, announce reachable addresses, and push the PeerFilter hook
  upstream (today's plan; Phase 6 as written).
- BitTorrent over iroh QUIC streams (librqbit pieces, iroh connections).
- `iroh-blobs` (content-addressed transfer over iroh) in place of librqbit.

**Done criteria:** a short design note in `INTEGRATION_NOTES.md` with the
choice, the reasons, and what it changes in 6, 7.5 and 10. Keep "upstream
hook in librqbit" as plan B if iroh is chosen.

---

### Phase 6 — Swarm admission gate (BEP-10)

**Status: replaced.** With transfer on iroh, every connection is
authenticated by node id, which is the member's identity key. The daemon's
endpoint runs p2panda-net's `ConnectionBlockList` in restrictive mode with
the union of all shares' members allowed (`src/access.rs`), so a revoked
member is refused for every protocol. The BEP-10 plan below is history.

**Goal:** the auth layer actually enforces against the BT data plane.
Revoked peers are dropped from the swarm, not just denied the new key.

**Why this phase:** until this lands, a revoked peer can still
participate in the swarm and see metadata, attempt connections, etc.,
even if they can't decrypt new content. This phase closes that gap.

**Key deliverables:**
- BEP-10 extension protocol message added to peerdup's BT exchange.
- On peer connect (incoming or outgoing), verify counterpart is a current
  member of the share via auth proof.
- Reject the BT connection if not a current member.
- librqbit hook for this: investigate whether it can be done as a
  callback / interceptor, or whether peerdup needs to fork/PR an
  extension hook upstream.

**Out of scope:**
- Hole-punching coordination (Phase 10).
- Performance optimization of the handshake.

**Done criteria:** revoked peer (from Phase 5 scenario) cannot establish
BT connections to other members. Logs on both sides show admission
denied. Existing connections to that peer are dropped.

**Risk to flag:** this phase may require upstream contribution to librqbit
to expose the right hooks. Open the conversation with ikatson early.

---

### Phase 7 — D-Bus IPC surface

**Goal:** the daemon exposes a stable API that other processes (CLI,
GNOME extension, GTK app) can call.

**Why this phase:** Phase 2's "CLI edits state files, daemon picks it up
on restart" is a placeholder. Real UX needs the CLI and the daemon to
talk live. Phase 8's Shell extension absolutely requires it (the
extension is JS in gnome-shell's process — IPC is the only path).

**Key deliverables:**
- `zbus`-based D-Bus service exposing share lifecycle, member management,
  status, events.
- Refactor CLI subcommands to talk to the daemon over D-Bus instead of
  editing files.
- Auto-spawn daemon if not running (via systemd user service, or direct
  fork).
- Stable `io.github.theronconrey.Peerdup1` interface contract — versioned,
  documented.

**Still to do (status: partial):**
- (Done: the signals `ShareStateChanged`, `Conflict`, `MemberChanged`
  and the `Status` method. "What a user sees", U2 and U3.)
- (Done: the introspection XML ships in
  `/usr/share/dbus-1/interfaces/`. "What a user sees", U3.)
- An API stability policy (what may change before and after 1.0).

The bus name is final (decided Dec 16, 2026):
`io.github.theronconrey.Peerdup1` at `/io/github/theronconrey/Peerdup1`.
It was `org.peerdup.Daemon1`, which implied owning peerdup.org; Flatpak
and Flathub want names under the app id.

**Out of scope:**
- Non-D-Bus IPC for non-Linux platforms (Phase 9).
- GraphQL or HTTP API.

**Done criteria:** all CLI commands work against a running daemon over
D-Bus. `busctl` introspection shows the API. The daemon emits signals
for share state changes that a future client can subscribe to.

---

### Phase 7.5 — Make it real across machines

**Goal:** two Fedora machines on different networks sync a share, and the
membership rules from Phase 5 actually hold.

**Why this phase:** Phases 3–5 were built and tested with every peer on one
host. Across hosts, sync doesn't work at all, and several guarantees the
README makes aren't enforced. This phase comes before the UI because a UI
would put these gaps in front of users.

**Key deliverables:**
- Announce reachable addresses, or move transfer onto iroh (Phase 6a).
- Timeouts on every fetch, run off the share's select loop, so one bad
  announce can't stall a share. *Done: 30 s connect, 300 s per blob, one
  hour per version, fetched in a task off the loop; size limits (16 MiB
  manifest, 1 GiB file) checked before transfer.*
- Signed announces: each announce signed with `identity.key` over the share,
  info-hash, version hash, clock and timestamp; only current Writers and
  Owners are applied. New versions under old key epochs are refused.
  *Done: signing, the Writer/Owner check, bounds on clocks and
  timestamps, and the key-epoch rule (`src/epochs.rs`): nothing new is
  encrypted, announced or applied under a key older than the share's
  required epoch, and the current version is re-encrypted when the key
  rotates (`tests/e2e-revoke.sh`). Members offline during a revocation
  still trust the revoked peer until they hear of it (INTEGRATION_NOTES,
  "Old keys after revocation").*
- Decrypt into a staging directory and check the version hash before
  anything is renamed into the share root. *Done: staged under
  `<root>/.peerdup/staging/`, renamed in only after every check.*
- Conflict copies (`name (conflict from <peer> <date>).ext`) instead of
  silent last-write-wins. *Done (`daemon::commit_remote`).*
- Random 32-byte share topics generated at `share-add` and carried in the
  ticket; the human-readable name becomes a label. Today's user-chosen
  topics collide and are guessable. *Done: ticket v4, `--name`
  (INTEGRATION_NOTES, "Share identity and topics"); shares made before
  keep their guessable topic until re-created.*
- Revocation cuts a revoked node's live connections, and a member of one
  share can't fetch another share's blobs. *Done (`src/access.rs`,
  `tests/e2e-isolation.sh`). A node still in another share keeps its
  connection, since iroh-gossip has no per-topic gate. Content now travels
  on a gossip topic derived from the current key epoch, so after a
  revocation it can't name the topic and only hears the share's lobby
  (rotation chunks and the rotator's Owner ops). Done: `src/topics.rs`,
  `tests/e2e-topics.sh` (INTEGRATION_NOTES, "Epoch topics").*
- Bind rotation signatures to the share (group id in the signed bytes).
  *Done (rotation signatures v2, `src/rotation.rs`).*
- Auth CRDT: process remote ops on a copy and commit only on success; cap
  the pending buffer; check the group id; check the local role before
  authoring invites or revocations. *Done: a failed op rebuilds the state
  from the log; the pending buffer is capped; ops for another group and
  invites or revocations by non-Owners are refused (`src/auth.rs`).*
- Tickets read from stdin or a file, not the command line (`/proc` and
  shell history expose them). *Done: `join` reads the ticket from standard
  input (U5).*
- Hide file names and sizes from the swarm (hashed or encrypted shadow
  paths).
- Bring Seed and Leech back through the encrypted path, or drop them.
  (They are disabled for now because they transfer plaintext.)
- A written threat model (moved here from Phase 10, since the README makes
  security claims). *Written: INTEGRATION_NOTES, "Threat model: wire-only",
  and SECURITY.md, "Who is trusted".*

**Done criteria:** tmt multihost plans on Testing Farm, run by Packit
against the Copr build: two Fedora VMs on different subnets plus one behind
NAT sync a share; a Reader's and a revoked member's changes are refused by
every peer; concurrent edits produce conflict copies; the daemon runs under
the shipped user unit (so its sandboxing is exercised) and
`tests/e2e-dbus.sh` passes.

---

### Phase 7.6 — Formats and release engineering

**Goal:** once people install from Copr, changes to formats and APIs don't
strand them.

**Key deliverables:**
- A version field on every on-disk format (`auth.log`, `keys.bin`,
  `state.json`, `share.json`) and on every gossip message, with a migration
  path.
- Replace `bincode` (unmaintained, RUSTSEC-2025-0141), which today defines
  the signed bytes and the wire and disk formats. Define the canonical
  signing bytes explicitly. This invalidates existing signatures, so it
  has to happen before 1.0. Until then, set decode size limits on
  everything that comes from peers and tickets. *Done: gossip 64 KiB,
  tickets 1 MiB, auth ops 64 KiB, `auth.log` 16 MiB, pending rotations
  1 MiB.*
- `cargo deny` (advisories, licenses, bans) in CI.
- Fuzzing (`cargo fuzz`) for the ticket, gossip and auth decoders.
- Release process: semver policy, NEWS file, signed tags, rpmautospec
  (`%autorelease`, `%autochangelog`), releases cut from tags and built by
  Packit into Copr. Later: Packit `propose_downstream`, `koji_build`,
  `bodhi_update` for Fedora proper.
- `SECURITY.md` with a response process (done) and an advisory workflow.
- `rust-version` (MSRV) in `Cargo.toml`, kept at or below the rustc in the
  oldest supported Fedora.

---

### Phase 8 — Linux UI

**Goal:** users get a desktop experience that fits GNOME, not just a
terminal.

**Why this phase:** peerdup's audience is "people who want sync that
works without a server" — many of them are not terminal-first. The
GNOME shell extension is what makes peerdup feel like a system feature
rather than an app.

**Key deliverables:**
- A GTK4 + libadwaita app as the primary UI (changed from "optional"):
  share management, member management with invite and revoke, conflict
  resolution, per-share sync state. All state over D-Bus (Phase 7).
  It is also the UI Phase 9 reuses on Windows and macOS.
- GNOME platform integration, not custom mechanisms:
  - Run in the background and start at login through the Background portal
    (`org.freedesktop.portal.Background`).
  - Notifications through the notification portal.
  - A `.desktop` file, AppStream metainfo, icons.
  - i18n with gettext from day one (CLI strings too), translations later
    through Fedora Weblate.
  - User help (Mallard or a docs site).
- GNOME Shell extension as an optional, later status indicator only.
  Extensions break with every GNOME release (every six months, which
  Fedora ships right away) and don't work on other desktops, so they
  shouldn't be the only way in.

Estimate raised from 4–6 to 6–10 weeks for the app plus integration.

**Out of scope:**
- KDE / other desktop integrations.
- Mobile.

**Done criteria:** install the app, add a share and invite a second
machine from it, see sync state change live, get a notification when a
peer joins and when a conflict copy is made. Passes the GNOME HIG basics
and `appstreamcli validate`.

---

### Phase 9 — Cross-platform packaging

**Goal:** Windows and macOS users can install peerdup.

**Why this phase:** until this lands, peerdup is "a Linux thing,"
which significantly caps the audience. The Rust consolidation makes
this dramatically more feasible than the original Python+libtorrent
stack would have allowed.

**Key deliverables:**
- Windows: x64 and arm64 builds via `cargo-xwin` or Windows runners,
  signed installer (MSI via `cargo-wix`), winget manifest.
- macOS: x64 and arm64 builds, signed and notarized `.app` bundle, dmg
  installer or Homebrew formula.
- Linux: the daemon stays an RPM (or host install), because a sandboxed
  sync engine needs `--filesystem=home`, and folders granted through the
  document portal don't suit an inotify-based watcher. The GUI can go to
  Flathub, talking to the host daemon with `--talk-name`, which needs the
  bus name under the app id (Phase 7).
- Per-platform UI choice:
  - Windows/macOS: GTK4 app (Phase 8) is the primary UI; no shell
    extension equivalent.
  - Or: native system tray + window approach using a smaller cross-platform
    toolkit. Decide before this phase starts.
- Code-signing infrastructure (Authenticode certificate for Windows,
  Apple Developer ID for macOS).

Estimate raised from 4–8 to 8–12 weeks: code signing and notarization for
two platforms is most of it.

**Out of scope:**
- Mobile platforms.
- Microsoft Store / Mac App Store distribution (these require their
  own packaging formats).

**Done criteria:** fresh Windows machine, fresh macOS machine, fresh
Linux machine. Install peerdup on each. Add the same share. Files sync
across all three.

---

### Phase 10 — Production hardening (ongoing)

**Goal:** peerdup is reliable under real-world conditions.

**Key deliverables (sequenced as discovered):**
- Hole-punching coordination via panda's iroh layer for peers behind
  NATs (replaces the BEP-55 we decided not to implement).
- Relay fallback for symmetric NATs (small self-hostable relay component).
- Telemetry: off by default, opt-in only, and always possible to turn off.
- Crash reporting: rely on systemd-coredump and ABRT, which Fedora already
  runs, rather than a custom reporter.
- Documentation: user docs, operator docs, API reference. (The threat
  model moved to Phase 7.5.)
- Privacy disclosure: say in the README and man page which third-party
  servers the daemon contacts (iroh relays, DNS/pkarr publishing), whether
  it asks the router to open ports (UPnP/NAT-PMP), and that mDNS announces
  it on every LAN it joins, with options to turn each off.
- SELinux: no policy is needed while this is a user daemon in
  `unconfined_t` with files in `$HOME`; add a run as a confined user
  (`staff_u`/`user_u`) to the test matrix.
- Performance tuning: memory usage with many shares, large folders,
  many peers.
- Migration tooling for users coming from Syncthing or other tools.
- Security audit before any "stable" release.

**Done criteria:** define when v1.0 ships. Suggested bar:
- An external security audit of the protocol and code.
- 100+ users running for a month with no data-loss bug reports.
- All Phase 1–9 deliverables landed.
- Documented security model reviewed externally.

---

### Track F — Fedora packaging (parallel)

**Done:** the RPM spec (Fedora Rust guidelines, vendored crates), Packit
builds into the `theron/peerdup` Copr project, Fedora CI on
`fedora:latest` and rawhide (rpmlint, install smoke test), Dependabot, and a
weekly upkeep check. See `CONTRIBUTING.md`.

**Toward Fedora proper (upstream-first):**
- Settle the final package name before units, the bus name, the data
  directory and the firewalld service lock in. *Decided Jan 1, 2027: the
  name is peerdup, changed before 0.1.0 (R2).* `rust-` is Fedora's prefix
  for crate library packages, and a reviewer would have questioned an
  application named `rust-peerdup`.
- Ask the Fedora Rust SIG about packaging the p2panda, iroh/n0 and librqbit
  crate stacks as `rust-*` packages. iroh is pre-1.0 and ships breaking
  releases every few weeks; that churn is the main obstacle. Contribute
  packaging-friendliness and stability requests upstream.
- Until those exist, a package review can argue vendoring as the
  guidelines' "last resort"; the spec already uses the guidelines'
  vendoring macros.
- Needs a sponsor and a committed maintainer. Leaf package: consider
  `ExcludeArch: %{ix86}`.

---

# Appendix: Phase 2 build notes (historical)

These were the step-by-step notes for Phase 2, kept for reference. Phase 2
is done; the code is the source of truth where they differ.

## Step 0 — pick a state directory

Use the `directories` crate (already commonly used in Rust) to resolve a
platform-appropriate location:

```rust
use directories::ProjectDirs;

let dirs = ProjectDirs::from("", "peerdup", "peerdup")
    .ok_or_else(|| anyhow!("can't resolve project dirs"))?;
let data_dir = dirs.data_dir();   // ~/.local/share/peerdup on Linux
let config_dir = dirs.config_dir(); // ~/.config/peerdup on Linux
```

Allow override via `--data-dir <path>` flag for testing.

## Step 1 — define on-disk layout

```
$DATA_DIR/peerdup/
├── identity.key              # 32 bytes Ed25519 private key, 0600
├── state.json                # top-level: schema_version, peer_id_hex
├── daemon.lock               # exclusive lock file (prevents two daemons)
└── shares/
    ├── <share-id>/
    │   ├── share.json        # ShareConfig (topic, root_path, role, created_at)
    │   └── librqbit-state/   # librqbit's working dir for this share
    └── <share-id>/
        ├── share.json
        └── librqbit-state/
```

`<share-id>` is `hex(blake3(topic_bytes))` truncated to 16 chars. Stable
across runs given the same topic.

## Step 2 — implement identity persistence

Replace the current `PrivateKey::new()` with load-or-create:

```rust
fn load_or_create_identity(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let bytes = std::fs::read(path)?;
        let bytes: [u8; 32] = bytes.try_into()
            .map_err(|_| anyhow!("identity.key wrong length"))?;
        Ok(PrivateKey::from_bytes(&bytes))   // verify exact API
    } else {
        let key = PrivateKey::new();
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(path, key.as_bytes())?; // verify exact API
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(key)
    }
}
```

**Verify:** `PrivateKey::from_bytes` and `as_bytes` are the actual
`p2panda-core` accessors. If not, find the equivalents.

## Step 3 — define share types

```rust
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ShareConfig {
    pub id: String,             // hex(blake3(topic))[..16]
    pub topic: String,           // human-readable, hashed for topic id
    pub root_path: PathBuf,
    pub role: ShareRole,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ShareRole {
    Seed,    // we have the source data, others fetch from us
    Leech,   // we want the data, others have it
    Sync,    // bidirectional (Phase 3 — out of scope here)
}
```

For Phase 2, only `Seed` and `Leech` exist. `Sync` is Phase 3.

`ShareConfig` is persisted as `shares/<id>/share.json`. Use
`serde_json::to_writer_pretty` for human-readability.

## Step 4 — daemon lock

Prevent two daemons running on the same data dir:

```rust
// Add to Cargo.toml: fs2 = "0.4"
use fs2::FileExt;

let lock_path = data_dir.join("daemon.lock");
let lock_file = std::fs::OpenOptions::new()
    .create(true).write(true).open(&lock_path)?;
lock_file.try_lock_exclusive()
    .map_err(|_| anyhow!("another peerdup daemon is already running"))?;
// hold lock_file for the daemon's lifetime; lock releases on drop
```

## Step 5 — restructure CLI

Replace the current top-level CLI with subcommands:

```rust
#[derive(Parser)]
#[command(name = "peerdup")]
struct Cli {
    /// Override data directory (default: $XDG_DATA_HOME/peerdup)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon: manages all configured shares until stopped.
    Serve,
    /// Add a new share (modifies state; takes effect on next daemon start).
    ShareAdd {
        #[arg(long)]
        topic: String,
        #[arg(long)]
        path: PathBuf,
        #[arg(long, value_enum)]
        role: ShareRoleArg,
    },
    /// List configured shares.
    ShareList,
    /// Remove a share.
    ShareRemove { id: String },
}
```

Phase 2 limitation, document loudly: `share-add` and `share-remove`
write to disk but do NOT notify a running daemon. Daemon must restart
to pick up changes. Phase 7 fixes this with D-Bus.

## Step 6 — daemon implementation

Pseudocode for `peerdup serve`:

```rust
async fn serve(data_dir: &Path) -> Result<()> {
    let _lock = acquire_daemon_lock(data_dir)?;
    let identity = load_or_create_identity(&data_dir.join("identity.key"))?;
    tracing::info!(peer_id = %identity.public_key(), "daemon starting");

    // Bring up panda layer (same as Hello-World).
    let address_book = AddressBook::builder().spawn().await?;
    let endpoint = Endpoint::builder(address_book.clone())
        .private_key(identity).spawn().await?;
    let _mdns = MdnsDiscovery::builder(/* ... */).spawn().await?;
    let _discovery = Discovery::builder(/* ... */).spawn().await?;
    let gossip = Gossip::builder(/* ... */).spawn().await?;

    // One librqbit Session for the whole daemon — librqbit can manage
    // multiple torrents in one session.
    let session = create_session(data_dir).await?;

    // Load all configured shares from disk.
    let configs = load_share_configs(&data_dir.join("shares"))?;
    tracing::info!(count = configs.len(), "loaded shares");

    // Spawn one task per share.
    let mut tasks = JoinSet::new();
    for config in configs {
        let share_task = run_share(
            config,
            session.clone(),
            gossip.clone(),
            data_dir.to_path_buf(),
        );
        tasks.spawn(share_task);
    }

    // Wait for shutdown signal or any task crash.
    tokio::select! {
        _ = shutdown_signal() => {
            tracing::info!("shutdown requested");
        }
        Some(result) = tasks.join_next() => {
            tracing::error!(?result, "share task exited unexpectedly");
        }
    }

    tasks.shutdown().await;
    Ok(())
}

async fn run_share(
    config: ShareConfig,
    session: Arc<Session>,
    gossip: Gossip,
    data_dir: PathBuf,
) -> Result<()> {
    let topic = TopicId::from(Hash::new(config.topic.as_bytes()));
    match config.role {
        ShareRole::Seed => seed_loop(config, session, gossip, topic).await,
        ShareRole::Leech => leech_loop(config, session, gossip, topic, data_dir).await,
        ShareRole::Sync => Err(anyhow!("Sync role is not implemented in Phase 2")),
    }
}
```

The seed/leech functions are mostly the existing code from Phase 1, but:
- Seed announces forever, doesn't return.
- Leech, after `Download completed`, switches to seeding mode (re-announce
  the same torrent so other peers can join from us). For Phase 2 this is
  optional; the simplest version just exits the leech loop after completion.
  Document the choice in INTEGRATION_NOTES.

## Step 7 — restart recovery

The trick is that librqbit handles its own resume data. When you call
`session.add_torrent` for a torrent it has seen before (matching info-hash),
it should resume rather than restart. Verify this is true; if not, peerdup
needs to track "have we already added this torrent" itself.

The expected restart flow:
1. Daemon stops, `daemon.lock` released.
2. librqbit's working dir under `shares/<id>/librqbit-state/` retains
   resume data.
3. Daemon starts, loads share configs.
4. For each share, `run_share` calls `add_torrent`; librqbit picks up
   from where it left off.
5. Gossip rejoins the topic; announcements resume.

## Step 8 — graceful shutdown

```rust
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).unwrap();
        let mut int = signal(SignalKind::interrupt()).unwrap();
        tokio::select! {
            _ = term.recv() => {},
            _ = int.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
    }
}
```

On shutdown, allow each share task a few seconds to flush state, then
hard-cancel.

## Step 9 — testing protocol

Manual end-to-end test that proves the milestone:

```bash
# Setup two data dirs to simulate two peers on one machine
export PEER_A=/tmp/peerdup-test-a
export PEER_B=/tmp/peerdup-test-b
rm -rf $PEER_A $PEER_B

# Create source data
mkdir -p /tmp/peerdup-source
echo "alpha" > /tmp/peerdup-source/file1.txt
echo "beta"  > /tmp/peerdup-source/file2.txt

# Add share on peer A as seeder
./target/debug/peerdup --data-dir $PEER_A share-add \
    --topic demo --path /tmp/peerdup-source --role seed

# Add share on peer B as leecher, writing to a different output dir
./target/debug/peerdup --data-dir $PEER_B share-add \
    --topic demo --path /tmp/peerdup-output-b --role leech

# Start daemon A, then B (in separate terminals)
./target/debug/peerdup --data-dir $PEER_A serve
./target/debug/peerdup --data-dir $PEER_B serve

# Verify B got the files
diff -r /tmp/peerdup-source /tmp/peerdup-output-b

# Stop both daemons (Ctrl-C). Restart both.
# Verify they come back up without re-adding shares.
# Verify INTEGRATION_NOTES gets a note about whether librqbit resumed
# cleanly or had to re-fetch.

# Add a second share on both, repeat. Verify both work concurrently.
```

## Step 10 — done criteria checklist

Tick all of these before declaring Phase 2 done:

- [ ] Identity persists across restarts (same peer ID after stop/start)
- [ ] `share-add` writes a valid `share.json` to disk
- [ ] `share-list` reads and displays configured shares
- [ ] `share-remove` deletes a share's directory
- [ ] `serve` starts, loads all configured shares, runs them concurrently
- [ ] Two daemons cannot run on the same `data_dir` (lock works)
- [ ] Daemon shuts down cleanly on SIGTERM / Ctrl-C
- [ ] Daemon restart resumes shares without re-adding them
- [ ] Multi-share works: two shares on the same daemon don't interfere
- [ ] `INTEGRATION_NOTES.md` updated with: librqbit resume behavior,
      identity API actual names, any gotchas found

## What to flag back to the next agent

After Phase 2 ships, the next agent (Phase 3, multi-master sync) will
want answers to:

1. Does librqbit support adding files to an existing torrent, or do
   changes always require a new torrent (new info-hash)? This determines
   how change detection works.
2. What's the latency from "file changes on disk" to "torrent re-created
   and announced"? If high, the file watcher needs aggressive debouncing.
3. Does librqbit emit events for torrent state changes (started, paused,
   completed, peer connected) that we can subscribe to? Phase 7's D-Bus
   signals will need this.

Note these in `INTEGRATION_NOTES.md` as you discover them, even if they
don't block Phase 2.

---

# Notes on this roadmap

The phasing above is a best guess made before Phase 2 has happened.
Reality will reveal that some phases are smaller than expected and others
are larger. The order is more confident than the sizes — Phase 5 must
follow Phase 4 because revocation needs encryption to mean anything;
Phase 6 must follow Phase 5 because admission needs ACL to check against;
Phase 7 must follow Phase 6 because the IPC surface needs the operations
it exposes to actually exist.

Phases 8 and 9 can be partly parallelized once Phase 7 is in. Phase 10
runs continuously alongside everything from Phase 5 onward.

If at any phase boundary the next phase looks bigger than the budget
estimate above by 2x or more, stop and reconsider scope before proceeding.
