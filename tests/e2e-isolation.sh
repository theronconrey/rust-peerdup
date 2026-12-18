#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Per-share isolation and live revocation, with three daemons on one host.
# A owns two shares, X named "photos" and Y named "albums"; B is a Writer
# of both and C a Writer of Y only. C also makes a share of its own named
# "photos", like A's X. (One machine keeps its share names apart, so the
# two "photos" are on two machines, which is where the same name turns up
# in practice.) A runs on a private D-Bus session bus, so it can revoke
# while it runs, as a desktop daemon does.
#
#   1. Names are labels: A's "photos" and C's "photos" have different
#      ids, and C's never hears from A's (with topics derived from the
#      name, it had X's id and topic). On one machine a name in use is
#      refused for a new share, and a joined share can be given another.
#   2. X's files reach B; Y's reach B and C.
#   3. A revokes B from Y while everything runs. B is still a member of
#      X, so A keeps its connection (iroh-gossip has no per-topic gate;
#      INTEGRATION_NOTES.md, "Members-only connections"), but Y's content
#      now travels on the new key's topic, which B can't name ("Epoch
#      topics"): B never hears of Y's new version, which reaches C. X
#      still syncs with B. (A's blob gate would refuse B anyway; that has
#      unit tests in access.rs.)
#   4. A revokes B from X too. B is in none of A's shares now, so A
#      closes B's live connections at once (logged, with how many), and B
#      gets no gossip after that: A's next edit to X never reaches B, and
#      B logs no announce for it.
#
# Needs dbus-daemon. Usage: tests/e2e-isolation.sh [path/to/rust-peerdup]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$REPO_ROOT/target/debug/rust-peerdup}"
[ -x "$BIN" ] || { echo "no binary at $BIN" >&2; exit 1; }
command -v dbus-daemon >/dev/null 2>&1 \
    || { echo "dbus-daemon is required (dnf install dbus-daemon)" >&2; exit 1; }

SCRATCH="$(mktemp -d /tmp/peerdup-e2e-isolation.XXXXXX)"
TIMEOUT="${PEERDUP_E2E_TIMEOUT:-90}"
QUIET="${PEERDUP_E2E_QUIET:-20}"   # how long "never arrives" is watched
BUS="unix:path=$SCRATCH/bus"
declare -A PID

ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() {
    printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2
    for p in a b c bus; do
        echo "---- ${p} log (tail) ----" >&2
        tail -n 40 "$SCRATCH/$p.log" >&2 2>/dev/null || true
    done
    exit 1
}

cleanup() {
    set +e
    for p in "${!PID[@]}"; do kill -TERM "${PID[$p]}" 2>/dev/null; done
    for p in "${!PID[@]}"; do wait "${PID[$p]}" 2>/dev/null; done
    if [ -n "${KEEP_SCRATCH:-}" ]; then echo "kept $SCRATCH"; else rm -rf "$SCRATCH"; fi
}
trap cleanup EXIT INT TERM

data() { echo "$SCRATCH/data-$1"; }
root() { echo "$SCRATCH/share-$1"; }
pd() { local p="$1"; shift; "$BIN" --data-dir "$(data "$p")" "$@"; }
# A client command through A's running daemon, over the private bus.
viabus() { DBUS_SESSION_BUS_ADDRESS="$BUS" "$BIN" "$@"; }
start() { pd "$1" serve --no-dbus >>"$SCRATCH/$1.log" 2>&1 & PID[$1]=$!; }
start_a() {
    DBUS_SESSION_BUS_ADDRESS="$BUS" \
        RUST_LOG="rust_peerdup=info,p2panda_net::iroh_endpoint::authoriser=warn" \
        "$BIN" --data-dir "$(data a)" serve >>"$SCRATCH/a.log" 2>&1 &
    PID[a]=$!
}

wait_for() {
    local what="$1"; shift
    local deadline=$((SECONDS + TIMEOUT))
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || fail "timed out after ${TIMEOUT}s: $what"
        sleep 1
    done
    ok "$what"
}

# never <description> <command...>: the command must stay false for $QUIET s.
never() {
    local what="$1"; shift
    local deadline=$((SECONDS + QUIET))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if "$@" >/dev/null 2>&1; then fail "it happened: $what"; fi
        sleep 1
    done
    ok "for ${QUIET}s, never: $what"
}

has() { grep -q "$2" "$(root "$1")/$3" 2>/dev/null; }
exists() { test -e "$(root "$1")/$2"; }
# The id of the share of daemon $1 whose folder is $2 (share-list: NAME ID ROLE PATH).
id_of() { pd "$1" share-list | awk -v p="$2" 'NR > 1 && $4 == p {print $2}'; }
# Daemon $1's log without colour codes (tracing colours field names).
plain() { sed -e 's/\x1b\[[0-9;]*m//g' "$SCRATCH/$1.log" 2>/dev/null; }
# Log lines of daemon $1 that contain both $2 and $3.
lines() { plain "$1" | grep -F -- "$2" | grep -F -- "$3" || true; }
count() { lines "$@" | grep -c . || true; }

export RUST_LOG="${RUST_LOG:-rust_peerdup=info}"

info "A private session bus for A"
cat >"$SCRATCH/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>$BUS</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
EOF
dbus-daemon --config-file="$SCRATCH/bus.conf" --nofork --nopidfile >"$SCRATCH/bus.log" 2>&1 &
PID[bus]=$!
wait_for "the bus listens" test -S "$SCRATCH/bus"

info "A makes X (photos) and Y (albums); B joins both, C joins Y"
for r in a-x a-y b-x b-y c-y c-z; do mkdir -p "$(root "$r")"; done
echo "x from A" > "$(root a-x)/x.txt"
echo "y from A" > "$(root a-y)/y.txt"
pd a share-add --name photos --path "$(root a-x)" --role sync >/dev/null
if pd a share-add --name photos --path "$(root a-y)" --role sync >"$SCRATCH/dup.out" 2>&1; then
    fail "A was given a second share named photos"
fi
grep -q "already has a share named" "$SCRATCH/dup.out" || { cat "$SCRATCH/dup.out"; fail "wrong error for a name in use"; }
pd a share-add --name albums --path "$(root a-y)" --role sync >/dev/null
X="$(id_of a "$(root a-x)")"; Y="$(id_of a "$(root a-y)")"
[ -n "$X" ] && [ -n "$Y" ] || fail "no share ids (X=$X Y=$Y)"
[ "$X" != "$Y" ] || fail "A's two shares got the same id $X"
pub_b="$(pd b whoami)"; pub_c="$(pd c whoami)"
pd a share-invite "$X" "$pub_b" --auth-role writer 2>/dev/null | pd b share-join - --path "$(root b-x)" >/dev/null
pd a share-invite "$Y" "$pub_b" --auth-role writer 2>/dev/null | pd b share-join - --path "$(root b-y)" >/dev/null
# C calls Y something of its own; the name is only C's label for it.
pd a share-invite "$Y" "$pub_c" --auth-role writer 2>/dev/null | pd c share-join - --path "$(root c-y)" --name from-a >/dev/null
[ "$(id_of c "$(root c-y)")" = "$Y" ] || fail "C's copy of Y doesn't have Y's id"
pd c share-members from-a | grep -q "$pub_c" || fail "C can't name Y by the name it gave it"
echo "C's own photos" > "$(root c-z)/own.txt"
pd c share-add --name photos --path "$(root c-z)" --role sync >/dev/null
Z="$(id_of c "$(root c-z)")"
[ -n "$Z" ] && [ "$Z" != "$X" ] && [ "$Z" != "$Y" ] || fail "C's own photos share has id $Z"
ok "A's photos and C's photos have two ids: X=$X, C's own Z=$Z (Y=$Y)"
for p in a c; do
    perms="$(stat -c %a "$(data "$p")"/shares/*/share.json | sort -u)"
    [ "$perms" = 600 ] || fail "${p^^}'s share.json files are mode $perms, not 600"
done
ok "share.json (it holds the topic secret) is 0600"

start_a; start b; start c
wait_for "A registers on its session bus" grep -q "registered on session bus" "$SCRATCH/a.log"
# The interface file that ships is what this daemon answers. To update it:
# rust-peerdup dbus-interface > dbus-1/io.github.theronconrey.Peerdup1.xml
viabus dbus-interface >"$SCRATCH/interface.xml" || fail "dbus-interface failed"
SHIPPED="$(dirname "$0")/../dbus-1/io.github.theronconrey.Peerdup1.xml"
if [ -f "$SHIPPED" ]; then
    if ! diff -u "$SHIPPED" "$SCRATCH/interface.xml"; then
        echo "---- the daemon's interface, in full ----"
        cat "$SCRATCH/interface.xml"
        echo "---- end ----"
        fail "dbus-1/io.github.theronconrey.Peerdup1.xml is not the daemon's interface"
    fi
    ok "the shipped interface file is the daemon's interface"
fi
wait_for "X's file reaches B" has b-x "x from A" x.txt
wait_for "Y's file reaches B" has b-y "y from A" y.txt
wait_for "Y's file reaches C" has c-y "y from A" y.txt
# `status` over D-Bus: X has one other member (B), Y two (B and C), all
# online, and nothing is moving.
a_status() { viabus status | grep -Eq "^$1 +synced +$2 "; }
wait_for "A's status: photos synced, 1 of 1 online" a_status photos "1 of 1"
wait_for "A's status: albums synced, 2 of 2 online" a_status albums "2 of 2"
# `watch` starts with where each share stands, then follows the signals.
viabus watch >"$SCRATCH/watch.out" 2>&1 & PID[watch]=$!
wait_for "watch shows where A's shares stand" grep -Eq "^[0-9:]{8} photos: synced\$" "$SCRATCH/watch.out"
viabus status | grep -E "^photos " | grep -q " $(root a-x)\$" || { viabus status; fail "status doesn't end with the folder"; }
z_hears_a() { exists c-z x.txt || exists c-z y.txt || [ "$(count c "received remote announce" "$Z")" -gt 0 ]; }
never "anything of A's shares reaches C's own photos share" z_hears_a

info "A pauses photos: no files move either way until it resumes"
viabus share-pause photos >/dev/null || fail "pausing photos over D-Bus failed"
a_state() { viabus status | grep -Eq "^$1 +$2 "; }
wait_for "A's status says photos is paused" a_state photos paused
wait_for "watch says photos is paused" grep -Eq "^[0-9:]{8} photos: paused\$" "$SCRATCH/watch.out"
a_state albums synced || fail "pausing photos changed albums"
echo "from A while paused" > "$(root a-x)/paused-a.txt"
echo "from B while A is paused" > "$(root b-x)/paused-b.txt"
paused_moved() { exists b-x paused-a.txt || exists a-x paused-b.txt; }
never "a paused share sends or fetches a file" paused_moved
viabus share-resume photos >/dev/null || fail "resuming photos over D-Bus failed"
wait_for "what A changed while paused reaches B" has b-x "from A while paused" paused-a.txt
wait_for "what B changed meanwhile reaches A" has a-x "from B while A is paused" paused-b.txt
wait_for "A's status says photos is synced again" a_status photos "1 of 1"
ok "a paused share moved nothing; resumed, both sides have both files"

info "A revokes B from Y while it runs (over D-Bus)"
heard_y_before="$(count b "received remote announce" "$Y")"
viabus share-revoke "$Y" "$pub_b" >/dev/null || fail "revoking B from Y over D-Bus failed"
viabus share-members "$Y" | grep -q "$pub_b" && fail "B is still a member of Y"
ok "B is no longer a member of Y"
wait_for "watch says B was removed from albums" \
    grep -Eq "^[0-9:]{8} albums: ${pub_b:0:8} was removed\$" "$SCRATCH/watch.out"
grep -q "photos: ${pub_b:0:8} was removed" "$SCRATCH/watch.out" && fail "watch says B was removed from photos too"
echo "y after revoking B" > "$(root a-y)/y2.txt"
wait_for "Y's new file reaches C" has c-y "y after revoking B" y2.txt
a_moved_y() { [ "$(count a "moved the share's gossip to the new key's content topic" "$Y")" -gt 0 ]; }
wait_for "A moves Y to the new key's content topic" a_moved_y
b_heard_y() { exists b-y y2.txt || [ "$(count b "received remote announce" "$Y")" -gt "$heard_y_before" ]; }
never "B hears of Y's new version" b_heard_y
a_cut_b() { [ "$(count a "no longer a member of any share" "node=$pub_b")" -gt 0 ]; }
a_cut_b && fail "A cut B off although B is still a member of X"
ok "A kept B's connection: B is still a member of X"
echo "x again" > "$(root a-x)/x2.txt"
wait_for "X still syncs with B" has b-x "x again" x2.txt

info "A revokes B from X too: B is in none of A's shares"
heard_before="$(count b "received remote announce" "$X")"
blocked_before="$(count a "blocked" "connection attempt")"
viabus share-revoke "$X" "$pub_b" >/dev/null || fail "revoking B from X over D-Bus failed"
wait_for "A cuts B off" a_cut_b
cut_line="$(lines a "no longer a member of any share" "node=$pub_b" | head -1)"
echo "$cut_line" | cut -c1-220 | sed 's/^/    /'
echo "$cut_line" | grep -qE "closed=[1-9]" || fail "A had no live connection to B to close"
ok "A closed B's live connections"

echo "x after revoking B" > "$(root a-x)/x3.txt"
published() { [ "$(count a "local change detected" "$X")" -ge 2 ]; }
wait_for "A publishes its edit to X" published
b_heard() { exists b-x x3.txt || [ "$(count b "received remote announce" "$X")" -gt "$heard_before" ]; }
never "B hears of A's edit to X" b_heard
blocked_after="$(count a "blocked" "connection attempt")"
info "A refused $((blocked_after - blocked_before)) connection attempt(s) since (B's, and A's own to B)"

for p in a b c; do
    kill -0 "${PID[$p]}" 2>/dev/null || fail "daemon ${p^^} exited early"
done
ok "all three daemons still running"
info "e2e-isolation passed"
