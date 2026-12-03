#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Epoch-derived gossip topics (INTEGRATION_NOTES.md, "Epoch topics"), with
# three daemons on one host. A owns shares X and Y; B is a Writer of both;
# C is a Writer of X. A runs on a private D-Bus session bus, so it can
# revoke while it runs.
#
#   1. C goes offline: it will lag behind a rotation.
#   2. A revokes B from X. B is still a member of Y, so A keeps its
#      connection, and B's daemon (which isn't told) stays on X's old
#      topics. A moves X's content to the new key's topic.
#   3. From B's log (a test-only hook, the topic-test-hooks feature, which
#      the RPM never has): after the move, B receives no announce,
#      presence or settings of X, though A edits X; only the lobby's
#      rotation chunks and auth ops. Y still syncs with B.
#   4. C comes back on the old epoch, gets the rotation on the lobby,
#      moves to the new content topic and syncs A's edit. After that B
#      hears nothing of X's content from C either.
#
# Needs dbus-daemon and a build with --features topic-test-hooks.
# Usage: tests/e2e-topics.sh [path/to/rust-peerdup]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$REPO_ROOT/target/debug/rust-peerdup}"
[ -x "$BIN" ] || { echo "no binary at $BIN" >&2; exit 1; }
command -v dbus-daemon >/dev/null 2>&1 \
    || { echo "dbus-daemon is required (dnf install dbus-daemon)" >&2; exit 1; }

SCRATCH="$(mktemp -d /tmp/peerdup-e2e-topics.XXXXXX)"
TIMEOUT="${PEERDUP_E2E_TIMEOUT:-90}"
QUIET="${PEERDUP_E2E_QUIET:-40}"   # how long "never arrives" is watched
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
# The id of the share of daemon $1 whose folder is $2 (share-list: ID ROLE NAME PATH).
id_of() { pd "$1" share-list | awk -v p="$2" 'NR > 1 && $4 == p {print $1}'; }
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

info "A makes X and Y; B joins both, C joins X"
for r in a-x a-y b-x b-y c-x; do mkdir -p "$(root "$r")"; done
echo "x from A" > "$(root a-x)/x.txt"
echo "y from A" > "$(root a-y)/y.txt"
pd a share-add --name x --path "$(root a-x)" --role sync >/dev/null
pd a share-add --name y --path "$(root a-y)" --role sync >/dev/null
X="$(id_of a "$(root a-x)")"; Y="$(id_of a "$(root a-y)")"
[ -n "$X" ] && [ -n "$Y" ] || fail "no share ids (X=$X Y=$Y)"
pub_b="$(pd b whoami)"; pub_c="$(pd c whoami)"
pd a share-invite "$X" "$pub_b" --auth-role writer 2>/dev/null | pd b share-join - --path "$(root b-x)" >/dev/null
pd a share-invite "$Y" "$pub_b" --auth-role writer 2>/dev/null | pd b share-join - --path "$(root b-y)" >/dev/null
pd a share-invite "$X" "$pub_c" --auth-role writer 2>/dev/null | pd c share-join - --path "$(root c-x)" >/dev/null
ok "X=$X Y=$Y"

# Messages of share $2 that daemon $1 received with kind $3 (test hook).
# (tracing quotes the kind: kind="announce".)
heard() { lines "$1" "test hook: gossip message received" "share_id=$2" | grep -E -- "kind=\"?$3\"?( |\$)" | grep -c . || true; }
# X's content (announce, presence, settings) that daemon $1 received.
x_content() { echo $(( $(heard "$1" "$X" announce) + $(heard "$1" "$X" presence) + $(heard "$1" "$X" settings) )); }

start_a; start b; start c
wait_for "A registers on its session bus" grep -q "registered on session bus" "$SCRATCH/a.log"
wait_for "X's file reaches B" has b-x "x from A" x.txt
wait_for "X's file reaches C" has c-x "x from A" x.txt
wait_for "Y's file reaches B" has b-y "y from A" y.txt
b_hears_x() { [ "$(x_content b)" -gt 0 ]; }
wait_for "B's test hook logs X's content (a build with topic-test-hooks)" b_hears_x
plain b | grep -F "test hook" | grep -F "share_id=$X" | head -1 | cut -c1-200 | sed 's/^/    /'

info "C goes offline; A revokes B from X while it runs (over D-Bus)"
kill -TERM "${PID[c]}"; wait "${PID[c]}" 2>/dev/null || true; unset 'PID[c]'
viabus share-revoke "$X" "$pub_b" >/dev/null || fail "revoking B from X over D-Bus failed"
a_moved() { [ "$(count a "moved the share's gossip to the new key's content topic" "$X")" -gt 0 ]; }
wait_for "A moves X to the new key's content topic" a_moved
lines a "moved the share's gossip" "$X" | head -1 | cut -c1-200 | sed 's/^/    /'
# Anything A sent on the old topic was sent before the move; let it land.
sleep 3
b_before="$(x_content b)"
lobby_before="$(heard b "$X" key-rotation)"
echo "x after revoking B" > "$(root a-x)/x2.txt"
published() { [ "$(count a "local change detected" "$X")" -ge 1 ]; }
wait_for "A publishes its edit to X" published
b_heard_x() { exists b-x x2.txt || [ "$(x_content b)" -gt "$b_before" ]; }
never "B receives an announce, presence or settings of X" b_heard_x
[ "$(heard b "$X" key-rotation)" -gt "$lobby_before" ] \
    || fail "B heard no rotation chunk on X's lobby: is the lobby joined?"
ok "B still hears X's lobby (rotation chunks sealed to others)"
plain b | grep -F "test hook" | grep -F "share_id=$X" | grep -F "topic=lobby" | tail -1 | cut -c1-200 | sed 's/^/    /'
a_cut_b() { [ "$(count a "no longer a member of any share" "node=$pub_b")" -gt 0 ]; }
a_cut_b && fail "A cut B off although B is still a member of Y"
echo "y again" > "$(root a-y)/y2.txt"
wait_for "Y still syncs with B" has b-y "y again" y2.txt

info "C comes back on the old key and catches up through the lobby"
start c
c_lobby() { [ "$(heard c "$X" key-rotation)" -gt 0 ]; }
wait_for "C receives the rotation on X's lobby" c_lobby
c_key() { [ "$(count c "installed rotated key" "$X")" -gt 0 ]; }
wait_for "C installs the rotated key" c_key
c_moved() { [ "$(count c "moved the share's gossip to the new key's content topic" "$X")" -gt 0 ]; }
wait_for "C moves to the new content topic" c_moved
wait_for "A's edit reaches C" has c-x "x after revoking B" x2.txt
sleep 3
b_after_c="$(x_content b)"
info "B heard $((b_after_c - b_before)) X content message(s) from C while C lagged (it didn't know of the revocation yet)"
echo "x after C caught up" > "$(root a-x)/x3.txt"
wait_for "the next edit reaches C" has c-x "x after C caught up" x3.txt
b_heard_x_again() { exists b-x x3.txt || [ "$(x_content b)" -gt "$b_after_c" ]; }
never "B receives X's content from anyone after C caught up" b_heard_x_again

for p in a b c; do
    kill -0 "${PID[$p]}" 2>/dev/null || fail "daemon ${p^^} exited early"
done
ok "all three daemons still running"
info "e2e-topics passed"
