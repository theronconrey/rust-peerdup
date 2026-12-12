#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Members leave a share on their own, with four daemons on one host:
# A is the Owner, B a Writer, C and D Readers.
#
#   1. B also has a share whose auth.log no longer replays: B starts
#      anyway, logs one error naming that share, lists it as broken, and
#      syncs the main share as usual.
#   2. C runs share-leave (direct mode) while A and B run. C's share state
#      is replaced by a tombstone and share-list shows it as leaving. A
#      applies the leave and rotates the key (it is the only Owner, so the
#      designated rotator); B installs it. A's members-only gate then cuts
#      C with a reason naming the share, which is C's proof: its tombstone
#      goes. C keeps its files.
#   3. B edits, and A applies the edit under the new epoch.
#   4. D leaves while every other member is offline. Its tombstone stays,
#      across a restart, for as long as nobody can confirm it. A comes
#      back, receives the leave, rotates again, and D's tombstone goes; B
#      comes back and installs the new key.
#   5. Neither leaver gets anything new.
#   6. The only Owner can't leave.
#
# Usage: tests/e2e-leave.sh [path/to/rust-peerdup]   (default: target/debug)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$REPO_ROOT/target/debug/rust-peerdup}"
[ -x "$BIN" ] || { echo "no binary at $BIN" >&2; exit 1; }

SCRATCH="$(mktemp -d /tmp/peerdup-e2e-leave.XXXXXX)"
TIMEOUT="${PEERDUP_E2E_TIMEOUT:-90}"
QUIET="${PEERDUP_E2E_QUIET:-20}"   # how long "never happens" is watched
declare -A PID

ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() {
    printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2
    for p in a b c d; do
        echo "---- daemon ${p^^} log (tail) ----" >&2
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
start() { pd "$1" serve --no-dbus >>"$SCRATCH/$1.log" 2>&1 & PID[$1]=$!; }
stop() {
    [ -n "${PID[$1]:-}" ] || return 0
    kill -TERM "${PID[$1]}" 2>/dev/null || true
    wait "${PID[$1]}" 2>/dev/null || true
    unset "PID[$1]"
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
# A daemon's log without colour codes.
plain_log() { sed -e 's/\x1b\[[0-9;]*m//g' "$SCRATCH/$1.log" 2>/dev/null; }
logged() { plain_log "$1" | grep -q "$2"; }
count_logged() { plain_log "$1" | grep -c "$2" || true; }

tombstone() { test -e "$(data "$1")/leaving/$share/tombstone.json"; }
tomb_gone() { ! tombstone "$1"; }
listed_leaving() { pd "$1" share-list | grep " $share " | grep -q "leaving (waiting to reach a member)"; }
dropped() { local m; m="$(pd "$1" share-members "$share")" && ! grep -q "$2" <<<"$m"; }

export RUST_LOG="${RUST_LOG:-rust_peerdup=info}"

info "A creates a share and invites B (writer), C and D (readers)"
mkdir -p "$(root a)" "$(root b)" "$(root c)" "$(root d)" "$(root b2)"
echo "hello from A" > "$(root a)/hello.txt"
pd a share-add --name "e2e-leave-$$-$RANDOM" --path "$(root a)" --role sync >/dev/null
share="$(pd a share-list | awk 'NR>1 {print $2; exit}')"
pub_b="$(pd b whoami)"; pub_c="$(pd c whoami)"; pub_d="$(pd d whoami)"
pd a share-invite "$share" "$pub_b" --auth-role writer 2>/dev/null | pd b share-join - --path "$(root b)" >/dev/null
pd a share-invite "$share" "$pub_c" --auth-role reader 2>/dev/null | pd c share-join - --path "$(root c)" >/dev/null
pd a share-invite "$share" "$pub_d" --auth-role reader 2>/dev/null | pd d share-join - --path "$(root d)" >/dev/null
ok "share $share: A owner, B writer, C and D readers"

info "B also has a share whose auth.log no longer replays"
pd b share-add --name "broken-$$" --path "$(root b2)" --role sync >/dev/null
bad="$(pd b share-list | awk -v p="$(root b2)" 'NR>1 && $4==p {print $2}')"
[ -n "$bad" ] || fail "no id for B's second share"
printf 'not an auth log' > "$(data b)/shares/$bad/auth.log"
pd b share-list | grep " $bad " | grep -q broken || fail "share-list doesn't show $bad as broken"
pd b share-list | grep " $share " | grep -q " sync " || fail "share-list doesn't show the main share as sync"
ok "share-list shows $bad as broken and the main share as usual"

start a; start b; start c; start d
wait_for "A's file reaches B" has b "hello from A" hello.txt
wait_for "A's file reaches C" has c "hello from A" hello.txt
wait_for "A's file reaches D" has d "hello from A" hello.txt
b_broken_errors() { plain_log b | grep " ERROR " | grep -c "$bad" || true; }
[ "$(b_broken_errors)" = 1 ] || fail "B logged $(b_broken_errors) errors for $bad; want 1"
plain_log b | grep " ERROR " | grep "$bad" | grep -q "share-remove" \
    || fail "B's error for $bad doesn't say what to do"
plain_log b | grep " ERROR " | grep "$bad" | cut -c1-240 | sed 's/^/    /'
ok "B logged one error naming $bad and runs the main share"

info "C leaves while A and B are online"
stop c
pd c share-leave "$share" >/dev/null
tombstone c || fail "share-leave left no tombstone"
test -e "$(data c)/shares/$share" && fail "C's share state is still there"
listed_leaving c || fail "share-list doesn't show the share as leaving"
has c "hello from A" hello.txt || fail "C's files are gone"
ok "C has only a tombstone, listed as leaving; its files stay"
start c

wait_for "A learns that C left" dropped a "$pub_c"
wait_for "A rotates the key for the remaining members" logged a "a member left: rotated the share key"
plain_log a | grep -m1 "a member left: rotated the share key" | cut -c1-220 | sed 's/^/    /'
b_has_epoch() { plain_log b | grep "installed rotated key" | grep -q "epoch=$1"; }
wait_for "B installs the epoch-2 key" b_has_epoch 2
wait_for "a member confirms C's leave and C's tombstone goes" tomb_gone c
logged c "the leave reached a member" || fail "C did not log the confirmation"
plain_log c | grep -m1 "the leave reached a member" | cut -c1-220 | sed 's/^/    /'
has c "hello from A" hello.txt || fail "C's copy of the files is gone"
ok "C's files stay in its share folder"

info "B (writer) edits after the rotation"
echo "from B after C left" >> "$(root b)/hello.txt"
wait_for "B's edit reaches A" has a "from B after C left" hello.txt
a_applied_epoch() { plain_log a | grep "applied remote version" | grep -q "epoch=$1"; }
wait_for "A applied B's edit under epoch 2" a_applied_epoch 2

info "D leaves while every other member is offline"
stop a; stop b
stop d
pd d share-leave "$share" >/dev/null
tombstone d || fail "share-leave left no tombstone for D"
start d
never "D's tombstone goes while no member is online" tomb_gone d
listed_leaving d || fail "share-list doesn't show D's share as leaving"
stop d; start d
sleep 5
tombstone d || fail "D's tombstone did not survive a restart"
ok "D's tombstone waits, across a restart"

info "A comes back"
start a
wait_for "A learns that D left" dropped a "$pub_d"
a_rotated_to_3() { plain_log a | grep "a member left: rotated the share key" | grep -q "epoch=3"; }
wait_for "A rotates to epoch 3" a_rotated_to_3
wait_for "A confirms D's leave and D's tombstone goes" tomb_gone d
logged d "the leave reached a member" || fail "D did not log the confirmation"
has d "hello from A" hello.txt || fail "D's copy of the files is gone"

info "B comes back"
start b
wait_for "B installs the epoch-3 key" b_has_epoch 3
echo "from B after D left" >> "$(root b)/hello.txt"
wait_for "A applied B's edit under epoch 3" a_applied_epoch 3

info "A adds a file after both left"
echo "after C and D left" > "$(root a)/after-leave.txt"
wait_for "the new file reaches B" exists b after-leave.txt
never "the new file reaches C or D" bash -c "test -e '$(root c)/after-leave.txt' || test -e '$(root d)/after-leave.txt'"

info "The only Owner can't leave"
stop a
if pd a share-leave "$share" >"$SCRATCH/a-leave.out" 2>&1; then
    fail "A, the only Owner, was allowed to leave"
fi
grep -q "only Owner" "$SCRATCH/a-leave.out" \
    || { cat "$SCRATCH/a-leave.out" >&2; fail "no clear error for the only Owner's leave"; }
sed 's/^/    /' "$SCRATCH/a-leave.out" | head -4
tombstone a && fail "a refused leave wrote a tombstone"
pd a share-members "$share" | grep -q "owner" || fail "A is no longer listed as the Owner"
ok "A's leave was refused and A is still the Owner"

kill -0 "${PID[b]}" 2>/dev/null || fail "daemon B exited early"
for p in a b c d; do
    if plain_log "$p" | grep -E " ERROR |MessageTooLarge|gossip publish" | grep -v "$bad"; then
        fail "daemon ${p^^} logged an error"
    fi
done
ok "no errors in any log but B's broken share"
info "e2e-leave passed"
