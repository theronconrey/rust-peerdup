#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Idle members are removed by an Owner's daemon, with three daemons on one
# host: A is the Owner, B a Writer, C a Reader.
#
#   1. A creates the share with an idle timeout; B and C see it when they
#      join (share-join prints it).
#   2. B, not an Owner, can't change the settings; A can, and the change
#      reaches B over gossip.
#   3. C goes offline. After the timeout A removes C (one batch, one
#      rotation), B installs the new key and keeps syncing with A.
#   4. B stays online the whole time and is never removed.
#   5. A restarts with its clock three hours fast (PEERDUP_TEST_CLOCK_OFFSET,
#      test builds only): by its own clock B looks idle, but B's presence
#      messages say A's clock is wrong, so A warns once and removes nobody.
#
# Runs on test timing: PEERDUP_TEST_IDLE_UNIT=seconds makes durations take
# seconds and shortens the minimum timeout, the warm-up and the check
# interval. That only works in a build with `--features idle-test-hooks`;
# the shipped binary (the RPM) ignores the variable and refuses `45s`.
#
# Usage: tests/e2e-idle.sh [path/to/rust-peerdup]   (default: target/debug)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$REPO_ROOT/target/debug/rust-peerdup}"
[ -x "$BIN" ] || { echo "no binary at $BIN" >&2; exit 1; }

SCRATCH="$(mktemp -d /tmp/peerdup-e2e-idle.XXXXXX)"
TIMEOUT="${PEERDUP_E2E_TIMEOUT:-150}"
QUIET="${PEERDUP_E2E_QUIET:-20}"   # how long "never happens" is watched
declare -A PID

ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() {
    printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2
    for p in a b c; do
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
plain_log() { sed -e 's/\x1b\[[0-9;]*m//g' "$SCRATCH/$1.log" 2>/dev/null; }
logged() { plain_log "$1" | grep -q "$2"; }
count_logged() { plain_log "$1" | grep -c "$2" || true; }
dropped() { local m; m="$(pd "$1" share-members "$share")" && ! grep -q "$2" <<<"$m"; }
# grep reads all of it: with -q it can exit before share-members has
# written everything, which then dies of EPIPE and pipefail fails the check.
timeout_is() { pd "$1" share-members "$share" | grep "^Idle timeout: $2 " >/dev/null; }
b_has_epoch() { plain_log b | grep "installed rotated key" | grep -q "epoch=$1"; }
a_applied_epoch() { plain_log a | grep "applied remote version" | grep -q "epoch=$1"; }

export RUST_LOG="${RUST_LOG:-rust_peerdup=info}"
export PEERDUP_TEST_IDLE_UNIT=seconds

info "A creates a share with an idle timeout of 45s (test timing)"
mkdir -p "$(root a)" "$(root b)" "$(root c)"
echo "hello from A" > "$(root a)/hello.txt"
if ! pd a share-add --name "e2e-idle-$$-$RANDOM" --path "$(root a)" --role sync \
        --idle-timeout 45s >"$SCRATCH/add.out" 2>&1; then
    cat "$SCRATCH/add.out" >&2
    fail "share-add --idle-timeout 45s was refused: build with --features idle-test-hooks"
fi
grep -q "Idle timeout: 45s" "$SCRATCH/add.out" || fail "share-add didn't print the idle timeout"
share="$(pd a share-list | awk 'NR>1 {print $2; exit}')"
pub_a="$(pd a whoami)"; pub_b="$(pd b whoami)"; pub_c="$(pd c whoami)"
if pd a share-set "$share" --idle-timeout 5s >"$SCRATCH/short.out" 2>&1; then
    fail "an idle timeout below the minimum was accepted"
fi
grep -q "at least" "$SCRATCH/short.out" || fail "no clear error for a too-short timeout"
ok "share $share: A owner, timeout 45s; 5s is refused"

info "B (writer) and C (reader) join and see the timeout"
pd a share-invite "$share" "$pub_b" --auth-role writer 2>/dev/null \
    | pd b share-join - --path "$(root b)" >"$SCRATCH/join-b.out"
pd a share-invite "$share" "$pub_c" --auth-role reader 2>/dev/null \
    | pd c share-join - --path "$(root c)" >"$SCRATCH/join-c.out"
grep -q "Idle timeout: 45s" "$SCRATCH/join-b.out" || { cat "$SCRATCH/join-b.out" >&2; fail "B's share-join didn't print the timeout"; }
grep -q "Idle timeout: 45s" "$SCRATCH/join-c.out" || fail "C's share-join didn't print the timeout"
timeout_is b 45s || fail "B's share-members doesn't show the timeout"
ok "both joins print the timeout, and B's share-members shows it"

info "B, not an Owner, can't change the timeout"
if pd b share-set "$share" --idle-timeout off >"$SCRATCH/b-set.out" 2>&1; then
    fail "B, a Writer, changed the share's settings"
fi
grep -q "only an Owner" "$SCRATCH/b-set.out" || { cat "$SCRATCH/b-set.out" >&2; fail "no clear error for a non-Owner's share-set"; }
timeout_is b 45s || fail "B's refused share-set changed its settings"
ok "B's share-set was refused"

start a; start b; start c
wait_for "A's file reaches B" has b "hello from A" hello.txt
wait_for "A's file reaches C" has c "hello from A" hello.txt
seen_now() { pd a share-members "$share" | grep "$2" | grep -q " now "; }
wait_for "A has seen B" seen_now a "$pub_b"
wait_for "A has seen C" seen_now a "$pub_c"
pd a share-members "$share" | sed 's/^/    /'

info "A changes the timeout to 40s; it reaches B"
stop a
pd a share-set "$share" --idle-timeout 40s >/dev/null
start a
wait_for "B gets the new timeout" timeout_is b 40s
logged b "share settings changed" || fail "B didn't log the settings change"
plain_log b | grep -m1 "share settings changed" | cut -c1-220 | sed 's/^/    /'

info "C goes offline; B stays"
stop c
wait_for "A removes C for being idle" logged a "removed an idle member"
plain_log a | grep "removed an idle member" | cut -c1-260 | sed 's/^/    /'
plain_log a | grep "removed an idle member" | grep -q "$pub_c" || fail "A removed someone other than C"
[ "$(count_logged a "removed an idle member")" = 1 ] || fail "A removed more than one member"
[ "$(count_logged a "rotated the share key once")" = 1 ] || fail "A didn't rotate exactly once"
logged a "a member left: rotated" && fail "the leave-only auto-rotation ran for an idle removal"
wait_for "A no longer lists C" dropped a "$pub_c"
wait_for "B learns C was removed" dropped b "$pub_c"
wait_for "B installs the epoch-2 key" b_has_epoch 2

info "B keeps syncing with A under the new key"
echo "from B after C was removed" >> "$(root b)/hello.txt"
wait_for "B's edit reaches A" has a "from B after C was removed" hello.txt
wait_for "A applied B's edit under epoch 2" a_applied_epoch 2

never "A removes B, who stays online" dropped a "$pub_b"
pd a share-members "$share" | grep "$pub_b" | grep -q writer || fail "B is no longer a writer at A"
pd a share-members "$share" | grep "$pub_a" | grep -q owner || fail "A is no longer the Owner"
pd a share-members "$share" | sed 's/^/    /'

info "A's clock runs three hours fast; B's clock says so and A removes nobody"
stop a
PEERDUP_TEST_CLOCK_OFFSET=10800 "$BIN" --data-dir "$(data a)" serve --no-dbus \
    >>"$SCRATCH/a.log" 2>&1 & PID[a]=$!
skew_warning="not removing idle members: by the other members' clocks this node's clock is"
wait_for "A logs that its clock is ahead of B's" logged a "$skew_warning"
plain_log a | grep "$skew_warning" | cut -c1-300 | sed 's/^/    /'
plain_log a | grep "$skew_warning" | grep -q "ahead of" || fail "A's warning doesn't say its clock is ahead"
never "A, with a fast clock, removes B" dropped a "$pub_b"
[ "$(count_logged a "$skew_warning")" = 1 ] || fail "A didn't warn exactly once"
[ "$(count_logged a "removed an idle member")" = 1 ] || fail "A removed someone with a fast clock"
ok "A held off: one warning, B still a member"

for p in a b; do
    kill -0 "${PID[$p]}" 2>/dev/null || fail "daemon ${p^^} exited early"
done
for p in a b c; do
    if plain_log "$p" | grep -E " ERROR |MessageTooLarge|gossip publish"; then
        fail "daemon ${p^^} logged an error"
    fi
done
ok "no errors in any log"
info "e2e-idle passed"
