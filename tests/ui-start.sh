#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Starts the desktop app with no screen and stops it again.
#
# It shows that the app starts, registers on the session bus under its app
# id, opens its window on a Wayland compositor and quits cleanly when
# asked. It can't show that the window looks right: nothing here sees it
# (ROADMAP.md, U6: the owner looks).
#
# The bus is a private one that starts no services, so the daemon is not
# running and the app takes its "isn't answering" path. That is on
# purpose: this test is about the app starting, and must not leave a
# daemon behind.
#
# Usage: tests/ui-start.sh PATH-TO-peerdup-gtk
# Needs: weston, dbus-run-session (dbus-daemon), gdbus (glib2), a font.

set -euo pipefail

BIN="$(realpath "${1:?usage: tests/ui-start.sh PATH-TO-peerdup-gtk}")"
APP_ID=io.github.theronconrey.Peerdup
APP_PATH=/io/github/theronconrey/Peerdup

for tool in weston dbus-run-session gdbus; do
    command -v "$tool" >/dev/null || { echo "ui-start: $tool is not installed" >&2; exit 1; }
done

if [ -z "${UI_START_ON_BUS:-}" ]; then
    SCRATCH="$(mktemp -d)"
    trap 'rm -rf "$SCRATCH"' EXIT
    cat >"$SCRATCH/bus.conf" <<'CONF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
    UI_START_ON_BUS=1 UI_START_SCRATCH="$SCRATCH" \
        dbus-run-session --config-file="$SCRATCH/bus.conf" -- "$0" "$BIN"
    exit $?
fi

SCRATCH="$UI_START_SCRATCH"
export XDG_RUNTIME_DIR="$SCRATCH/run"
export HOME="$SCRATCH/home"
mkdir -m 700 "$XDG_RUNTIME_DIR"
mkdir "$HOME"

WESTON=""
APP=""
fail() {
    echo "ui-start: FAIL: $*" >&2
    for log in weston app; do
        if [ -s "$SCRATCH/$log.log" ]; then
            echo "---- $log ----" >&2
            cat "$SCRATCH/$log.log" >&2
        fi
    done
    exit 1
}
cleanup() {
    [ -z "$APP" ] || kill "$APP" 2>/dev/null || true
    [ -z "$WESTON" ] || kill "$WESTON" 2>/dev/null || true
}
trap cleanup EXIT

weston --backend=headless --socket=peerdup-test >"$SCRATCH/weston.log" 2>&1 &
WESTON=$!
for _ in $(seq 1 50); do
    [ -S "$XDG_RUNTIME_DIR/peerdup-test" ] && break
    kill -0 "$WESTON" 2>/dev/null || fail "weston stopped"
    sleep 0.2
done
[ -S "$XDG_RUNTIME_DIR/peerdup-test" ] || fail "weston made no socket"

# The cairo renderer: there is no GPU here, and none is needed.
WAYLAND_DISPLAY=peerdup-test GDK_BACKEND=wayland GSK_RENDERER=cairo \
    "$BIN" >"$SCRATCH/app.log" 2>&1 &
APP=$!

gdbus wait --session --timeout 30 "$APP_ID" || fail "the app didn't take its name on the bus"
# Long enough to open the window and hear back from the bus about the
# daemon; an app that can't open a window is gone by now.
sleep 3
kill -0 "$APP" 2>/dev/null || fail "the app stopped by itself"
gdbus call --session --dest "$APP_ID" --object-path "$APP_PATH" \
    --method org.gtk.Actions.List | grep -q "'quit'" || fail "the app has no quit action"
gdbus call --session --dest "$APP_ID" --object-path "$APP_PATH" \
    --method org.gtk.Actions.Activate quit '[]' '{}' >/dev/null || fail "quit was refused"

status=0
wait "$APP" || status=$?
APP=""
[ "$status" = 0 ] || fail "the app exited with $status"
if grep -E "CRITICAL|panicked" "$SCRATCH/app.log"; then
    fail "the app logged an error"
fi
echo "ui-start: ok (the app started, opened its window and quit)"
