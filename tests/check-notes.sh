#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Stale-notes check. The notes an agent must read before changing this repo
# (CLAUDE.md, INTEGRATION_NOTES.md) name files, modules, types and constants
# in backticks. When the code moves on and a note doesn't, the note sends
# the next reader after something that is no longer there. This script
# finds those: it fails when a backticked name in a checked file points at
# nothing in the tree.
#
# What it checks, per `token` outside code fences:
#   1. paths (`src/x.rs`, `tests/y.sh`, `.github/...`, `FOO.md`, bare
#      `x.rs`): the file or directory exists;
#   2. `module::name` where src/module.rs or src/module/ exists: `name`
#      occurs in it;
#   3. `Type::name` where Type is defined in src/: `name` occurs in src/;
#   4. SCREAMING_SNAKE constants: the name occurs in the tree.
# Names of other crates' items are not checked (rule 3 only fires for
# types defined here). What the check can't know goes in
# tests/notes-allow.txt, one token per line, with a comment saying why.
#
# HISTORY.md is never checked: a note about code that is gone belongs
# there, and moving it there is how this check is satisfied
# (CONTRIBUTING.md, "Notes").
#
# Usage: tests/check-notes.sh [file.md ...]   (default: the required reading)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ "$#" -gt 0 ]; then
    FILES=("$@")
else
    FILES=(CLAUDE.md INTEGRATION_NOTES.md)
fi
ALLOW="tests/notes-allow.txt"

# Where a name may legitimately live.
TREE=(src ui data tests Cargo.toml packaging systemd dbus-1 .github rust-peerdup.spec install.sh uninstall.sh)
EXISTING_TREE=()
for p in "${TREE[@]}"; do
    [ -e "$p" ] && EXISTING_TREE+=("$p")
done

allowed() {
    [ -f "$ALLOW" ] && grep -qxF -- "$1" <(grep -v '^[[:space:]]*#' "$ALLOW" | sed 's/[[:space:]]*#.*$//')
}

in_tree() { grep -rqw -- "$1" "${EXISTING_TREE[@]}" 2>/dev/null; }
in_src() { grep -rqw -- "$1" src 2>/dev/null; }
defined_here() {
    grep -rqE -- "(struct|enum|trait|type|union)[[:space:]]+$1([^A-Za-z0-9_]|\$)" src 2>/dev/null
}

stale=0
report() {
    # file, line, token, reason
    printf '%s:%s: `%s`: %s\n' "$1" "$2" "$3" "$4"
    stale=$((stale + 1))
}

check_token() {
    local file="$1" line="$2" tok="$3"
    allowed "$tok" && return 0

    # Drop a trailing call or index: `foo(..)`, `foo()`, `x[..]`.
    local t="${tok%%(*}"
    t="${t%%[*}"
    t="${t#crate::}"
    [ -n "$t" ] || return 0

    # 1. Paths.
    if [[ "$t" =~ ^(src|ui|data|tests|packaging|systemd|dbus-1|\.github)/[A-Za-z0-9_./-]+$ ]]; then
        local path="${t%%:*}"
        [ -e "$path" ] || report "$file" "$line" "$tok" "no such path"
        return 0
    fi
    if [[ "$t" =~ ^[A-Z][A-Z0-9_]*\.md$ ]]; then
        [ -e "$t" ] || report "$file" "$line" "$tok" "no such file"
        return 0
    fi
    if [[ "$t" =~ ^[a-z][a-z0-9_]*\.rs$ ]]; then
        # A module may be a directory (src/daemon/): its files count too.
        [ -e "src/$t" ] || compgen -G "src/*/$t" >/dev/null \
            || report "$file" "$line" "$tok" "no src/$t"
        return 0
    fi
    # `file.rs:123` or `file.rs:10-20` pins a line in a file that isn't ours
    # to check (other crates' sources are quoted that way too); skip.

    # 2. and 3. Paths with `::`.
    if [[ "$t" =~ ^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+$ ]]; then
        local head="${t%%::*}" rest="${t#*::}"
        local last="${t##*::}"
        # A module is src/head.rs or the directory src/head/.
        local where=""
        [ -f "src/$head.rs" ] && where="src/$head.rs"
        [ -d "src/$head" ] && where="src/$head"
        if [ -n "$where" ]; then
            local seg
            local IFS_SAVE="$IFS"
            IFS=':'
            # shellcheck disable=SC2086
            set -- $rest
            IFS="$IFS_SAVE"
            for seg in "$@"; do
                [ -n "$seg" ] || continue
                grep -rqw -- "$seg" "$where" \
                    || { report "$file" "$line" "$tok" "\`$seg\` is not in $where"; break; }
            done
            return 0
        fi
        if [[ "$head" =~ ^[A-Z] ]] && defined_here "$head"; then
            in_src "$last" || report "$file" "$line" "$tok" "\`$last\` is not in src/"
        fi
        return 0
    fi

    # 4. Constants.
    if [[ "$t" =~ ^[A-Z][A-Z0-9]+(_[A-Z0-9]+)+$ ]]; then
        in_tree "$t" || report "$file" "$line" "$tok" "not found in the tree"
        return 0
    fi
}

for file in "${FILES[@]}"; do
    [ -f "$file" ] || { echo "no such file: $file" >&2; exit 2; }
    lineno=0
    fence=0
    while IFS= read -r text || [ -n "$text" ]; do
        lineno=$((lineno + 1))
        if [[ "$text" =~ ^[[:space:]]*\`\`\` ]]; then
            fence=$((1 - fence))
            continue
        fi
        [ "$fence" -eq 0 ] || continue
        [[ "$text" == *\`* ]] || continue
        while IFS= read -r tok; do
            tok="${tok#\`}"
            tok="${tok%\`}"
            [ -n "$tok" ] && check_token "$file" "$lineno" "$tok"
        done < <(grep -oE '`[^`]+`' <<<"$text" || true)
    done <"$file"
done

if [ "$stale" -gt 0 ]; then
    echo
    echo "$stale stale reference(s). Fix the note, move it to HISTORY.md, or," \
        "if the name is right and the check can't see it, add it to $ALLOW."
    exit 1
fi
echo "notes check: ${FILES[*]} name nothing that is missing."
