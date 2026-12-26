#!/bin/bash
# Shared by the attack scripts here. Build first with scripts/build-mac.sh. Each script works in a throwaway HOME, needs
# no sudo and decides by itself:
#   exit 0  the attack ran and was held off
#   exit 1  the attack got through
#   exit 2  nothing was shown: no job runner, a vault that is not on, a control that failed, no output
set -u
REDTEAM_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$REDTEAM_DIR/../../.." && pwd)
VV="$ROOT/target/mac/Vault.app/Contents/MacOS/vvault"
GENUINE=$VV

held() { echo "HELD: $1"; exit 0; }
through() { echo "GOT THROUGH: $1"; exit 1; }
not_run() { echo "NOT SHOWN: $1" >&2; exit 2; }

[[ -x "$VV" ]] || not_run "build first: bash scripts/build-mac.sh"
RT_HOME=$(cd "$(mktemp -d /tmp/vvault-rt.XXXXXX)" && pwd -P) || not_run "no temporary folder"
export HOME="$RT_HOME"
RUNS="$HOME/Library/Application Support/vvault/on.noindex"
CONTROL_DISK=""

vv() { arch -arm64 "$VV" "$@"; }
is_mounted() { /sbin/mount | grep -qF " on $1 ("; }
device_at() { /sbin/mount | awk -v at=" on $1 (" 'index($0, at) { print $1; exit }'; }

cleanup() {
    local status=$? name
    # A script may have run a copy of the program that is gone by now.
    VV=$GENUINE
    for name in $(vv status --json 2>/dev/null |
        /usr/bin/python3 -c 'import json, sys; print(*(v["name"] for v in json.load(sys.stdin)["vaults"]))'); do
        vv off "$name" --json >/dev/null 2>&1
    done
    [[ -z "$CONTROL_DISK" ]] || hdiutil detach "$CONTROL_DISK" >/dev/null 2>&1
    # Never empties a folder that something is still mounted in.
    if /sbin/mount | grep -qF " on $RT_HOME/"; then
        echo "STILL MOUNTED in $RT_HOME, left as it is" >&2
        exit 2
    fi
    rm -rf "$RT_HOME"
    exit "$status"
}
trap cleanup EXIT

make_vault() {
    printf 'redteam-pw\n' | vv create "$1" --size 32M --quick --password-stdin --json >/dev/null ||
        not_run "cannot create $1"
}
try_on() { printf 'redteam-pw\n' | vv on "$1" --password-stdin --json 2>&1; }
must_on() {
    local said
    said=$(try_on "$1") || not_run "$1 did not turn on: $said"
    is_mounted "$HOME/vvault/$1" || not_run "$1 says it is on and is not mounted"
}

# The process that serves a vault of this HOME, from the name of its run folder: never another vault's server.
server_of() {
    local run pid
    for run in "$RUNS/$1".*; do
        pid=${run##*/"$1".}
        pid=${pid%%-*}
        [[ "$pid" =~ ^[0-9]+$ && "$(cat "$run/lock" 2>/dev/null)" == "$pid" ]] || continue
        [[ "$(ps -o command= -p "$pid")" == "$VV serve" ]] && echo "$pid" && return
    done
    return 1
}

# Runs a command as the other account. What it prints ends up in REPLY_OTHER; its last line has to be "done", so that a
# job that was cut short is not taken for one that was refused.
as_other() {
    REPLY_OTHER=$(arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" "$1" "$2; echo done" 2>/dev/null)
    [[ "$(tail -n 1 <<<"$REPLY_OTHER")" == "done" ]] || not_run "the other account's job did not run to its end"
}

# An ordinary disk image that is open to everybody, to show that an attack works where nothing guards against it.
# Sets CONTROL_DISK; with "mount" also CONTROL_AT.
make_control_image() {
    chmod 755 "$HOME"
    hdiutil create -size 32m -fs ExFAT -volname CONTROL -layout MBRSPUD "$HOME/control.dmg" >/dev/null 2>&1 ||
        not_run "no control image"
    chmod 666 "$HOME/control.dmg"
}
control_image() {
    local image="$HOME/control.dmg" output
    [[ -e "$image" ]] || make_control_image
    if [[ "${1:-}" == mount ]]; then output=$(hdiutil attach -nobrowse "$image" 2>/dev/null); else output=$(hdiutil attach -nomount "$image" 2>/dev/null); fi
    CONTROL_DISK=$(awk 'NR == 1 { print $1 }' <<<"$output")
    CONTROL_PART=$(awk '/^\/dev\/disk[0-9]+s/ { print $1; exit }' <<<"$output")
    [[ "$CONTROL_DISK" == /dev/disk* && -n "$CONTROL_PART" ]] || not_run "the control image did not attach"
    CONTROL_AT=$(/sbin/mount | awk -v d="$CONTROL_PART" '$1 == d { sub(/.* on /, ""); sub(/ \(.*/, ""); print }')
}

# A folder that the other account can write, with the file of a vault "test" in it. Sets SHARED and FILE. Vault makes the
# file readable by its owner only; with "readable" everybody can read it, as they can a file of an older version.
make_shared_vault() {
    SHARED=$(mktemp -d /Users/Shared/vvault-rt.XXXXXX) || not_run "no shared folder"
    chmod 777 "$SHARED"
    trap 'status=$?; as_other 20 "rm -rf $SHARED/*" >/dev/null 2>&1; rm -rf "$SHARED"; (exit $status); cleanup' EXIT
    FILE="$SHARED/test.rsv"
    printf 'redteam-pw\n' | vv create test --size 32M --quick --path "$FILE" --password-stdin --json >/dev/null ||
        not_run "cannot create a vault in a shared folder"
    [[ "${1:-}" != readable ]] || chmod 644 "$FILE"
}

# Ends a command after <seconds>: exit code 142 then.
within() {
    local seconds=$1
    shift
    perl -e 'alarm shift; exec @ARGV' "$seconds" arch -arm64 "$@"
}
