#!/bin/bash
# Shared setup for the Mac red-team scripts. Each attack script sources this, builds nothing (run build-mac.sh first),
# works in a throwaway HOME, and leaves nothing mounted. Nothing here needs sudo.
#
# The attack-account scripts (02, 03 as noted) need the job runner, which the person at this Mac starts once with:
#   sudo /bin/bash scripts/mac/attack-account.sh
set -u

# The repo root is three levels above this file.
REDTEAM_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$REDTEAM_DIR/../../.." && pwd)
VV="$ROOT/target/mac/Vault.app/Contents/MacOS/vvault"
ATTACK_JOB="$ROOT/scripts/mac/attack-job.sh"

if [[ ! -x "$VV" ]]; then
    echo "build first: bash scripts/build-mac.sh" >&2
    exit 2
fi

# A throwaway HOME, removed on exit. TMPDIR stays the real per-user one, so the NFS socket keeps its private dir.
RT_HOME=$(mktemp -d /tmp/vvault-rt.XXXXXX)
export HOME="$RT_HOME"

cleanup() {
    # Off every registered vault (a no-op for one already off), so nothing is left mounted, then remove the HOME.
    local names
    names=$(vv status --json 2>/dev/null | /usr/bin/python3 -c \
        'import sys,json
for v in json.load(sys.stdin).get("vaults", []):
    print(v["name"])' 2>/dev/null)
    for name in $names; do vv off "$name" >/dev/null 2>&1; done
    rm -rf "$RT_HOME" 2>/dev/null
}
trap cleanup EXIT

vv() { arch -arm64 "$VV" "$@"; }

# make_vault <name> [size]: a shared vault with password "redteam-pw".
make_vault() {
    local name=$1 size=${2:-32M}
    printf 'redteam-pw' | vv create "$name" --size "$size" --quick --password-stdin --json
}

on_vault() { printf 'redteam-pw' | vv on "$1" --password-stdin --json; }

# The real (resolved) mount path of a vault's folder.
mount_path() { echo "/private$RT_HOME/vvault/$1"; }

# Run <command> as the other account, waiting at most <seconds>. Prints its output. Exits non-zero if no runner.
as_other_account() { arch -arm64 bash "$ATTACK_JOB" "$1" "$2"; }
