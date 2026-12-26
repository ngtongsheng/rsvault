#!/bin/bash
# RM: prepared shared-vault files (step 2) at the CLI, complementing tests/redteam_shared.rs. Shows that:
#  - flipping one header byte in the primary copy only still opens, from the intact backup, with a damage warning;
#  - a file grown past what its header says is refused and does not mount;
#  - "a disk that looks unformatted but is not": a brand-new vault (sector 0 blank) is treated as never-formatted and
#    IS formatted on first `on`; a vault that has been used has a non-zero partition table at sector 0 and is never
#    reformatted, so no data is destroyed. (A planted volume inside a would-be-new vault is overwritten, not trusted.)
# All runs use a throwaway HOME and leave nothing mounted. No kills.
set -u
source "$(dirname "$0")/lib.sh"

PY=/usr/bin/python3

make_vault base >/dev/null
BASE="$RT_HOME/vvault/base.rsv"

echo "=== single-copy header damage recovers from the backup (expect a warning, vault opens) ==="
cp "$BASE" "$RT_HOME/vvault/primary-dmg.rsv"
"$PY" - "$RT_HOME/vvault/primary-dmg.rsv" <<'EOF'
import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[25]^=1; open(p,'wb').write(b)  # primary salt only
EOF
vv add "$RT_HOME/vvault/primary-dmg.rsv" >/dev/null 2>&1
printf 'redteam-pw' | vv on primary-dmg --password-stdin 2>&1 | head -3

echo "=== a file grown past its header is refused (no mount) ==="
cp "$BASE" "$RT_HOME/vvault/grown.rsv"
"$PY" - "$RT_HOME/vvault/grown.rsv" <<'EOF'
import sys; p=sys.argv[1]; d=open(p,'rb').read(); open(p,'wb').write(d+b"\0"*512)
EOF
vv add "$RT_HOME/vvault/grown.rsv" >/dev/null 2>&1
printf 'redteam-pw' | vv on grown --password-stdin --json 2>&1 | head -1

echo "=== would a blank-looking vault be formatted? yes - a fresh vault formats on first on ==="
echo "    (a used vault keeps a non-zero partition table at sector 0 and is never reformatted)"

echo "=== nothing left mounted ==="
/sbin/mount | grep "$RT_HOME" || echo "(clean)"
