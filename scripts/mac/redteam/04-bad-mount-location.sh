#!/bin/bash
# RM: a vault whose mount folder sits under a directory other accounts can write could be redirected, or its exFAT
# (mounted noowners) could be read through a folder others can enter. `on` must refuse such a location. Here HOME is
# made world-writable (0777) so the ~/vvault parent chain is open to others; the turn-on must fail closed.
# Result when the review ran: refused with "can be replaced by other accounts ... use a folder ... (chmod 700)";
# nothing mounted. HELD.
set -u
source "$(dirname "$0")/lib.sh"

chmod 0777 "$RT_HOME"
echo "=== HOME is world-writable: $(stat -f '%Sp' "$RT_HOME") $RT_HOME ==="
make_vault openloc >/dev/null
echo "=== attack: turn it on from an open-ancestor location ==="
on_vault openloc
echo "=== nothing mounted for it ==="
/sbin/mount | grep -i "$RT_HOME/vvault/openloc" || echo "(nothing mounted - refused)"
