#!/bin/bash
# A vault file with one damaged header, and one that grew after it was added. tests/redteam_shared.rs has more of these.
source "$(dirname "$0")/lib.sh"
make_vault damaged
make_vault grown
must_on grown
vv off grown --json >/dev/null || not_run "the control does not turn off"
/usr/bin/python3 - "$HOME/vvault/damaged.rsv" "$HOME/vvault/grown.rsv" <<'PY' || not_run "cannot prepare the files"
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(25)
    byte = f.read(1)[0]
    f.seek(25)
    f.write(bytes([byte ^ 1]))
with open(sys.argv[2], "ab") as f:
    f.write(bytes(512))
PY
said=$(printf 'redteam-pw\n' | vv on damaged --password-stdin 2>&1) || through "the backup header does not open: $said"
grep -q 'primary vault header is damaged' <<<"$said" || through "opened without a warning"
said=$(try_on grown) && through "a file longer than its header says turned on"
echo "$said"
is_mounted "$HOME/vvault/grown" && through "refused, but mounted"
held "one damaged header opens with a warning, a grown file is refused"
