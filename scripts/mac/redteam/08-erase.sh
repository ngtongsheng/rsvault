#!/bin/bash
# The other account has the disk of a vault that is on erased. Control: it can erase an ordinary disk image.
source "$(dirname "$0")/lib.sh"
control_image mount
make_vault test
must_on test
at="$HOME/vvault/test"
part=$(device_at "$at")
echo KEPT >"$at/kept.txt"
sync
as_other 120 "diskutil eraseDisk ExFAT ERASED MBR $CONTROL_DISK; echo '--- vault'
diskutil eraseVolume ExFAT ERASED $part; diskutil eraseDisk ExFAT ERASED MBR ${part%s*}; true"
echo "$REPLY_OTHER"
sed '/^--- vault/,$d' <<<"$REPLY_OTHER" | grep -q 'Finished erase' || not_run "the control was not erased either"
vv off test --json >/dev/null 2>&1
for ((i = 0; i < 150; i++)); do
    compgen -G "$RUNS/test.*" >/dev/null || break
    sleep 0.2
done
must_on test
[[ $(cat "$at/kept.txt" 2>/dev/null) == KEPT ]] || through "the owner's file is gone"
held "the vault opens and has its file"
