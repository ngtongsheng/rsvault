#!/bin/bash
# Without force (06 uses force): can the other account unmount the volume of a vault that is on, or have it mounted elsewhere?
# Control: it can unmount an ordinary disk image of the owner.
source "$(dirname "$0")/lib.sh"
make_vault test
must_on test
at="$HOME/vvault/test"
part=$(device_at "$at")
control_image mount
[[ -n "$CONTROL_AT" ]] || not_run "the control is not mounted"

as_other 90 "diskutil unmount $CONTROL_PART; echo '--- vault'
diskutil unmount '$at'; diskutil unmount $part; diskutil unmountDisk ${part%s*}
diskutil mount $part; /sbin/umount -f '$at'"
echo "$REPLY_OTHER"
is_mounted "$CONTROL_AT" && not_run "the control was not unmounted either, so a refusal shows nothing"
[[ $(/sbin/mount | grep -c "^$part on ") == 1 ]] || through "the volume is not mounted exactly once"
is_mounted "$at" || through "the volume was taken from its owner"
echo still-writable >"$at/after.txt" && [[ $(cat "$at/after.txt") == still-writable ]] ||
    through "the owner cannot write any more"
held "the volume stayed with its owner; the control was unmounted"
