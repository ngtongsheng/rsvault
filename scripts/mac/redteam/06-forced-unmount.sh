#!/bin/bash
# The other account unmounts the volume by force. It can (RM-03), as with any disk of a Mac, so exit 0 here means only
# that it gets nothing by that: no mount for itself, no read, and the owner's saved files are there afterwards.
source "$(dirname "$0")/lib.sh"
make_vault test
must_on test
at="$HOME/vvault/test"
part=$(device_at "$at")
echo KEPT >"$at/kept.txt"
sync
as_other 60 "diskutil unmount force $part; diskutil mount $part; diskutil mount readOnly $part
dd if=$part of=/dev/null bs=512 count=1 && echo READ; /sbin/mount | grep '^$part on' && echo MOUNTED; true"
echo "$REPLY_OTHER"
grep -q 'force-unmounted' <<<"$REPLY_OTHER" || not_run "the volume was not unmounted by force"
grep -qE '^(READ|MOUNTED)$' <<<"$REPLY_OTHER" && through "the other account got at the disk after the unmount"
for ((i = 0; i < 150; i++)); do
    compgen -G "$RUNS/test.*" >/dev/null || break
    sleep 0.2
done
[[ -e "$part" ]] && through "the disk is still attached after 30 s"
echo LATE 2>/dev/null >"$at/late.txt" && through "a write after the unmount went to the Mac's own disk"
must_on test
[[ $(cat "$at/kept.txt") == KEPT ]] || through "a saved file is lost"
held "force took the vault off, and nothing more"
