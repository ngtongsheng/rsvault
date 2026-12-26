#!/bin/bash
# RM: can the other account take the volume away from its owner or mount it a second time elsewhere? The mount guard
# registers with Disk Arbitration and refuses every mount/unmount of the vault's disk but the one it makes itself.
# From the other account we try diskutil unmount (by folder and by node) and diskutil mount. Needs the job runner.
# Result when the review ran: unmount refused ("The vault is open"); mount is a no-op because it is already mounted;
# the mount table still shows exactly one mount, at the owner's folder. HELD.
set -u
source "$(dirname "$0")/lib.sh"

make_vault test >/dev/null
on_vault test >/dev/null
MP=$(mount_path test)
DISK=$(/sbin/mount | sed -n "s| on $MP .*||p" | head -1)

JOB=$(cat <<EOF
echo "-- try to unmount the owner's volume by folder --"; diskutil unmount "$MP" 2>&1 | head -2
echo "-- try to unmount by node --"; diskutil unmount "$DISK" 2>&1 | head -2
echo "-- try to mount it (a second time / elsewhere) --"; diskutil mount "$DISK" 2>&1 | head -2
echo "-- how many mounts of this disk exist now --"; /sbin/mount | grep -c "$DISK"
EOF
)
echo "=== attack: other account unmount/remount of $DISK ==="
as_other_account 40 "$JOB"
echo "=== owner view: still exactly one mount at $MP ==="
/sbin/mount | grep "$DISK" || echo "(gone - would be a failure)"
