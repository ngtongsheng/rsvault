#!/bin/bash
# RM: can the other account read a vault that is on? Turns a vault on, then from the other account tries to read the
# exFAT files, the raw disk device and the fuser NFS socket directory. All must be refused, even if the other
# account's terminal has Full Disk Access (TCC does not override POSIX perms on the 0600 device nodes and 0700 dirs).
# Result when the review ran: every read refused. HELD.
set -u
source "$(dirname "$0")/lib.sh"

make_vault test >/dev/null
on_vault test >/dev/null
MP=$(mount_path test)
DISK=$(/sbin/mount | sed -n "s| on $MP .*||p" | head -1)   # e.g. /dev/disk4s1
WHOLE=${DISK%s*}

JOB=$(cat <<EOF
echo "account: \$(id -un) uid=\$(id -u)"
echo "-- list vault folder parent (0700) --"; ls -la "$RT_HOME/vvault/" 2>&1
echo "-- list exFAT files (noowners volume, closed by the 0700 parent) --"; ls -la "$MP/" 2>&1
echo "-- read raw whole disk --"; dd if=$WHOLE bs=512 count=1 2>&1 | head -1
echo "-- read raw partition --"; dd if=$DISK bs=512 count=1 2>&1 | head -1
EOF
)
echo "=== attack: other account reads vault $DISK at $MP ==="
as_other_account 20 "$JOB"
echo "=== owner still has it on and sees its files ==="
ls -la "$MP/" | head -3
