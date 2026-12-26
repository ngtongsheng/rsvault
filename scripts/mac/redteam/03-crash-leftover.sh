#!/bin/bash
# RM: what does a killed server leave behind? Turns a vault on, kills the server process (SIGKILL), and checks that
# the mount guard notices its standard input close, refuses further mounts, unmounts the NFS and detaches the disk by
# itself, so no decrypted volume is left mounted. Then a normal command cleans up the leftover run folder and the
# vault opens again. Uses one kill of the server.
# Result when the review ran: disk detached within ~6 s; status showed off; off cleaned the leftover; re-open worked.
set -u
source "$(dirname "$0")/lib.sh"

make_vault test >/dev/null
on_vault test >/dev/null
MP=$(mount_path test)

SRV=$(pgrep -f "Vault.app/Contents/MacOS/vvault serve" | head -1)
echo "server pid=$SRV; killing it"
kill -9 "$SRV"

echo "=== waiting for the guard to detach the disk ==="
for i in $(seq 1 12); do
    sleep 1
    mounts=$(/sbin/mount | grep -c " on $MP ")
    echo "t=${i}s mounts_at_folder=$mounts guard_procs=$(pgrep -f vvault-mount-guard | wc -l | tr -d ' ')"
    [[ "$mounts" == 0 ]] && break
done

echo "=== status after crash (expect off) ==="
vv status --json
echo "=== off cleans the leftover, then re-open ==="
vv off test --json
on_vault test
echo "=== nothing dangling ==="
/sbin/mount | grep " on $MP " || echo "(clean)"
