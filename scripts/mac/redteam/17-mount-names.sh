#!/bin/bash
# Vault reads where things are mounted from the text of `mount`. The other account mounts an image of its own at a folder
# whose name holds " on <mount folder of the owner's vault> (". Does the owner's vault still turn on and off?
source "$(dirname "$0")/lib.sh"
make_control_image
cp "$HOME/control.dmg" /Users/Shared/vvault-attack/in/control.$$.dmg
trap 'status=$?; rm -f /Users/Shared/vvault-attack/in/control.$$.dmg; (exit $status); cleanup' EXIT
make_vault test
must_on test
started=$SECONDS
vv off test --json || not_run "it does not turn off without the attack"
echo "off without the attack: $((SECONDS - started)) s"
at="$HOME/vvault/test"
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 120 "own=\$(cd \$(mktemp -d /tmp/rt-other.XXXXXX) && pwd -P); cp /Users/Shared/vvault-attack/in/control.$$.dmg \$own/i.dmg
mkdir -p \"\$own/a on $at (b\"; hdiutil attach -nobrowse -mountpoint \"\$own/a on $at (b\" \$own/i.dmg; /sbin/mount | grep \"\$own/a on\"; sleep 75
hdiutil detach -force \"\$own/a on $at (b\"; rm -rf \$own; echo done" >"$HOME/other" 2>&1 &
job=$!
for ((i = 0; i < 60; i++)); do /sbin/mount | grep -qF "a on $at (b" && break; sleep 0.25; done
/sbin/mount | grep -F "a on $at (b" || { wait $job; cat "$HOME/other"; not_run "the misleading mount is not there"; }
said=$(try_on test)
on=$?
echo "on: $said"
started=$SECONDS
off_said=$(vv off test --json 2>&1)
off=$?
took=$((SECONDS - started))
echo "off after $took s: $off_said"
/sbin/mount | grep -F " on $at (exfat"
wait $job
[[ $on == 0 && $off == 0 && $took -lt 10 ]] || through "the name of somebody else's mount folder disturbs on or off (exit $on, $off)"
held "on and off work"
