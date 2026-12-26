#!/bin/bash
# The other account runs Vault's own mount guard for the owner's disk: it is told which image by the end of a path, and
# "disk.img" ends every one. Can it keep the owner's vaults off, or detach a disk that is on? What the other account can
# do with programs of macOS is not asked here: hdiutil detach -force is RM-03, see 06.
source "$(dirname "$0")/lib.sh"
guard=$(mktemp /Users/Shared/vvault-attack/in/guard.XXXXXX) || not_run "no folder for the guard"
trap 'status=$?; rm -f "$guard"; (exit $status); cleanup' EXIT
cp "$ROOT/target/mac/Vault.app/Contents/MacOS/vvault-mount-guard" "$guard"
chmod 755 "$guard"
make_vault test
must_on test
at="$HOME/vvault/test"
part=$(device_at "$at")
run=$(cd "$RUNS"/test.* && pwd) || not_run "no run folder"
echo "--- detach while it is on"
as_other 60 "hdiutil detach ${part%s*} 2>&1; for image in disk.img '$run/nfs/disk.img'; do '$guard' \"\$image\" left-over 2>&1; echo \"exit code \$?\"; done"
echo "$REPLY_OTHER"
detached=no
is_mounted "$at" && [[ -e "$part" ]] || detached=yes
vv off test --json >/dev/null 2>&1
echo "--- refuse while it opens"
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 60 "sleep 45 | '$guard' disk.img 2>&1" >"$HOME/guard" 2>&1 &
job=$!
sleep 3
said=$(try_on test)
status=$?
echo "$said"
wait $job
sort "$HOME/guard" | sed 's/guard [0-9.]*: //' | sort | uniq -c | head
grep -qE 'ready|not the image of a vault of this account' "$HOME/guard" || not_run "the foreign guard did not start"
grep -q ready "$HOME/guard" && through "the guard serves an account for the image of another"
vv off test --json >/dev/null 2>&1
must_on test
echo "detached while on: $detached; opening under a foreign guard: exit code $status"
[[ $detached == no && $status == 0 ]] || through "another account keeps a vault off, or takes it off, with Vault's own guard"
held "a foreign guard changes nothing"
