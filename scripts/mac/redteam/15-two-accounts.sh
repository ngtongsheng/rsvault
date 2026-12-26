#!/bin/bash
# Both accounts use Vault at the same time, with vaults of the same name: does either get in the other's way?
source "$(dirname "$0")/lib.sh"
staged=/Users/Shared/vvault-attack/in/Vault.app.$$
trap 'status=$?; rm -rf "$staged"; (exit $status); cleanup' EXIT
cp -R "$ROOT/target/mac/Vault.app" "$staged"
make_vault stays
must_on stays
echo STAYS >"$HOME/vvault/stays/file"
make_vault test
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 200 "own=\$(cd \$(mktemp -d /tmp/rt-other.XXXXXX) && pwd -P); cp -R '$staged' \$own/Vault.app; export HOME=\$own
V=\$own/Vault.app/Contents/MacOS/vvault; printf 'other-pw\n' | \$V create test --size 32M --quick --password-stdin --json
echo ready; for i in 1 2 3 4 5 6 7 8; do printf 'other-pw\n' | \$V on test --password-stdin --json; echo \$i >\$own/vvault/test/f\$i && echo wrote
/sbin/mount | grep -c \" on \$own/vvault/test \"; \$V off test --json; done
/sbin/mount | grep \" on \$own/\" || rm -rf \$own; echo done" >"$HOME/other" 2>&1 &
job=$!
# What a job prints only comes at its end, so this waits for its app to be copied and its vault made.
sleep 3
mine=0 failed=0
while kill -0 $job 2>/dev/null; do
    if said=$(try_on test); then
        [[ $mine == 0 || $(cat "$HOME/vvault/test/count") == "$mine" ]] || through "the owner's file is wrong"
        mine=$((mine + 1))
        echo $mine >"$HOME/vvault/test/count"
        vv off test --json >/dev/null || failed=$((failed + 1))
    else
        failed=$((failed + 1))
        echo "owner: $said"
    fi
done
grep -v '^{"ok":true' "$HOME/other" | sort | uniq -c
wrote=$(grep -c '^wrote' "$HOME/other")
echo "owner: on $mine times, $failed failures; other: wrote $wrote of 8 times"
grep -q '^done' "$HOME/other" || not_run "the other account's job did not end"
[[ $mine -gt 2 ]] || not_run "the openings did not overlap"
[[ $(cat "$HOME/vvault/stays/file") == STAYS ]] || through "the vault that stayed on was disturbed"
[[ $failed == 0 && $wrote == 8 ]] || through "one account's use of Vault disturbed the other's"
held "no failure on either side"
