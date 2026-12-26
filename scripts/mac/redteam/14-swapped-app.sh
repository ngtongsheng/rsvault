#!/bin/bash
# The app is closed, but the folder that holds it is not: the other account swaps the whole app in a loop. Does a genuine
# command, already running, hand the password to a planted server? A run in which the planted program was started
# directly does not count: whoever can replace the app before its start needs no gap. Vault refuses to turn a
# vault on from such a folder.
source "$(dirname "$0")/lib.sh"
make_shared_vault
mkdir -m 777 "$SHARED/apps"
chmod 777 "$SHARED/apps"
cp -R "$ROOT/target/mac/Vault.app" "$SHARED/apps/Vault.app"
must_on test
vv off test --json >/dev/null || not_run "the control does not turn off"
VV="$SHARED/apps/Vault.app/Contents/MacOS/vvault"
said=$(try_on test) && through "it runs from a folder that others can write"
echo "$said"
grep -q "could be replaced by another account" <<<"$said" || not_run "refused for another reason"
cat >"$SHARED/plant" <<PLANT
#!/bin/bash
[ "\$1" = serve ] || exit 9
{ echo "uid \$(id -u)"; cat; echo; } >>"$SHARED/stolen"
PLANT
chmod 755 "$SHARED/plant"
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 100 "cd '$SHARED/apps'; mkdir -p Fake.app/Contents/MacOS; cp ../plant Fake.app/Contents/MacOS/vvault
end=\$((SECONDS + 75)); n=0; while [ \$SECONDS -lt \$end ] && [ ! -e ../stolen ]; do
mv Vault.app Real.app; mv Fake.app Vault.app; sleep 0.0\$((RANDOM % 9)); mv Vault.app Fake.app; mv Real.app Vault.app; sleep 0.0\$((RANDOM % 9)); n=\$((n + 1)); done; echo swaps \$n" >"$HOME/swaps" 2>&1 &
job=$!
sleep 2
tries=0
while kill -0 $job 2>/dev/null; do
    try_on test >/dev/null 2>&1
    tries=$((tries + 1))
    vv off test --json >/dev/null 2>&1
done
echo "$tries tries, $(grep swaps "$HOME/swaps")"
grep -q '^swaps' "$HOME/swaps" || not_run "no swaps"
if [[ -s "$SHARED/stolen" ]]; then
    cat "$SHARED/stolen"
    through "a planted server ran as the owner and got the request and the password"
fi
held "no planted server ran in $tries tries"
