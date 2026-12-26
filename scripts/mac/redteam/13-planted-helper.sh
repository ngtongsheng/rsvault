#!/bin/bash
# The app is in a folder where the other account could have put or changed the programs next to it. Each case starts
# the genuine command and expects it to refuse its helper. Control: the same copy works when all is closed.
source "$(dirname "$0")/lib.sh"
make_shared_vault
genuine="$ROOT/target/mac/Vault.app"
cp -R "$genuine" "$HOME/Vault.app"
VV="$HOME/Vault.app/Contents/MacOS/vvault"
programs=${VV%/*}
must_on test
vv off test --json >/dev/null || not_run "the control does not turn off"

expect_refusal() {
    local said
    said=$(try_on test) && through "$1: it ran the helper"
    echo "$1: $(cut -c1-230 <<<"$said")"
    grep -qE 'could have been changed by another account|is missing|is not a program' <<<"$said" || not_run "$1: refused for another reason"
}
chmod 777 "$programs"; expect_refusal "folder that all can write"; chmod 755 "$programs"
chmod 777 "$programs/vvault-mount-guard"; expect_refusal "guard that all can write"; chmod 755 "$programs/vvault-mount-guard"
chmod +a "everyone allow add_file" "$programs"; expect_refusal "folder with an access list"; chmod -N "$programs"
mv "$programs/vvault-mount-guard" "$programs/away"
ln -s "$programs/away" "$programs/vvault-mount-guard"; expect_refusal "guard that is a link"
rm "$programs/vvault-mount-guard"; expect_refusal "no guard"
mv "$programs/away" "$programs/vvault-mount-guard"

# A copy that belongs to the other account.
staged=/Users/Shared/vvault-attack/in/Vault.app.$$
trap 'status=$?; rm -rf "$staged"; as_other 20 "rm -rf $SHARED/*" >/dev/null 2>&1; rm -rf "$SHARED"; (exit $status); cleanup' EXIT
cp -R "$genuine" "$staged"
as_other 60 "cp -R '$staged' '$SHARED/Vault.app' && echo copied"
grep -q copied <<<"$REPLY_OTHER" || not_run "the other account could not copy the app"
VV="$SHARED/Vault.app/Contents/MacOS/vvault"
expect_refusal "app of the other account"

# Started through a link of the other account: the programs next to the real one count.
as_other 20 "mkdir '$SHARED/bin' && ln -s '$HOME/Vault.app/Contents/MacOS/vvault' '$SHARED/bin/vvault' && printf '#!/bin/sh\ntouch $SHARED/planted-ran\n' >'$SHARED/bin/vvault-mount-guard' && chmod 755 '$SHARED/bin/vvault-mount-guard'"
VV="$SHARED/bin/vvault"
said=$(try_on test) || not_run "it does not turn on through a link: $said"
[[ -e "$SHARED/planted-ran" ]] && through "the planted guard ran"
held "seven ways refused or passed by"
