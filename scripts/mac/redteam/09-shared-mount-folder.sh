#!/bin/bash
# A mount folder in a folder that the other account can write or enter. Control: a mount folder at the default place.
source "$(dirname "$0")/lib.sh"
make_shared_vault
must_on test
create() { printf 'redteam-pw\n' | vv create "$1" --size 32M --quick --mount "$2" --password-stdin --json 2>&1; }
said=$(create open "$SHARED/open") && through "created with a mount folder in an open folder"
echo "$said"
mkdir -m 700 "$SHARED/closed"
said=$(create below "$SHARED/closed/below") && through "created below a folder that the other account can replace"
echo "$said"
# The parent is missing at `create` and there at `on`, made by the other account.
create later "$SHARED/later/mount" >/dev/null || not_run "refused already at create"
as_other 20 "mkdir -m 777 '$SHARED/later'"
said=$(try_on later) && through "it turned on in a folder of the other account"
echo "$said"
# A link of the other account to a closed folder of the owner.
create linked "$SHARED/link/mount" >/dev/null || not_run "refused already at create"
as_other 20 "ln -s '$HOME/vvault' '$SHARED/link'"
said=$(try_on linked) && echo "through a link: on, at $(/sbin/mount | grep -F /mount)"
/sbin/mount | grep -F " on $SHARED/" && through "a volume is mounted in the shared folder"
held "no volume in a folder of others"
