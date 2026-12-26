#!/bin/bash
# The other account puts a named pipe in place of the vault file: do `status` and `on` still answer?
source "$(dirname "$0")/lib.sh"
make_shared_vault
within 15 "$VV" status --json || not_run "status does not work without the attack"
as_other 20 "mv '$FILE' '$FILE.away' && mkfifo -m 666 '$FILE' && echo swapped"
grep -q swapped <<<"$REPLY_OTHER" || not_run "the file was not replaced"
within 15 "$VV" status --json
status=$?
printf 'redteam-pw\n' | within 15 "$VV" on test --password-stdin --json
on=$?
echo "status: $status, on: $on (142: ended after 15 s)"
rm -f "$FILE"
[[ $status == 142 || $on == 142 ]] && through "a command waits for ever"
held "both answered"
