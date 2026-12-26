#!/bin/bash
# The other account can write the folder of the vault file and wants to hold a lock on the file, which keeps the vault
# off. A file that Vault made cannot be opened by it. Control: a file that all can read, as older versions made them.
source "$(dirname "$0")/lib.sh"
make_shared_vault
must_on test
vv off test --json >/dev/null || not_run "it does not turn off"

# try_under_lock <name>: turns the vault on while the other account tries to hold the lock. Sets STATUS and LOCKED.
try_under_lock() {
    arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 40 \
        "perl -MFcntl=:flock -e 'open my \$f, q(<), q($FILE) or die qq(refused: \$!\n); flock \$f, LOCK_SH | LOCK_NB or die; print qq(locked\n); sleep 15'; echo done" \
        >"$HOME/$1" 2>&1 &
    sleep 4
    try_on test
    STATUS=$?
    wait $!
    grep -q '^done' "$HOME/$1" || not_run "the other account's job did not end"
    grep -q '^locked' "$HOME/$1" && LOCKED=yes || LOCKED=no
    vv off test --json >/dev/null 2>&1
    echo "$1: locked $LOCKED, exit code of on $STATUS"
}
chmod 644 "$FILE"
try_under_lock control
[[ $LOCKED == yes && $STATUS != 0 ]] || not_run "a lock on a file that all can read does nothing"
chmod 600 "$FILE"
try_under_lock attack
grep -q '^refused: Permission denied' "$HOME/attack" || through "the other account can open the vault file"
[[ $STATUS == 0 ]] || through "another account keeps the vault off"
held "it could not open the file, and the vault turned on"
