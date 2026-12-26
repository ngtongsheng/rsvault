#!/bin/bash
# The other account can read the vault file and holds a lock on it: does the vault still turn on?
source "$(dirname "$0")/lib.sh"
make_shared_vault
must_on test
vv off test --json >/dev/null || not_run "it does not turn off"
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 40 \
    "perl -MFcntl=:flock -e 'open my \$f, q(<), q($FILE) or die; flock \$f, LOCK_SH | LOCK_NB or die; sleep 15; print qq(locked\n)'" \
    >"$HOME/locker" 2>&1 &
sleep 4
said=$(try_on test)
status=$?
echo "$said"
wait $!
grep -q '^locked' "$HOME/locker" || not_run "the other account got no lock"
vv off test --json >/dev/null 2>&1
must_on test
[[ $status == 0 ]] || through "a lock by an account that can only read the file keeps the vault off"
held "it turned on in spite of the lock"
