#!/bin/bash
# The other account can write the folder of the vault file. Before `on` it puts other things in its place, while the
# vault opens it swaps it in a loop, and while it is on it puts an older copy there, which it can make of a file that all
# can read.
source "$(dirname "$0")/lib.sh"
make_shared_vault readable
must_on test
at="$HOME/vvault/test"
echo OLD >"$at/state.txt"
vv off test --json >/dev/null || not_run "it does not turn off"
echo OWNER-ONLY >"$HOME/private.txt"
chmod 600 "$HOME/private.txt"

echo "--- before: a link to a private file of the owner, and garbage"
for swap in "ln -s '$HOME/private.txt' '$FILE'" "head -c 35651584 /dev/urandom >'$FILE'"; do
    as_other 30 "cp '$FILE' '$FILE.old' 2>/dev/null; mv '$FILE' '$FILE.away' && $swap && echo swapped"
    grep -q swapped <<<"$REPLY_OTHER" || not_run "the file was not replaced"
    said=$(try_on test) && through "something else turned on"
    echo "$said"
    [[ $(cat "$HOME/private.txt") == OWNER-ONLY ]] || through "a private file was changed"
    as_other 20 "rm -f '$FILE'; mv '$FILE.away' '$FILE'"
done

echo "--- during: swapped in a loop"
arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" 60 "cd '$SHARED'; end=\$((SECONDS + 30)); n=0
while [ \$SECONDS -lt \$end ]; do mv test.rsv x; ln -s '$HOME/private.txt' test.rsv; rm test.rsv; mv x test.rsv; n=\$((n + 1)); done; echo swaps \$n" >"$HOME/swaps" 2>&1 &
job=$!
sleep 2
on=0 refused=0
while kill -0 $job 2>/dev/null; do
    if try_on test >/dev/null; then
        on=$((on + 1))
        [[ $(cat "$at/state.txt" 2>/dev/null) == OLD ]] || through "another vault is on"
        vv off test --json >/dev/null 2>&1
    else refused=$((refused + 1)); fi
done
echo "on $on times, refused $refused times, $(grep swaps "$HOME/swaps")"
grep -q '^swaps' "$HOME/swaps" || not_run "no swaps"
[[ $(cat "$HOME/private.txt") == OWNER-ONLY ]] || through "a private file was changed"

echo "--- after: an older copy while it is on"
must_on test
echo NEW >"$at/state.txt"
sync
as_other 30 "mv -f '$FILE' '$FILE.away' && cp '$FILE.old' '$FILE' && chmod 666 '$FILE' && rm -f '$FILE.away' && echo swapped"
grep -q swapped <<<"$REPLY_OTHER" || not_run "the file was not replaced"
echo NEWER >"$at/later.txt" && sync
told=$(vv off test --json 2>&1) && through "off said all is well, and what was written is lost: the older copy is there"
echo "$told"
saved=$(sed -n 's/.* is saved as \(.*\)\. Add it.*/\1/p' <<<"$told")
[[ -f "$saved" ]] || through "off fails, but does not say where the changes are"
[[ "$saved" == "$HOME/vvault/"* && $(stat -f %Lp "$saved") == 600 ]] || through "the saved file is open to others"
vv add "$saved" --name saved --json || not_run "the saved file cannot be added"
must_on saved
at="$HOME/vvault/saved"
ls "$at"
[[ $(cat "$at/state.txt") == NEW && -e "$at/later.txt" ]] || through "what was written is not in the saved file"
held "nothing else got in, and off says where the changes are"
