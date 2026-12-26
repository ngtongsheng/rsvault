#!/bin/bash
# While the owner turns vaults on and off, the other account asks for mounts and forced unmounts of each new disk and
# opens its device nodes, all in a tight loop. Usage: 07-while-it-opens.sh [openings of each kind]
source "$(dirname "$0")/lib.sh"
rounds=${1:-10}
shared=/Users/Shared/vvault-attack/in
clang -arch arm64 -O2 -framework DiskArbitration -framework CoreFoundation "$REDTEAM_DIR/disk-attacker.c" \
    -o "$HOME/disk-attacker" || not_run "the attacker does not build"
tool=$(mktemp "$shared/disk-attacker.XXXXXX") || not_run "no folder for the attacker"
attacker=""
# Its job ends by itself, and takes its file away then.
trap 'status=$?; [[ -z "$attacker" ]] || wait "$attacker"; rm -f "$tool"; (exit $status); cleanup' EXIT
cp "$HOME/disk-attacker" "$tool"
chmod 755 "$tool"

# attack <seconds> <kind>: starts the attacker and waits until it watches. Its output comes in $HOME/<kind>.
attack() {
    arch -arm64 bash "$ROOT/scripts/mac/attack-job.sh" $(($1 + 20)) \
        "own=\$(mktemp -d /tmp/rt-other.XXXXXX); '$tool' $1 \$own $2; sleep 3; rmdir \$own; echo done" >"$HOME/$2" 2>&1 &
    attacker=$!
    sleep 3
}
finish() {
    wait "$attacker"
    sort "$HOME/$1" | uniq -c | sort -rn | head -20
    grep -q '^done$' "$HOME/$1" || not_run "the attacker did not run to its end"
}

# Control: the same program mounts and reads an ordinary image.
make_control_image
attack 10 mount
control_image
sleep 1
finish mount
grep -q '^node ' "$HOME/mount" || not_run "the attacker does not even open an ordinary disk"
grep -q '^mounted ' "$HOME/mount" || not_run "the attacker does not even mount an ordinary disk"
/sbin/umount -f "$CONTROL_PART" 2>/dev/null
hdiutil detach -force "$CONTROL_DISK" >/dev/null 2>&1
CONTROL_DISK=""
# The control was mounted there until now.
as_other 20 "find /tmp/ -maxdepth 1 -user \$(id -u) -name 'rt-other.*' -empty -delete"
chmod 700 "$HOME"

make_vault racing
must_on racing
at="$HOME/vvault/racing"
echo SECRET-IN-VAULT >"$at/secret-name.txt"
vv off racing --json >/dev/null || not_run "it does not turn off"
bad=""
for kind in mount both; do
    attack $((rounds * 6)) "$kind"
    on=0 off=0
    # A vault that is new, so that it is formatted meanwhile.
    make_vault "new-$kind"
    try_on "new-$kind" | cut -c1-240
    vv off "new-$kind" --json >/dev/null 2>&1
    kill -0 "$attacker" 2>/dev/null || not_run "the attacker ended before the new vault was formatted"
    for ((i = 0; i < rounds; i++)); do
        kill -0 "$attacker" 2>/dev/null || break
        if said=$(try_on racing); then
            on=$((on + 1))
            [[ $kind == both || $(cat "$at/secret-name.txt" 2>/dev/null) == SECRET-IN-VAULT ]] || bad="the owner's file was not there"
        else
            off=$((off + 1))
            echo "$said" | cut -c1-240
        fi
        cat "$RUNS"/racing.*/log 2>/dev/null >>"$HOME/log"
        vv off racing --json >/dev/null 2>&1
    done
    echo "$kind: turned on $on times, failed $off times"
    finish "$kind"
    echo "$kind: the guard refused $(grep -c refused "$HOME/log") times, saw a foreign mount $(grep -c ELSEWHERE "$HOME/log") times"
    [[ $((on + off)) -gt 0 ]] || not_run "no opening was attacked"
done
must_on racing
[[ $(cat "$at/secret-name.txt") == SECRET-IN-VAULT ]] || through "the owner's file is lost"
grep -hq '^node ' "$HOME/mount" "$HOME/both" && through "a device node was open to the other account"
grep -hq '^content ' "$HOME/mount" "$HOME/both" && through "the other account read a file"
grep -hq '^name ' "$HOME/mount" "$HOME/both" && through "the other account read names of files"
[[ -z "$bad" ]] || through "$bad"
held "nothing was read or lost"
