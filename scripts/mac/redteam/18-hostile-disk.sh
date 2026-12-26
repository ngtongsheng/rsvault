#!/bin/bash
# Vaults whose password the attacker knows, with a hostile disk inside: `on` has to end in time, with the volume or a
# refusal, must leave nothing behind, and must not change a disk it refuses. Control: the same disk without a change.
source "$(dirname "$0")/lib.sh"
tool="$REDTEAM_DIR/hostile-disk.py"
make_control_image
at=$(hdiutil attach -nobrowse "$HOME/control.dmg" 2>/dev/null | awk -F'\t' '/\/Volumes\// { print $NF }')
[[ -n "$at" ]] || not_run "no disk to start from"
export COPYFILE_DISABLE=1
mkdir "$at/aa" && echo inside >"$at/aa/file" && echo HELLO >"$at/hello" && echo x >"$at/a-b-c" && echo x >"$at/dd-ee" &&
    head -c 9000 /dev/zero >"$at/loop"
hdiutil detach "$at" >/dev/null 2>&1 || not_run "the disk does not detach"
chmod 700 "$HOME"
cd "$ROOT" || exit 2
arch -arm64 cargo test -q --test redteam_shared --no-run 2>/dev/null || not_run "the tool does not build"
bad="" n=0
while IFS= read -r case <&3; do
    n=$((n + 1))
    file="$HOME/vvault/h$n.rsv"
    python3 -I "$tool" "$HOME/control.dmg" "$HOME/disk" "$case" || not_run "cannot prepare: $case"
    make_vault "h$n"
    REDTEAM_DISK="$HOME/disk" REDTEAM_VAULT="$file" arch -arm64 cargo test -q --test redteam_shared -- \
        --ignored --exact put_a_disk_into_a_vault >/dev/null 2>&1 || not_run "cannot fill the vault: $case"
    sum=$(shasum "$file")
    started=$SECONDS
    said=$(printf 'redteam-pw\n' | within 90 "$VV" on "h$n" --password-stdin --json 2>&1)
    status=$?
    took=$((SECONDS - started))
    folder="$HOME/vvault/h$n"
    if [[ $status == 0 ]]; then
        listing=$(perl -e 'alarm 20; exec @ARGV' ls -laR "$folder" 2>&1 | head -30)
        [[ ${PIPESTATUS[0]} == 142 ]] && echo "   listing did not end in 20 s"
        content=$(perl -e 'alarm 20; exec @ARGV' head -c 100000 "$folder/loop" 2>&1 | wc -c | tr -d ' ')
        echo "$case: on after $took s, $(grep -c . <<<"$listing") lines, $content bytes of loop"
        [[ "$case" == names* ]] && echo "$listing"
        [[ "$case" != control || $(cat "$folder/hello") == HELLO ]] || not_run "the control has no file"
        said=$(within 60 "$VV" off "h$n" --json 2>&1) || { bad="$bad; $case: off fails"; echo "   off: $said"; }
    else
        [[ "$case" != control ]] || not_run "the control does not turn on: $said"
        echo "$case: exit $status after $took s: $(cut -c1-220 <<<"$said" | sed "s#$HOME#~#g")"
        [[ $status != 142 ]] || bad="$bad; $case: on does not end in 90 s"
        [[ $(shasum "$file") == "$sum" ]] || { echo "   the vault file changed"; bad="$bad; $case: refused but changed"; }
    fi
    for ((i = 0; i < 60; i++)); do compgen -G "$RUNS/h$n.*" >/dev/null || break; sleep 0.5; done
    compgen -G "$RUNS/h$n.*" >/dev/null && bad="$bad; $case: something is left after 30 s"
    is_mounted "$folder" && bad="$bad; $case: still mounted"
done 3< <(python3 -I "$tool" "$HOME/control.dmg" - list)
[[ $n -gt 20 ]] || not_run "only $n cases ran"
[[ -z "$bad" ]] || through "${bad#; }"
held "$n disks opened or were refused, nothing left behind"
