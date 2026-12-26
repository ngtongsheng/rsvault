#!/bin/bash
# Odd input for the server and the mount guard. Both take it only from the account that starts them, so a crash is no way
# in (a password size of some EiB does crash the server); it must not hang, write outside of the app's folders or leave a disk behind.
source "$(dirname "$0")/lib.sh"
make_vault test
at="$HOME/vvault/test"
request() { printf '{"name":"%s","file":"%s","folder":"%s","password_bytes":%s}\n' "$@"; }
file="$HOME/vvault/test.rsv"
bad=""
serve() {
    local what=$1 status
    mkdir -p -m 700 "$at"
    chmod 700 "$at"
    perl -e 'alarm 60; exec @ARGV' arch -arm64 "$VV" serve >"$HOME/out" 2>"$HOME/err"
    status=$?
    echo "$what: exit $status $(head -c 170 "$HOME/out" "$HOME/err" 2>/dev/null | tr '\n' ' ' | sed "s#$HOME#~#g")"
    [[ $status != 142 ]] || bad="$bad; $what hangs"
    grep -q '"On"' "$HOME/out" && bad="$bad; $what turned on"
    for ((i = 0; i < 60; i++)); do /sbin/mount | grep -qF " on $HOME/" || break; sleep 0.25; done
    /sbin/mount | grep -qF " on $HOME/" && bad="$bad; $what left a mount"
}
serve empty </dev/null
printf '{"name":"te' | serve "half a request"
printf 'nonsense\n' | serve nonsense
head -c 200000 /dev/zero | tr '\0' x | serve "endless line"
{ request test "$file" "$at" 10; printf 'red'; } | serve "half a password"
{ request test "$file" "$at" 4611686018427387904; printf 'redteam-pw'; } | serve "a password of 4 EiB"
{ request test "$file" "$at" 18446744073709551615; printf 'redteam-pw'; } | serve "a password of the largest size"
{ request ../../../escaped "$file" "$at" 10; printf 'redteam-pw'; } | serve "a name with .."
{ request 'a\nb' "$file" "$at" 10; printf 'redteam-pw'; } | serve "a name with a line break"
{ request test /dev/null "$at" 10; printf 'redteam-pw'; } | serve "a device as the file"
{ request test "$HOME" "$at" 10; printf 'redteam-pw'; } | serve "a folder as the file"
{ request test "$file" / 10; printf 'redteam-pw'; } | serve "/ as the folder"
find "$HOME" -name '*escaped*' | grep -v on.noindex | grep . && bad="$bad; a folder outside"
echo "--- nobody reads the answer"
mkdir -p -m 700 "$at"
{ request test "$file" "$at" 10; printf 'redteam-pw'; } | arch -arm64 "$VV" serve 2>/dev/null | true
for ((i = 0; i < 160; i++)); do /sbin/mount | grep -qF " on $HOME/" || break; sleep 0.25; done
/sbin/mount | grep -qF " on $HOME/" && bad="$bad; on with nobody waiting"
echo "--- odd names and folders on the command line"
for name in ../x a/b 'a b' '' "$(printf 'a\nb')" -- "$(head -c 40 /dev/zero | tr '\0' a)"; do
    printf 'redteam-pw\n' | vv create "$name" --size 32M --quick --password-stdin --json >/dev/null 2>&1 && bad="$bad; name '$name' accepted"
done
n=0
for folder in "with space" "a on b (c" "quote'\"\$(id)" "ünï" "$(printf 'line\nbreak')"; do
    n=$((n + 1))
    printf 'redteam-pw\n' | vv create "odd-$n" --size 32M --quick --mount "$HOME/vvault/$folder" --password-stdin --json >/dev/null 2>&1 || { echo "$folder: not created"; continue; }
    said=$(try_on "odd-$n")
    echo "$(tr '\n' '~' <<<"$folder"): $? $(cut -c1-160 <<<"$said" | sed "s#$HOME#~#g")"
    vv off "odd-$n" --json >/dev/null 2>&1 || bad="$bad; odd-$n does not turn off"
done
echo "--- the guard, built to report memory errors"
clang -arch arm64 -g -O1 -fstack-protector-all -fsanitize=undefined,bounds -fno-sanitize-recover=all -framework DiskArbitration -framework CoreFoundation -framework IOKit \
    "$ROOT/src/mac/mount-guard.c" -o "$HOME/guard" || not_run "the guard does not build"
# The guard takes only an image in a run folder of this account.
mkdir "$HOME/none"
# No name of a disk that exists: what the guard is told is its own disk, it detaches in the end.
guard() { MallocGuardEdges=1 MallocScribble=1 MallocErrorAbort=1 perl -e 'alarm 60; exec @ARGV' "$HOME/guard" "$HOME/none/nfs/disk.img" >"$HOME/out" 2>"$HOME/err"; }
long=$(head -c 9000 /dev/zero | tr '\0' d)
for input in "" "mount" "mount disk9999s1" "mount disk9999s1 $HOME/none" "mount $long $long" "$long" "mount s /" "look" "$(printf 'mount \x01\xff disk\nlook')"; do
    printf '%s\n' "$input" | guard
    status=$?
    echo "$(head -c 40 <<<"$input" | LC_ALL=C tr '\n' '~'): exit $status $(tr '\n' ' ' <"$HOME/out")"
    [[ $status == 0 ]] || bad="$bad; the guard ends with $status"
    grep -E 'runtime error|malloc:|stack smashing' "$HOME/err" && bad="$bad; memory error in the guard"
done
must_on test
[[ -z "$bad" ]] || through "${bad#; }"
held "refused, nothing left behind, and the vault still turns on"
