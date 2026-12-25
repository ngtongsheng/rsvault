#!/usr/bin/env bash
# Opens the vault made on Windows as a folder on macOS, checks and changes its files, and measures it.
# Runs as a normal user. Usage: roundtrip.sh <shared-vault binary> <new output folder>
# The output folder gets mac-written.rsv, mac-written.sha256 and the logs of every server.
set -euo pipefail

tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mkdir "$2"
out=$(cd "$2" && pwd)
fixtures=$(cd "$(dirname "$0")/../fixtures" && pwd)
password=spike-dummy-password
marker='plain marker written on the mac'
work=$(mktemp -d "${TMPDIR:-/tmp}/roundtrip.XXXXXX")
work=$(cd "$work" && pwd -P)
temp=$(dirname "$work")
mnt=$work/open
mkdir "$mnt"
server=
turn=0

step() { printf '\n== %s\n' "$*"; }
fail() {
    echo "FAILED: $*" >&2
    if [ -n "$server" ]; then cat "$log" >&2; fi
    mount >&2
    exit 1
}
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }

# limit <seconds> <command...>: exit 124 when it does not end. The command may be stuck in the kernel, so it is not waited for.
limit() {
    local seconds=$1 pid ticks=0
    shift
    "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$ticks" -ge $((seconds * 10)) ]; then
            disown "$pid"
            kill -9 "$pid" 2>/dev/null || true
            return 124
        fi
        sleep 0.1
        ticks=$((ticks + 1))
    done
    wait "$pid"
}

# try <seconds> <label> <command...>: reports what happens, never stops the script.
try() {
    local seconds=$1 label=$2 start code=0
    shift 2
    start=$(now_ms)
    limit "$seconds" "$@" >"$work/try.log" 2>&1 || code=$?
    if [ "$code" = 124 ]; then code="HUNG, stopped waiting"; fi
    echo "$label: exit $code after $(($(now_ms) - start)) ms: $(tr '\n' ' ' <"$work/try.log" | cut -c 1-300)"
}

# turn_on <vault> [option]: starts a server and waits until the folder is open.
turn_on() {
    local vault=$1 start
    shift
    turn=$((turn + 1))
    log=$out/server-$turn.log
    start=$(now_ms)
    "$tool" on "$@" "$vault" "$mnt" < <(printf '%s\n' "$password") >"$log" 2>&1 &
    server=$!
    until grep -q '^on: ' "$log"; do
        kill -0 "$server" 2>/dev/null || fail "the server ended"
        [ $(($(now_ms) - start)) -lt 90000 ] || fail "on took over 90 s"
        sleep 0.02
    done
    mount | grep -qF " on $mnt (" || fail "nothing is mounted at the folder"
    echo "$(grep '^on: ' "$log") (total $(($(now_ms) - start)) ms)"
}

turn_off() {
    local start
    start=$(now_ms)
    "$tool" off "$mnt" || fail "off"
    echo "off took $(($(now_ms) - start)) ms"
    wait "$server" || fail "the server reported an error"
    grep '^off: ' "$log"
    server=
}

# Everything an open vault makes outside the vault file.
leftovers() {
    mount | grep -E "shared-vault|fuser-|$work" || true
    hdiutil info | grep -E 'shared-vault|disk\.img' || true
    find "$temp" /tmp/ -maxdepth 1 \( -name 'fuser-*' -o -name 'shared-vault-*' \) 2>/dev/null || true
    pgrep -fl "$tool" || true
    ls -A "$mnt"
}

no_leftovers() {
    local left
    left=$(leftovers)
    [ -z "$left" ] || fail "left behind: $left"
    echo "nothing left: no mount, disk, socket, folder or process"
}

flushes() { grep -c '^flush ' "$log" || true; }

step "System"
sw_vers
uname -m
echo "page size $(pagesize), user id $(id -u)"

step "Dense vault from the Windows fixture"
gzip -dc "$fixtures/windows-made.rsv.gz" >"$work/windows-made.rsv"
printf '%s\n' "$password" | "$tool" export "$work/windows-made.rsv" "$work/windows-made.img"
printf '%s\n' "$password" | "$tool" import --dense "$work/windows-made.img" "$work/vault.rsv"
cp "$work/vault.rsv" "$work/bench.rsv"
ls -l "$work"

step "First on: files written by Windows"
turn_on "$work/vault.rsv"
cat "$log"
# The check below must be able to see a leftover, so it has to report this open vault.
[ -n "$(leftovers)" ] || fail "the leftover check sees nothing while the vault is on"
leftovers
mount | grep -F "$mnt"
hdiutil info | sed -n '/^image-path .*disk\.img$/,$p'
ls -la "$mnt"
(cd "$mnt" && shasum -a 256 -c "$fixtures/windows-made.sha256")

step "Write and delete"
source=$work/source
mkdir -p "$source/mac folder/内层"
echo "$marker" >"$source/from-mac.txt"
head -c 5242880 /dev/urandom >"$source/mac folder/five-mib.bin"
echo 'accented name from the mac' >"$source/naïve résumé.txt"
echo 'Chinese name from the mac' >"$source/mac folder/内层/来自苹果电脑.txt"
(cd "$source" && find . -type f) | while read -r name; do
    mkdir -p "$mnt/$(dirname "$name")"
    cp -X "$source/$name" "$mnt/$name"
done
rm "$mnt/hello.txt"
{
    grep -v '  hello.txt$' "$fixtures/windows-made.sha256"
    # Hashes of the sources, not of what the mount gives back.
    (cd "$source" && shasum -a 256 'from-mac.txt' 'mac folder/five-mib.bin' 'naïve résumé.txt' 'mac folder/内层/来自苹果电脑.txt')
} >"$out/mac-written.sha256"
before=$(flushes)
sync
sleep 1
echo "flushes: $before before sync, $(flushes) after"
turn_off
no_leftovers

step "Second on: everything again"
turn_on "$work/vault.rsv"
(cd "$mnt" && shasum -a 256 -c "$out/mac-written.sha256")
[ "$(wc -l <"$out/mac-written.sha256")" -eq 8 ] || fail "the hash list does not have 8 files"
[ ! -e "$mnt/hello.txt" ] || fail "the deleted file is back"
echo "all entries, with those macOS added:"
(cd "$mnt" && find . -mindepth 1 | sort)
turn_off
no_leftovers

step "The vault file is opaque"
printf '%s\n' "$password" | "$tool" export "$work/vault.rsv" "$work/after.img"
# The search finds the marker in the plain disk, so finding none in the vault means something.
grep -qaF "$marker" "$work/after.img" || fail "the marker is not in the plain disk either"
if grep -qaF "$marker" "$work/vault.rsv"; then fail "the marker is readable in the vault file"; fi
echo "marker found in the exported disk, not in the vault file"
cp "$work/vault.rsv" "$out/mac-written.rsv"
(cd "$out" && shasum -a 256 mac-written.rsv)

step "Wrong password"
if printf 'wrong\n' | "$tool" on "$work/vault.rsv" "$mnt"; then fail "a wrong password opened the vault"; fi
no_leftovers

step "Speed: 24 MiB, three rounds, remounted between write and read"
head -c 25165824 /dev/urandom >"$work/big.bin"
turn_on "$work/bench.rsv"
rm -r "$mnt/pattern.bin" "$mnt/folder"
for round in 1 2 3; do
    rm -f "$mnt/big.bin"
    sync
    echo "round $round write, with fsync: $(dd if="$work/big.bin" of="$mnt/big.bin" bs=1048576 conv=fsync 2>&1 | tail -1)"
    turn_off
    turn_on "$work/bench.rsv"
    echo "round $round read: $(dd if="$mnt/big.bin" of=/dev/null bs=1048576 2>&1 | tail -1)"
    cmp "$work/big.bin" "$mnt/big.bin"
done
turn_off
echo "same disk as a plain image file, for comparison"
hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -mountpoint "$mnt" "$work/windows-made.img" >"$work/plain.log"
rm -r "$mnt/pattern.bin" "$mnt/folder"
echo "plain write, with fsync: $(dd if="$work/big.bin" of="$mnt/big.bin" bs=1048576 conv=fsync 2>&1 | tail -1)"
hdiutil detach "$(awk 'NR == 1 { print $1 }' "$work/plain.log")" >/dev/null
hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -mountpoint "$mnt" "$work/windows-made.img" >"$work/plain.log"
echo "plain read: $(dd if="$mnt/big.bin" of=/dev/null bs=1048576 2>&1 | tail -1)"
hdiutil detach "$(awk 'NR == 1 { print $1 }' "$work/plain.log")" >/dev/null
no_leftovers

# A full fsync, which macOS asks for where a file must survive a loss of power. A plain fsync may leave it in the disk's
# own cache, and that is where a killed server's disk loses it.
full_fsync() {
    perl -MIO::Handle -e 'open(my $in, "<", $ARGV[0]) && open(my $out, ">", $ARGV[1]) or die $!; print {$out} <$in>; $out->flush; fcntl($out, 51, 0) or die $!' "$1" "$2"
}

# killed_vault [option]: opens a copy of the vault, writes one file through to it and kills the server.
killed_vault() {
    cp "$work/vault.rsv" "$work/killed.rsv"
    turn_on "$work/killed.rsv" "$@"
    local before
    before=$(flushes)
    if [ "$sync" = full ]; then
        full_fsync "$source/from-mac.txt" "$mnt/synced.txt"
    else
        dd if="$source/from-mac.txt" of="$mnt/synced.txt" conv=fsync 2>/dev/null
    fi
    echo "flushes: $before before a $sync fsync, $(flushes) after"
    disown "$server"
    kill -9 "$server"
    server=
    sleep 3
}

# recovered: the cleanup left nothing, and the vault opens again with what was synced.
recovered() {
    no_leftovers
    turn_on "$work/killed.rsv"
    cmp "$source/from-mac.txt" "$mnt/synced.txt"
    echo "the file synced before the kill is there"
    (cd "$mnt" && shasum -a 256 -c "$out/mac-written.sha256")
    turn_off
    no_leftovers
}

sync=full
step "Server killed, cleaned up at once"
killed_vault
try 90 "off" "$tool" off "$mnt"
recovered

step "Server killed, folder used before the cleanup"
killed_vault
try 15 "hdiutil info" hdiutil info
mount | grep -E 'shared-vault|roundtrip' || true
try 15 "list the folder" ls "$mnt"
try 15 "read a file" cat "$mnt/pattern.bin"
try 15 "write a file" cp "$source/from-mac.txt" "$mnt/after-kill.txt"
try 90 "off" "$tool" off "$mnt"
recovered

step "Server killed with a watcher"
killed_vault --watcher
mount | grep -E 'shared-vault|roundtrip' || true
try 15 "hdiutil info" hdiutil info
try 15 "list the folder" ls "$mnt"
try 15 "read a file" cat "$mnt/pattern.bin"
try 15 "write a file" cp "$source/from-mac.txt" "$mnt/after-kill.txt"
try 90 "off" "$tool" off "$mnt"
recovered

step "Server killed right after a plain fsync, only reported"
sync=plain
for attach in protected --plain; do
    if [ "$attach" = protected ]; then killed_vault; else killed_vault "$attach"; fi
    try 90 "off" "$tool" off "$mnt"
    turn_on "$work/killed.rsv"
    if cmp "$source/from-mac.txt" "$mnt/synced.txt"; then echo "$attach: the file is there"; else echo "$attach: the file is LOST"; fi
    (cd "$mnt" && shasum -a 256 -c "$out/mac-written.sha256")
    turn_off
done

# Last, and allowed to fail: macOS 27 calls hdiutil attach deprecated and names this as its replacement.
step "Attached with diskutil instead of hdiutil"
diskutil image attach --help 2>&1 | head -30 || true
with_diskutil() {
    turn_on "$work/vault.rsv" --diskutil
    cat "$log"
    mount | grep -F "$mnt"
    (cd "$mnt" && shasum -a 256 -c "$out/mac-written.sha256") || fail "hashes"
    turn_off
    no_leftovers
}
if (with_diskutil); then echo "diskutil works"; else echo "diskutil does NOT work"; fi

rm -r "$work"
step "Done"
