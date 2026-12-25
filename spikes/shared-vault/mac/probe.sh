#!/usr/bin/env bash
# Temporary: is a synced file in the vault when the server is killed, and what holds up the next opening?
set -uo pipefail
tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fixtures=$(cd "$(dirname "$0")/../fixtures" && pwd)
base=$(mktemp -d)
mkdir "$base/open"
gzip -dc "$fixtures/windows-made.rsv.gz" >"$base/w.rsv"
pass() { printf 'spike-dummy-password\n'; }
pass | "$tool" export "$base/w.rsv" "$base/p.img"
pass | "$tool" import --dense "$base/p.img" "$base/clean.rsv"
on() {
    "$tool" on $flags "$base/v.rsv" "$base/open" < <(pass) 2>&1 | perl -MTime::HiRes=time -ne 'BEGIN { $| = 1; $s = time } printf "%6d %s", (time - $s) * 1000, $_' >"$base/log" &
    for _ in $(seq 800); do grep -q ' on: ' "$base/log" && return; sleep 0.05; done
    echo "ON FAILED"
    cat "$base/log"
    ps -axo pid,ppid,stat,etime,command | grep -E 'shared-vault|diskutil|mount|diskimages' | grep -v grep
    sample "$(pgrep -f "$tool on" | head -1)" 1 2>/dev/null | head -120
    mount | tail -3
    pkill -9 -f "$tool on"
    exit 1
}
entry() {
    rm -f "$base/x.img"
    pass | "$tool" export "$base/v.rsv" "$base/x.img" >/dev/null
    perl -0777 -ne 'my $n = join "", map { "$_\0" } split //, "synced.txt"; my $i = index($_, $n); print "  in the vault: ", $i < 0 ? "NO entry" : "entry at sector " . int($i / 512), "\n"; print "  volume flags ", ord(substr $_, 128 * 512 + 106, 1), "\n"' "$base/x.img"
}
flags=
(sleep 560; echo TOO LONG; kill -9 $) &
for combo in nfs both; do
for round in 1 2 3 4 5 6; do
    export PROBE_NFS=1
    unset PROBE_EXFAT
    [ $combo = both ] && export PROBE_EXFAT=1
    echo "=== round $round $combo"
    cp "$base/clean.rsv" "$base/v.rsv"
    on
    n=$(wc -l <"$base/log")
    echo hello >"$base/source"
    dd if="$base/source" of="$base/open/synced.txt" conv=fsync 2>/dev/null
    pkill -9 -f "$tool on"
    sleep 1
    tail -n +$((n + 1)) "$base/log" | grep write
    entry
    "$tool" off "$base/open" 2>&1 | tail -1
    on
    cat "$base/open/synced.txt"
    grep -E 'write|hidden' "$base/log"
    ls -a "$base/open" | grep opening
    perl -MTime::HiRes=time -e 'my $s=time; for (1..100) { open(F, ">", "$ARGV[0]/f$_"); print F "x" x 5000; close F } printf "  100 small files: %d ms\n", (time-$s)*1000' "$base/open"
    dd if=/dev/zero of="$base/open/big" bs=1048576 count=8 conv=fsync 2>&1 | tail -1
    "$tool" off "$base/open" | tail -1
done
done
