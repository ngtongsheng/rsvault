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
}
entry() {
    pass | "$tool" export "$base/v.rsv" "$base/x.img" >/dev/null
    perl -0777 -ne 'my $n = join "", map { "$_\0" } split //, "synced.txt"; my $i = index($_, $n); print "  in the vault: ", $i < 0 ? "NO entry" : "entry at sector " . int($i / 512), "\n"; print "  volume flags ", ord(substr $_, 128 * 512 + 106, 1), "\n"' "$base/x.img"
}
for round in 1 2 3 4 5 6; do
for flags in "" --plain; do
    echo "=== round $round '$flags'"
    cp "$base/clean.rsv" "$base/v.rsv"
    on
    n=$(wc -l <"$base/log")
    echo hello >"$base/source"
    dd if="$base/source" of="$base/open/synced.txt" conv=fsync 2>/dev/null
    echo "  now $(perl -e 'print time')"
    pkill -9 -f "$tool on"
    tail -n +$((n + 1)) "$base/log" | grep -v getattr
    sleep 3
    entry
    s=$(perl -MTime::HiRes=time -e 'print time')
    "$tool" off "$base/open" 2>&1 | tail -1
    perl -MTime::HiRes=time -e 'printf "  off took %d ms\n", (time - $ARGV[0]) * 1000' "$s"
    entry
    on
    ls "$base/open"
    grep -c getattr "$base/log"
    grep -vE 'getattr|PROBE read' "$base/log" | head -40
    grep -A 4 -B 4 "PROBE open [0-9]\{3,\}" "$base/log" | head -30
    "$tool" off "$base/open" | tail -1
    sleep 1
done
done
