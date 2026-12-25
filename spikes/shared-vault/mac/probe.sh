#!/usr/bin/env bash
# Temporary: when does a file written with fsync reach the server?
set -uo pipefail
tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fixtures=$(cd "$(dirname "$0")/../fixtures" && pwd)
base=$(mktemp -d)
mkdir "$base/open"
gzip -dc "$fixtures/windows-made.rsv.gz" >"$base/w.rsv"
echo dummy >/dev/null
printf 'spike-dummy-password\n' | "$tool" export "$base/w.rsv" "$base/p.img"
printf 'spike-dummy-password\n' | "$tool" import --dense "$base/p.img" "$base/clean.rsv"
on() {
    "$tool" on $flags "$base/v.rsv" "$base/open" < <(printf 'spike-dummy-password\n') >"$base/log" 2>&1 &
    server=$!
    for _ in $(seq 600); do grep -q '^on: ' "$base/log" && return; sleep 0.05; done
    cat "$base/log"
}
state() { echo "  $1: $(grep -c '^write' "$base/log") writes, $(grep -c '^flush' "$base/log") flushes"; }
for flags in "" --diskutil; do
for nfs in "" 1; do
for exfat in "" ,sync ,noasync; do
    [ "$flags" = --diskutil ] && [ -n "$exfat" ] && continue
    unset PROBE_NFS_SYNC
    [ -n "$nfs" ] && export PROBE_NFS_SYNC=1
    export PROBE_EXFAT=$exfat
    for how in fsync full; do
        echo "== flags '$flags' nfs sync '$nfs' exfat '$exfat' $how"
        cp "$base/clean.rsv" "$base/v.rsv"
        on
        mount | grep "$base/open"
        sleep 1
        state before
        if [ $how = fsync ]; then echo hello | dd of="$base/open/synced.txt" conv=fsync 2>/dev/null
        else perl -MFcntl -e 'open(F, ">", $ARGV[0]) or die; syswrite(F, "hello\n"); my $r = fcntl(F, 51, 0); print "  full fsync: ", defined $r ? "ok" : $!, "\n"' "$base/open/synced.txt"; fi
        state "at once"; sleep 0.3; state "0.3 s"; sleep 2.7; state "3 s"
        if [ $how = fsync ]; then
            perl -MTime::HiRes=time -e 'my $s=time; for (1..100) { open(F, ">", "$ARGV[0]/f$_"); print F "x" x 5000; close F } printf "  100 small files: %d ms\n", (time-$s)*1000' "$base/open"
            dd if=/dev/zero of="$base/open/big" bs=1048576 count=8 conv=fsync 2>&1 | tail -1
        fi
        disown $server
        kill -9 $server
        sleep 1
        "$tool" off "$base/open" 2>&1 | tail -1
        on
        [ "$(cat "$base/open/synced.txt" 2>&1)" = hello ] && echo "  SURVIVED" || echo "  LOST"
        "$tool" off "$base/open" >/dev/null
        wait $server
    done
done
done
done
