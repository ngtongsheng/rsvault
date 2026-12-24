#!/usr/bin/env bash
# First look at what another account on the same Mac can reach. Prints facts, judges nothing yet.
# Usage: privacy.sh <shared-vault binary>
set -uo pipefail

tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fixtures=$(cd "$(dirname "$0")/../fixtures" && pwd)
password=spike-dummy-password
other=vaultother
base=/Users/Shared/privacy
sudo rm -rf "$base"
mkdir "$base"
chmod 755 "$base"
cd /

step() { printf '\n== %s\n' "$*"; }
limit() {
    local seconds=$1 pid ticks=0
    shift
    "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$ticks" -ge $((seconds * 10)) ]; then
            disown "$pid"
            sudo kill -9 "$pid" 2>/dev/null
            echo "HUNG"
            return 124
        fi
        sleep 0.1
        ticks=$((ticks + 1))
    done
    wait "$pid"
}
show() {
    echo "\$ $*"
    limit 30 "$@" 2>&1 | head -${lines:-12} | cut -c 1-240
}
as_other() { show sudo -n -u "$other" -H "$@"; }
nodes() { ls -l /dev/disk* /dev/rdisk* | awk '{ print $1, $3, $4, $NF }' | tail -${1:-12}; }

step "Accounts"
sw_vers
sudo sysadminctl -addUser "$other" -password "dummy-Pass-81" 2>&1 | tail -3
id
id "$other"
sudo -n -u "$other" -H sudo -n true 2>&1 | head -2
umask

step "Rules"
for what in mount unmount eject adopt encode rename; do
    for kind in removable external internal; do
        echo "$kind.$what: $(security authorizationdb read "system.volume.$kind.$what" 2>/dev/null | tr -d '\t\n' | sed 's/.*<dict>//' | cut -c 1-420)"
    done
done
man hdiutil 2>/dev/null | col -b | grep -n -i -E 'owners|mode|uid|private|nomount|/dev entr|permission' | head -60
diskutil image attach --help 2>&1 | head -40
man mount_exfat 2>/dev/null | col -b | head -60

step "Vault"
gzip -dc "$fixtures/windows-made.rsv.gz" >"$base/w.rsv"
printf '%s\n' "$password" | "$tool" export "$base/w.rsv" "$base/plain.img"
printf '%s\n' "$password" | "$tool" import --dense "$base/w.img" "$base/vault.rsv" 2>/dev/null ||
    printf '%s\n' "$password" | "$tool" import --dense "$base/plain.img" "$base/vault.rsv"

# Every change of owner and mode of the nodes of new disks, with times.
cat >"$base/watch.pl" <<'EOF'
use strict; use Time::HiRes qw(time);
$| = 1;
my ($seconds) = @ARGV; my $end = time + $seconds; my (%seen, %old);
$old{$_} = 1 for glob('/dev/disk* /dev/rdisk*');
my $start = time; my $rounds = 0;
while (time < $end) {
    $rounds++;
    opendir(my $dev, '/dev') or die;
    for my $name (grep { /^r?disk/ } readdir $dev) {
        next if $old{"/dev/$name"};
        my @s = stat "/dev/$name" or next;
        my $now = sprintf '%04o uid %d gid %d', $s[2] & 07777, $s[4], $s[5];
        next if ($seen{$name} // '') eq $now;
        $seen{$name} = $now;
        printf "%8.1f ms %s %s\n", (time - $start) * 1000, $name, $now;
    }
}
print "$rounds rounds\n";
EOF
# The other account: opens every new node it can, keeps the handle, and reads through it at the end.
cat >"$base/hold.pl" <<'EOF'
use strict; use Fcntl; use Time::HiRes qw(time sleep);
$| = 1;
my ($seconds) = @ARGV; my $start = time; my (%old, %held, %refused);
$old{$_} = 1 for glob('/dev/disk* /dev/rdisk*');
while (time - $start < $seconds) {
    opendir(my $dev, '/dev') or die;
    for my $name (grep { /^r?disk/ } readdir $dev) {
        next if $old{"/dev/$name"} || $held{$name};
        if (sysopen(my $fh, "/dev/$name", O_RDONLY)) {
            $held{$name} = $fh;
            printf "%8.1f ms opened %s\n", (time - $start) * 1000, $name;
        } elsif (!$refused{$name . $!}++) { printf "%8.1f ms %s: %s\n", (time - $start) * 1000, $name, $!; }
    }
}
for my $name (sort keys %held) {
    my $fh = $held{$name}; my $found = 0; my $read = 0;
    sysseek($fh, 0, 0);
    while (my $n = sysread($fh, my $bytes, 1048576)) { $read += $n; $found++ if $bytes =~ /EXFAT   |hello/; }
    print "handle $name: read $read bytes, $found parts with known bytes, $!\n";
}
EOF
chmod -R a+rX "$base"

turn_on() {
    mkdir -p "$base/open"
    log=$base/server.log
    "$tool" on "$@" "$base/vault.rsv" "$base/open" < <(printf '%s\n' "$password") >"$log" 2>&1 &
    for _ in $(seq 300); do grep -q '^on: ' "$log" && break; sleep 0.1; done
    cat "$log"
    disk=$(mount | grep -F " on $base/open (" | awk '{ print $1 }')
    whole=${disk%s[0-9]*}
    raw=/dev/r${disk#/dev/}
}
turn_off() { show "$tool" off "$base/open"; }

for how in "" --diskutil; do
    step "Vault on, ${how:-hdiutil}"
    perl "$base/watch.pl" 12 >"$base/watch.log" &
    sudo -n -u "$other" perl "$base/hold.pl" 12 >"$base/hold.log" 2>&1 &
    sleep 0.5
    turn_on $how
    nodes 8
    mount | tail -3
    ls -lan "$base/open" | head -5
    hdiutil info | tail -30
    lines=60 show diskutil info "$disk"
    show ls -ldn "$base/open" "$TMPDIR"
    ps -axo user,uid,command | grep -iE 'shared-vault|diskimage|hdiutil|exfat|mount_nfs' | grep -v grep | cut -c 1-300
    as_other ls -la "$base/open"
    as_other cat "$base/open/hello.txt"
    as_other sh -c "echo x >$base/open/by-other.txt && echo wrote"
    vol=$(stat -f '/.vol/%d/%i' "$base/open")
    file=$(stat -f '/.vol/%d/%i' "$base/open/hello.txt")
    echo "$vol $file"
    show ls "$vol"
    show cat "$file"
    as_other ls "$vol"
    as_other cat "$file"
    as_other sh -c "head -c 1048576 $disk | wc -c"
    as_other sh -c "head -c 1048576 $raw | wc -c"
    as_other sh -c "head -c 1048576 $whole | wc -c"
    as_other sh -c "head -c 512 /dev/zero | dd of=$disk oseek=40000 conv=notrunc"
    as_other diskutil list "$whole"
    as_other hdiutil info
    as_other sh -c "ps -axo command | grep -E 'shared-vault|hdiutil|diskimage' | grep -v grep"
    as_other sh -c "ioreg -l -w0 | grep -iE 'image-path|disk.img|SPIKE' | head"
    as_other ls -la "$TMPDIR"
    as_other diskutil unmount "$disk"
    mount | grep -c "$base/open"
    sudo -u "$other" mkdir -p "/Users/Shared/by-other"
    as_other diskutil mount -mountPoint /Users/Shared/by-other "$disk"
    as_other diskutil mount "$disk"
    mount | grep "$disk"
    as_other sh -c "ls -la /Users/Shared/by-other"
    as_other hdiutil detach "$whole"
    as_other diskutil eject "$whole"
    mount | grep -E "$disk"
    nodes 4
    wait %1 %2 2>/dev/null
    cat "$base/watch.log" "$base/hold.log"
    if mount | grep -qF " on $base/open ("; then :; else
        echo "volume is no longer at its folder"
        show hdiutil detach "$whole"
        for m in $(mount | grep shared-vault- | awk '{ print $3 }'); do show umount "$m"; done
    fi
    turn_off
    pkill -f "$tool on"
    sleep 2
done

step "Plain image: modes, owners, attach without mount"
for mode in 600 644 666; do
    cp "$base/plain.img" "$base/p$mode.img"
    chmod $mode "$base/p$mode.img"
    for extra in "" "-owners on"; do
        out=$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount $extra "$base/p$mode.img" 2>&1)
        echo "image mode $mode $extra: $out"
        d=$(echo "$out" | awk 'NR == 1 { print $1 }')
        nodes 4
        part=$(echo "$out" | awk '/^\/dev/ { last = $1 } END { print last }')
        if [ "$mode" = 600 ]; then
            show chmod 600 "$d" "/dev/r${d#/dev/}" "$part" "/dev/r${part#/dev/}"
            nodes 4
            mkdir -p "$base/m"
            show diskutil mount nobrowse -mountPoint "$base/m" "$part"
            mount | grep "$part"; nodes 4
            show diskutil unmount "$part"
            show diskutil mount -mountOptions nobrowse,owners -mountPoint "$base/m" "$part"
            mount | grep "$part"
            show umount "$base/m"
            show mount -t exfat -o nobrowse,nodev,nosuid "$part" "$base/m"
            mount | grep "$part"
            show ls -ldn "$base/m"
            as_other ls "$base/m"
            show umount "$base/m"
            show /sbin/mount_exfat -u "$(id -u)" -g "$(id -g)" -m 700 "$part" "$base/m"
            mount | grep "$part"
            as_other ls "$base/m"
            show umount "$base/m"
        fi
        show hdiutil detach "$d"
    done
done
sudo rm -rf /Users/Shared/by-other
