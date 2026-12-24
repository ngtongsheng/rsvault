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
as_sudo() { show sudo -n -u "$other" -H "$@"; }
as_other() { show ssh -n -i "$base/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$other@localhost" "$(printf '%q ' "$@")"; }
nodes() { ls -l /dev/disk* /dev/rdisk* | awk '{ print $1, $3, $4, $NF }' | tail -${1:-12}; }

step "Accounts"
sw_vers
sudo sysadminctl -addUser "$other" -password "dummy-Pass-81" 2>&1 | tail -3
id
id "$other"
sudo -n -u "$other" -H sudo -n true 2>&1 | head -2
umask


step "ssh"
ssh-keygen -q -t ed25519 -N '' -f "$base/key"
sudo mkdir -p "/Users/$other/.ssh"
sudo cp "$base/key.pub" "/Users/$other/.ssh/authorized_keys"
sudo chown -R "$other" "/Users/$other/.ssh"
sudo chmod 700 "/Users/$other/.ssh"
sudo dseditgroup -o edit -a "$other" -t user com.apple.access_ssh
sudo launchctl enable system/com.openssh.sshd
sudo launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist
sleep 2
as_other id
as_other launchctl managername
as_sudo launchctl managername

step "Rules"
plutil -convert json -o - /System/Library/Security/authorization.plist | python3 -c '
import json, sys
for part, rules in json.load(sys.stdin).items():
    if isinstance(rules, dict):
        for name, rule in rules.items():
            if "system.volume" in name or name in ("", "is-admin", "allow"): print(part, repr(name), json.dumps(rule))
'
for right in system.volume.removable.mount system.volume.removable.unmount system.volume.external.mount system.volume. ""; do
    show security authorizationdb read "$right"
done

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


cat >"$base/events.c" <<'EOF'
#include <CoreServices/CoreServices.h>
#include <stdio.h>
static void seen(ConstFSEventStreamRef s, void *i, size_t n, void *paths, const FSEventStreamEventFlags f[], const FSEventStreamEventId d[]) {
    for (size_t k = 0; k < n; k++) printf("event %s\n", ((char **)paths)[k]);
    fflush(stdout);
}
int main(int c, char **v) {
    CFStringRef path = CFStringCreateWithCString(NULL, v[1], kCFStringEncodingUTF8);
    CFArrayRef paths = CFArrayCreate(NULL, (const void **)&path, 1, &kCFTypeArrayCallBacks);
    FSEventStreamRef s = FSEventStreamCreate(NULL, seen, NULL, paths, kFSEventStreamEventIdSinceNow, 0.1, kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer);
    FSEventStreamScheduleWithRunLoop(s, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    printf("started %d\n", FSEventStreamStart(s)); fflush(stdout);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, atof(v[2]), false);
}
EOF
clang -Wno-deprecated-declarations -framework CoreServices -o "$base/events" "$base/events.c"
sudo -u "$other" mkdir -p /Users/Shared/by-other

for folder in plain closed; do
    step "Remount attacks, $folder folder"
    if [ $folder = closed ]; then chmod 755 "$base"; mkdir -p "$base/parent"; chmod 700 "$base/parent"; at=$base/parent/open; else at=$base/open; fi
    mkdir -p "$at"
    log=$base/server.log
    "$tool" on --diskutil "$base/vault.rsv" "$at" < <(printf '%s\n' "$password") >"$log" 2>&1 &
    for _ in $(seq 300); do grep -q '^on: ' "$log" && break; sleep 0.1; done
    disk=$(mount | grep -F " on $at (" | awk '{ print $1 }')
    whole=${disk%s[0-9]*}
    raw=/dev/r${disk#/dev/}
    echo "$disk $whole"
    as_other cat "$at/hello.txt"
    ssh -n -i "$base/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$other@localhost" "$base/events '$at' 6 & $base/events / 6 & wait" >"$base/events.log" 2>&1 &
    events=$!
    sleep 2
    echo secret >"$at/secret-name.txt"
    wait $events
    grep -E 'started|secret-name' "$base/events.log"
    show mdutil -s "$at"
    show sudo mdutil -i on "$at"
    show sudo mdutil -i on /
    sleep 5
    show mdfind -onlyin "$at" -name hello
    as_other mdfind -onlyin "$at" -name hello
    as_other mdfind -name secret-name
    as_other df -h "$at"
    as_other umount "$at"
    as_other diskutil unmount "$disk"
    as_other diskutil unmount force "$disk"
    mount | grep "$disk"
    as_other diskutil mount -mountPoint /Users/Shared/by-other "$disk"
    as_other diskutil mount "$disk"
    as_other hdiutil detach "$whole"
    as_other hdiutil detach -force "$whole"
    as_other diskutil eject "$whole"
    mount | grep "$disk"
    echo "-- and with sudo -u"
    if ! mount | grep -q "^$disk on"; then show diskutil mount -mountPoint "$at" "$disk"; fi
    as_sudo diskutil unmount "$disk"
    as_other diskutil mount -mountPoint /Users/Shared/by-other "$disk"
    as_other ls /Users/Shared/by-other
    as_sudo diskutil mount -mountPoint /Users/Shared/by-other "$disk"
    mount | grep "$disk"
    show diskutil unmount "$disk"
    show diskutil eject "$whole"
    for m in $(mount | grep shared-vault- | awk '{ print $3 }'); do show umount "$m"; done
    sleep 2
    cat "$log" | tail -3
done

step "Ways for the owner to mount without Disk Arbitration"
cp "$base/plain.img" "$base/p.img"; chmod 600 "$base/p.img"
out=$(diskutil image attach --noMount "$base/p.img"); echo "$out"
part=$(echo "$out" | awk '/s1/ { print $1 }'); whole=${part%s1}
mkdir -p "$base/m"; chmod 700 "$base/m"
for try in "mount -F -t exfat -o nobrowse,nodev,nosuid" "mount -t exfat -o nobrowse,nodev,nosuid" "mount -t exfat -o nobrowse,owners,nodev,nosuid" "mount_exfat -o nobrowse,owners,nodev,nosuid -u 501 -g 20 -m 700" "mount_exfat -o nobrowse,nodev,nosuid"; do
    show $try "$part" "$base/m"
    mount | grep "^$part"
    ls -ldn "$base/m"
    as_other ls "$base/m"
    as_other diskutil unmount "$part"
    show umount "$base/m"
done
echo "-- first sector gone after the mount, then unmounted: can it still be mounted?"
show mount -F -t exfat -o nobrowse "$part" "$base/m"
show ls "$base/m"
show diskutil info "$part"
show umount "$base/m"
show diskutil eject "$whole"
sudo rm -rf /Users/Shared/by-other
