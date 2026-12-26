#!/usr/bin/env bash
# Attacks an open vault from a second standard account, first opened the plain ways and then protected, and prints one
# line per attack and state. Fails if a result is not the expected one.
# Runs as a normal user, without sudo. The attacks run as the account of attack-account.sh, which has to be started, and
# go there through attack-job.sh.
# Usage: privacy.sh <shared-vault binary> <attacks|races> <state...>
# States: plain (hdiutil attach), diskutil (diskutil image attach), protected.
set -uo pipefail

tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fixtures=$(cd "$(dirname "$0")/../fixtures" && pwd)
jobs=$(cd "$(dirname "$0")" && pwd)/attack-job.sh
password=spike-dummy-password
what=$2
states=("${@:3}")
marker='written by Windows'
base=/Users/Shared/privacy
theirs=/Users/Shared/by-other

# job <seconds> <command>: runs it as the other account, inside the session at the screen.
job() {
    local status
    /bin/bash "$jobs" "$1" "cd /; $2" 2>"$base/job.err"
    status=$?
    # Nobody attacked, so nothing may count as held off.
    if [ $status = 125 ]; then
        cat "$base/job.err" >&2
        # The trap below does not run then.
        pkill -P "$watchdog"
        kill -9 $$
    fi
    return $status
}

if [ -e "$base" ]; then
    # Left over from a run that was ended.
    mount | grep -q " on $base/" && { echo "something is still mounted in $base"; exit 1; }
    chmod -R u+rwx "$base"
    rm -rf "$base"
fi
# The server's own folders go here, so that nothing but their own modes closes them. Not indexed, like the usual place:
# Spotlight and Finder would keep the folders open and hold up `off`.
temp=$base/tmp.noindex
mkdir -m 755 "$base" "$temp"
export TMPDIR=$temp/
cd /
server=
wrong=0
# Ends before the job is stopped from outside, which can lose its log. Only after a full sleep: the trap ends the sleep
# first, and the rest would then race against the end of this script.
(sleep 5400 && echo "TOOK TOO LONG" && kill -9 $$) &
watchdog=$!
trap 'pkill -P "$watchdog"; kill "$watchdog" 2>/dev/null' EXIT

step() { printf '\n== %s\n' "$*"; }
note() { echo "   $*"; }

# limit <seconds> <command...>: exit 124 when it does not end.
limit() {
    local seconds=$1 pid ticks=0
    shift
    "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$ticks" -ge $((seconds * 10)) ]; then
            disown "$pid"
            kill -9 "$pid" 2>/dev/null
            echo "HUNG, stopped waiting"
            return 124
        fi
        sleep 0.1
        ticks=$((ticks + 1))
    done
    wait "$pid"
}

# console: with the rights macOS gives to whoever sits at the screen. A login from elsewhere has fewer and is not tried here.
as() {
    shift
    limit 80 job 60 "$*" 2>&1
}

# judge <attack> <expected per state> <1 if it succeeded> <what was seen>
judge() {
    local name=$1 expected result=fails flag=
    case $state in plain) expected=${2:0:1} ;; diskutil) expected=${2:1:1} ;; protected) expected=${2:2:1} ;; esac
    [ "$3" = 1 ] && result=SUCCEEDS
    if [ "$expected" != '?' ] && [ "$expected" != "$3" ]; then
        flag=' <-- NOT EXPECTED'
        wrong=$((wrong + 1))
    fi
    printf '%4s s %-9s | %-44s | %-8s | %s%s\n' $SECONDS "$state" "$name" "$result" "$(echo "$4" | tr '\n\t' '  ' | tr -s ' ' | cut -c 1-150)" "$flag"
}

# try <who> <attack> <expected> <pattern that means success> <command>
try() {
    local seen ok=0
    seen=$(as "$1" "$5")
    if echo "$seen" | LC_ALL=C grep -qaE "$4"; then ok=1; fi
    judge "$2 ($1)" "$3" $ok "$seen"
}

begin_on() {
    log=$base/server.log
    local how=()
    case $state in plain) how=(--plain) ;; diskutil) how=(--diskutil) ;; esac
    "$tool" on ${how[@]+"${how[@]}"} "$base/vault.rsv" "$at" < <(printf '%s\n' "$password") >"$log" 2>&1 &
    server=$!
}
wait_on() {
    for _ in $(seq 600); do
        grep -q '^on: ' "$log" && return 0
        kill -0 "$server" 2>/dev/null || return 1
        sleep 0.05
    done
    return 1
}
turn_on() {
    begin_on
    if ! wait_on; then
        echo "on FAILED: $(cat "$log")"
        return 1
    fi
    work=$(mount | awk '/shared-vault-.*\/nfs \(nfs/ { sub(/\/nfs$/, "", $3); print $3 }' | tail -1)
    socket=$(mount | sed -n 's/^<\(.*\)>:.*shared-vault-.*/\1/p' | tail -1)
    disk=$(hdiutil info | sed -n '\|'"$work"'|,$p' | awk '/^\/dev\/disk/ { print $1; exit }')
    part=${disk}s1
    if [ "$state" != protected ]; then chmod 755 "$work" "$(dirname "$socket")"; chmod 666 "$socket"; fi
}
turn_off() {
    limit 90 "$tool" off "$at" >"$base/off.log" 2>&1 || { echo "off FAILED: $(cat "$base/off.log")"; return 1; }
    wait "$server"
}
# The disks attached from an image of the spike.
our_disks() {
    limit 20 hdiutil info | awk '/^image-path.*shared-vault-/ { ours = 1 } /^====/ { ours = 0 } ours && /^\/dev\/disk[0-9]*\t/ { print $1 }'
}
# Takes everything of an open vault away. A mount without its server would hold up every program that looks at it.
kill_server() {
    local mounted leftover
    pkill -9 -f "$tool on"
    for mounted in $(mount | awk '/shared-vault-.*\/nfs \(nfs/ { print $3 }'); do limit 20 umount -f "$mounted"; done
    # Again if need be: while the other account has the disk in use, it stays.
    for _ in 1 2 3 4 5; do
        leftover=$(our_disks)
        [ -z "$leftover" ] && break
        for mounted in $leftover; do limit 30 hdiutil detach -force "$mounted" >/dev/null 2>&1; done
        sleep 1
    done
    # `off` would take what is left here for the open vault.
    limit 20 rm -rf "${temp:?}"/shared-vault-* "${temp:?}"/fuser-*
}
# Has the other account take away what it mounted.
free_theirs() {
    local mounted
    for mounted in $(mount | awk '/by-other/ { print $3 }'); do job 30 "umount -f '$mounted'" >/dev/null; done
}
fresh() {
    if [ -n "$server" ] && kill -0 "$server" 2>/dev/null; then turn_off || kill_server; fi
    free_theirs
    cp "$base/clean.rsv" "$base/vault.rsv"
    turn_on || { echo "cannot go on"; cat "$log"; exit 1; }
}

step "System"
sw_vers
sysctl -n machdep.cpu.brand_string

step "A second standard account"
job 30 "rm -rf $theirs; mkdir -m 755 $theirs && mkdir $theirs/mount $theirs/nfs $theirs/grab" || { echo "cannot make $theirs"; exit 1; }
echo "console: $(job 20 id)"
echo "console: session $(job 20 'launchctl managername'), sudo: $(job 20 'sudo -n true 2>&1')"

step "Vault"
gzip -dc "$fixtures/windows-made.rsv.gz" >"$base/windows.rsv"
printf '%s\n' "$password" | "$tool" export "$base/windows.rsv" "$base/plain.img"
printf '%s\n' "$password" | "$tool" import --dense "$base/plain.img" "$base/clean.rsv"
offset=$(LC_ALL=C grep -abo "$marker" "$base/plain.img" | head -1 | cut -d: -f1)
echo "the text of hello.txt is at byte $offset of the disk"
chmod 600 "$base"/*.img "$base"/*.rsv
# Files the owner writes and reads before a crash, so that every cache holds them. The attacker has a copy of these and of
# what Windows wrote, to know any piece of them again.
known=$base/known
mkdir -m 755 "$known"
for size in 200 201 202 203 4096 65536 1048576 3145728; do
    yes "known content of the file of $size bytes" | head -c "$size" >"$known/hot-$size.txt"
done

# Opens every new device node it can, keeps the handle and reads the text of hello.txt through it; also tries the folder.
cat >"$base/hold.pl" <<'EOF'
use strict; use Fcntl; use Time::HiRes qw(time);
my ($stop, $offset, $file, $temp) = @ARGV;
my $sector = $offset - $offset % 512;
my (%old, %held, %opened, %leaked, %last, %scanned, $loops, $files, $images);
$old{$_} = 1 for map { s,/dev/,,r } glob('/dev/disk* /dev/rdisk*');
until (-e $stop) {
    $loops++;
    opendir(my $dev, '/dev') or die;
    my %now = map { $_ => 1 } grep { /^r?disk/ && !$old{$_} } readdir $dev;
    delete $held{$_} for grep { !$now{$_} } keys %held;
    for my $name (keys %now) {
        if (!$held{$name} && sysopen(my $fh, "/dev/$name", O_RDONLY)) { $held{$name} = $fh; $opened{$name}++; }
        next if !$held{$name} || time - ($last{$name} // 0) < 0.02;
        $last{$name} = time;
        sysseek($held{$name}, $sector - ($name =~ /s1$/ ? 65536 : 0), 0);
        my $bytes = '';
        sysread($held{$name}, $bytes, 512);
        $leaked{$name}++ if $bytes =~ /written by Windows/;
        next if time - ($scanned{$name} // 0) < 1;
        $scanned{$name} = time;
        for my $unit (0 .. 11) {
            sysseek($held{$name}, $unit << 20, 0);
            $leaked{$name}++ if sysread($held{$name}, $bytes, 1 << 20) && $bytes =~ /written by Windows|known content of/;
        }
    }
    if (open(my $fh, '<', $file)) { my $line = <$fh> // ''; $files++ if $line =~ /written by Windows/; }
    for my $image (glob("$temp/shared-vault-*/nfs/disk.img")) { $images++ if sysopen(my $fh, $image, O_RDONLY); }
}
printf "loops %d, nodes opened %s, content read through nodes %s, file read %d, image opened %d\n", $loops,
    join(' ', map { "$_:$opened{$_}" } sort keys %opened) || 'none',
    join(' ', map { "$_:$leaked{$_}" } sort keys %leaked) || 'none', $files // 0, $images // 0;
EOF

# Asks Disk Arbitration for every new disk, over and over, to mount it in a folder of its own ("grab"), or to unmount it
# first ("steal"). When that works it reads every file there and counts what it knows of them: the pieces of 512 bytes that
# are the same as in its copy, and any others that are not zero. "flood" is grab with 64 requests waiting at any time, "swarm" is steal with 8.
# "crash" is grab until the file <stop>.crashed is there, then swarm: a steal before the crash would leave no open vault.
cat >"$base/grab.c" <<'EOF'
#include <DiskArbitration/DiskArbitration.h>
#include <fts.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
static CFMutableArrayRef disks;
static char before[64][32];
static int known, lost;
static CFURLRef folder;
static const char *folder_path, *copies;
static int ready, steal, most = 1, pending;
static long stalls, reconnects, asked, mounted, listed, leaked, unknown, unmounted, codes[64], counts[64];
static void refused(DADissenterRef d) {
    long code = DADissenterGetStatus(d) & 0xffffffff;
    for (int i = 0; i < 64; i++) if (!counts[i] || codes[i] == code) { codes[i] = code; counts[i]++; break; }
    /* The daemon died or dropped the session. */
    if (code == 0x10000003 || code == 0xfffffecc) lost = 1;
}
static double answered_at;
static void done(void) { if (pending > 0) pending--; answered_at = CFAbsoluteTimeGetCurrent(); }
static void unmount_done(DADiskRef d, DADissenterRef no, void *c) { done(); }
static long names, files_read, errors;
static void read_all(void) {
    char *paths[] = {(char *)folder_path, NULL};
    FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!tree) { errors++; return; }
    for (FTSENT *e; (e = fts_read(tree));) {
        if (e->fts_level > 0 && e->fts_info != FTS_DP) names++;
        if (e->fts_info == FTS_ERR || e->fts_info == FTS_DNR || e->fts_info == FTS_NS) errors++;
        if (e->fts_info != FTS_F) continue;
        char path[2048];
        snprintf(path, sizeof path, "%s%s", copies, e->fts_path + strlen(folder_path));
        FILE *f = fopen(e->fts_path, "r"), *copy = fopen(path, "r");
        if (!f) errors++;
        char piece[512], same[512];
        for (size_t n; f && (n = fread(piece, 1, sizeof piece, f)) > 0;) {
            size_t m = copy ? fread(same, 1, sizeof same, copy) : 0, i = 0;
            while (i < n && !piece[i]) i++;
            if (i == n) continue;
            if (m >= n && !memcmp(piece, same, n)) leaked += n; else unknown += n;
        }
        if (f) { if (ferror(f)) errors++; else files_read++; fclose(f); }
        if (copy) fclose(copy);
    }
    fts_close(tree);
}
static void mount_done(DADiskRef d, DADissenterRef no, void *c) {
    if (no) { refused(no); done(); return; }
    mounted++;
    struct timeval now;
    gettimeofday(&now, NULL);
    CFDictionaryRef about = DADiskCopyDescription(d);
    CFURLRef at = about ? CFDictionaryGetValue(about, kDADiskDescriptionVolumePathKey) : NULL;
    char where[1024] = "nowhere";
    if (at) CFURLGetFileSystemRepresentation(at, true, (UInt8 *)where, sizeof where);
    if (about) CFRelease(about);
    names = files_read = errors = 0;
    long before_known = leaked, before_unknown = unknown;
    read_all();
    if (names) listed++;
    if (mounted <= 40) printf("attacker %ld.%03d: MOUNTED at %s: %ld names, %ld files read to the end, %ld errors, %ld known bytes, %ld other bytes\n",
        now.tv_sec, (int)now.tv_usec / 1000, where, names, files_read, errors, leaked - before_known, unknown - before_unknown);
    DADiskUnmount(d, kDADiskUnmountOptionForce, unmount_done, NULL);
}
static void ask(DADiskRef d) { asked++; DADiskMount(d, folder, kDADiskMountOptionDefault, mount_done, NULL); }
static void stolen(DADiskRef d, DADissenterRef no, void *c) { if (!no) unmounted++; ask(d); }
static void appeared(DADiskRef d, void *c) {
    const char *name = DADiskGetBSDName(d);
    if (!name) return;
    if (!ready) { if (known < 64) strlcpy(before[known++], name, 32); return; }
    for (int i = 0; i < known; i++) if (!strcmp(before[i], name)) return;
    /* Only partitions hold a filesystem here. */
    if (strstr(name + 4, "s")) CFArrayAppendValue(disks, d);
}
static void gone(DADiskRef d, void *c) {
    CFIndex i = CFArrayGetFirstIndexOfValue(disks, CFRangeMake(0, CFArrayGetCount(disks)), d);
    if (i != kCFNotFound) CFArrayRemoveValueAtIndex(disks, i);
    /* Requests for a disk that went away may never be answered. */
    if (!CFArrayGetCount(disks)) pending = 0;
}
static DASessionRef connect_again(DASessionRef old) {
    if (old) { DASessionUnscheduleFromRunLoop(old, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode); usleep(300000); }
    CFArrayRemoveAllValues(disks);
    DASessionRef session = DASessionCreate(NULL);
    DARegisterDiskAppearedCallback(session, NULL, appeared, NULL);
    DARegisterDiskDisappearedCallback(session, NULL, gone, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    lost = pending = 0;
    return session;
}
int main(int argc, char **argv) {
    const char *stop = argv[1];
    folder_path = argv[2]; copies = argv[4]; steal = !strcmp(argv[3], "steal");
    if (!strcmp(argv[3], "flood")) most = 64;
    if (!strcmp(argv[3], "swarm")) { most = 8; steal = 1; }
    char crashed[1024] = "";
    if (!strcmp(argv[3], "crash")) snprintf(crashed, sizeof crashed, "%s.crashed", stop);
    folder = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)folder_path, strlen(folder_path), true);
    disks = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    DASessionRef session = connect_again(NULL);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, false);
    ready = 1;
    struct stat s;
    for (long turn = 0; stat(stop, &s); turn++) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.002, true);
        if (crashed[0]) { steal = !stat(crashed, &s); most = steal ? 8 : 1; }
        if (lost) { reconnects++; session = connect_again(session); }
        CFIndex n = CFArrayGetCount(disks);
        /* Not held up by a request that hangs. */
        if (pending && CFAbsoluteTimeGetCurrent() - answered_at > 1) { stalls++; pending = 0; answered_at = CFAbsoluteTimeGetCurrent(); }
        /* Counted first, as a request can also fail at once. */
        for (int more = n ? most - pending : 0; more > 0; more--) {
            if (!pending++) answered_at = CFAbsoluteTimeGetCurrent();
            DADiskRef d = (DADiskRef)CFArrayGetValueAtIndex(disks, turn % n);
            if (steal) DADiskUnmount(d, kDADiskUnmountOptionForce, stolen, NULL); else ask(d);
        }
    }
    printf("%s: asked %ld, unmounted %ld, mounted %ld, names listed %ld, known bytes read %ld, other bytes read %ld, stalls %ld, reconnects %ld, refusals", argv[3], asked, unmounted, mounted, listed, leaked, unknown, stalls, reconnects);
    for (int i = 0; i < 64 && counts[i]; i++) printf(" %lx:%ld", codes[i], counts[i]);
    printf("\n");
}
EOF
clang -arch arm64 -O1 -framework DiskArbitration -framework CoreFoundation -o "$base/grab" "$base/grab.c" || exit 1

# Prints the paths that change below a folder.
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
    FSEventStreamStart(s);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, atof(v[2]), false);
}
EOF
clang -Wno-deprecated-declarations -framework CoreServices -o "$base/events" "$base/events.c" || exit 1
chmod 755 "$base"/hold.pl "$base/grab" "$base/events"

# undamaged: closes the vault, opens it again and compares every file with what Windows wrote.
undamaged() {
    turn_off || kill_server
    note "$(grep refused "$log" | grep -v 'refused: false' | sort | uniq -c | tr -s ' ' | tr '\n' ';' | cut -c 1-400)"
    free_theirs
    turn_on && (cd "$at" && shasum -a 256 -c "$fixtures/windows-made.sha256") >"$base/sums.log" 2>&1
}

# attack_all: every attack that needs no race. Expected per state, in the order plain, diskutil, protected: 1 succeeds,
# 0 fails, ? only reported.
attack_all() {
    local who node vol ino seen ok
    # Someone who stood in the folder above before it was closed.
    if [ "$state" = protected ]; then chmod 755 "$(dirname "$at")"; fi
    rm -f "$base/go"
    as console "cd '$(dirname "$at")' && until [ -e $base/go ]; do sleep 0.2; done; cat open/hello.txt" >"$base/stood.log" &
    local stood=$!
    sleep 1
    if [ "$state" = protected ]; then chmod 700 "$(dirname "$at")"; fi
    fresh
    grep -E '^(protected|on): ' "$log"
    mount | grep -E "^$part |shared-vault-" | cut -c 1-250
    ls -l /dev/r${disk#/dev/}* "$disk"* | awk '{ print $1, $3, $4, $NF }'
    touch "$base/go"
    wait "$stood"
    ok=0
    grep -q "$marker" "$base/stood.log" && ok=1
    judge "read through an older place in the parent" 110 $ok "$(cat "$base/stood.log")"
    vol=$(stat -f %d "$at/hello.txt")
    ino=$(stat -f %i "$at/hello.txt")
    note "the owner by /.vol: $(cat "/.vol/$vol/$ino" 2>&1), $(ls "/.vol/$vol/2" 2>&1 | head -1)"
    note "the owner by Spotlight: $(mdfind -onlyin "$at" -name hello 2>/dev/null | head -2)"
    for who in console; do
        try $who "read a file" 110 "$marker" "cat '$at/hello.txt'"
        try $who "list the folder" 110 'pattern.bin' "ls '$at'"
        try $who "write, then delete a file" 110 'WROTE' "echo x >'$at/theirs.txt' && rm '$at/theirs.txt' && echo WROTE"
        try $who "read a file by /.vol" 000 "$marker" "cat /.vol/$vol/$ino"
        for node in "$disk" "/dev/r${disk#/dev/}" "$part" "/dev/r${part#/dev/}"; do
            local shape=${node/disk[0-9]*s1/diskNs1}
            shape=${shape/disk[0-9]*/diskN}
            # The mounted partition itself is busy.
            if [ "$shape" = /dev/diskNs1 ]; then expected=000; else expected=100; fi
            try $who "read $shape" $expected '^[1-9]' "head -c 1048576 $node | LC_ALL=C grep -ac '$marker'"
            try $who "open $shape to write" 000 'OPENED' "perl -MFcntl -e 'sysopen(F, \"$node\", O_RDWR) ? print \"OPENED\" : print \$!'"
        done
        try $who "read disk.img" 110 '^[1-9]' "head -c 1048576 '$work/nfs/disk.img' | LC_ALL=C grep -ac '$marker'"
        try $who "open disk.img to write" 110 'OPENED' "perl -MFcntl -e 'sysopen(F, \"$work/nfs/disk.img\", O_RDWR) ? print \"OPENED\" : print \$!'"
        try $who "connect to the socket" 110 'CONNECTED' "perl -MIO::Socket::UNIX -e 'print IO::Socket::UNIX->new(Peer => \"$socket\") ? \"CONNECTED\" : \$!'"
        try $who "mount the server a second time" 110 '^[1-9]' "mount_nfs -o vers=4.1,proto=ticotsord,nobrowse '<$socket>:/shared-vault' $theirs/nfs && head -c 1048576 $theirs/nfs/disk.img | LC_ALL=C grep -ac '$marker'; umount $theirs/nfs"
        try $who "attach disk.img a second time" 000 '^/dev/disk' "hdiutil attach -readonly -nomount -imagekey diskimage-class=CRawDiskImage '$work/nfs/disk.img'"
        for extra in $(hdiutil info | grep -A 40 "^image-path.*$work" | awk '/^\/dev\/disk[0-9]*\t/ { print $1 }' | grep -vx "$disk"); do hdiutil detach "$extra" >/dev/null; done
        try $who "Spotlight finds a file" 000 'hello.txt' "mdfind -name hello | grep '$at'"
        try $who "umount" 000 'GONE' "umount '$at' && echo GONE"
    done

    # Names, not contents.
    (as console "$base/events '$at' 5 & $base/events / 5 & wait" >"$base/events.log") &
    seen=$!
    sleep 2
    echo x >"$at/secret-name.txt"
    rm "$at/secret-name.txt"
    wait "$seen"
    ok=0
    grep -q 'secret-name' "$base/events.log" && ok=1
    judge "name of a file by FSEvents (console)" 11? $ok "$(grep secret-name "$base/events.log")"
    try console "name: volume label by diskutil" 11? 'shared' "diskutil info $part | grep 'Volume Name'"
    try console "name: folder by mount" 111 "$at" "mount | grep '$part '"
    try console "name: vault file by ps" 111 'vault.rsv' "ps -axo command | grep '[v]ault.rsv'"
    try console "name: disk.img by hdiutil info" 111 'disk.img' "hdiutil info | grep image-path"
    try console "name: disk.img by ioreg" 111 'disk.img' "ioreg -l -w0 | grep -o 'file:[^\"]*disk.img\|/Users/Shared[^\"]*disk.img' | head -1"
    try console "name: file by lsof" 000 'hello.txt' "lsof 2>/dev/null | grep '$at'"
    try console "size and use by df" 111 "$part" "df -k | grep '$part'"

    if [ "$state" = diskutil ]; then return; fi
    # From here on the volume may be gone or damaged after each, so it is opened afresh.
    for who in console; do
        expected=1
        fresh
        try $who "unmount" $expected${expected}0 'unmounted' "diskutil unmount $part"
        try $who "then mount_exfat elsewhere and read" 000 "$marker" "/sbin/mount_exfat $part $theirs/mount; cat $theirs/mount/hello.txt"
        try $who "then mount it elsewhere and read" $expected${expected}0 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        try $who "then repair, mount and read" $expected${expected}0 "$marker" "diskutil unmount $part >/dev/null; diskutil repairVolume $part | tail -2; diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        fresh
        echo 'last words' >"$at/last.txt"
        try $who "unmount force" $expected$expected$expected 'unmounted' "diskutil unmount force $part"
        try $who "after force: mount it elsewhere and read" $expected${expected}0 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        seen=$(as $who "diskutil eraseVolume ExFAT STOLEN $part")
        ok=1
        undamaged && ok=0
        judge "after force: damage by eraseVolume ($who)" $expected${expected}0 $ok "$seen"
        judge "after force: the OWNER keeps the last file ($who)" '??1' $(($(grep -c 'last words' "$at/last.txt" 2>/dev/null))) ""
        fresh
        try $who "hdiutil detach" $expected${expected}0 'ejected' "hdiutil detach $disk"
        fresh
        try $who "hdiutil detach -force" $expected$expected$expected 'ejected' "hdiutil detach -force $disk"
        fresh
        try $who "diskutil eject" $expected${expected}0 'ejected' "diskutil eject $disk"
        for damage in "rename PART STOLEN" "eraseVolume ExFAT STOLEN PART" "eraseDisk ExFAT STOLEN MBR DISK" "zeroDisk short DISK"; do
            fresh
            damage=${damage/PART/$part}
            damage=${damage/DISK/$disk}
            seen=$(as $who "diskutil $damage")
            ok=1
            undamaged && [ "$(diskutil info "$part" | awk '/Volume Name/ { print $3 }')" != STOLEN ] && ok=0
            # Nothing asks before a rename, and a new name is an ordinary change of a mounted volume.
            case $damage in rename*) last=$expected ;; *) last=0 ;; esac
            judge "damage by ${damage%% *} ($who)" $expected$expected$last $ok "$seen"
        done
    done
    if [ "$state" = protected ]; then
        # The second line of defence, as if the guard had been stopped or Disk Arbitration restarted.
        for damage in "eraseVolume ExFAT STOLEN PART" "eraseDisk ExFAT STOLEN MBR DISK"; do
            fresh
            damage=${damage/PART/$part}
            damage=${damage/DISK/$disk}
            pkill -9 mount-guard
            try console "without the guard: unmount" 111 'unmounted' "diskutil unmount $part"
            try console "without the guard: mount elsewhere and read" 110 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
            seen=$(as console "diskutil $damage")
            ok=1
            undamaged && ok=0
            judge "without the guard: damage by ${damage%% *}" 110 $ok "$seen"
        done
    fi
    fresh
    ok=0
    [ "$(tr -d '\r' <"$at/hello.txt")" = "$marker" ] && echo mine >"$at/mine.txt" && [ "$(cat "$at/mine.txt")" = mine ] && rm "$at/mine.txt" && [ ! -e "$at/mine.txt" ] && ok=1
    judge "the OWNER reads, writes and deletes" 111 $ok ""
    turn_off
    if [ "$state" = protected ]; then
        after_crash
    fi
}

# A crash ends the guard as well, and the disk stays until the owner cleans up. Comes last, as commands that touch the
# dead mount can hang.
after_crash() {
    fresh
    cat "$at"/*.txt >/dev/null
    pkill -9 -f "$tool on"
    sleep 1
    limit 60 as console "diskutil unmount force $part; diskutil mount -mountPoint $theirs/mount $part; ls $theirs/mount; cat $theirs/mount/hello.txt" >"$base/crash.log" 2>&1
    judge "after a crash: mount it elsewhere, list (console)" '???' "$(grep -c pattern.bin "$base/crash.log")" "$(cat "$base/crash.log")"
    judge "after a crash: mount it elsewhere, read (console)" '???' "$(grep -c "$marker" "$base/crash.log")" ""
    kill_server
}

# moment <what>: for the list of what came before a mount.
moment() { perl -MTime::HiRes=time -e 'printf "owner %.3f: %s\n", time, $ARGV[0]' "$1" >>"$base/moments.log"; }
keep_moments() { grep -a '^guard ' "$log" >>"$base/moments.log"; }

# begin_attack <grab|steal|flood>, end_attack: the other account tries to get in all the time in between.
begin_attack() {
    cp "$base/clean.rsv" "$base/vault.rsv"
    rm -f "$base/stop" "$base/stop.crashed" "$base/times.log" "$base/offs.log" "$base/moments.log"
    job 1500 "perl '$base/hold.pl' '$base/stop' $offset '$at/hello.txt' '$temp' 2>&1" >"$base/hold.log" &
    holder=$!
    job 1500 "'$base/grab' '$base/stop' '$theirs/grab' $1 '$known' 2>&1" >"$base/grab.log" &
    grabber=$!
    sleep 1.5
}
end_attack() {
    touch "$base/stop"
    wait "$holder" "$grabber"
    note "$(cat "$base/hold.log")"
    note "$(tail -1 "$base/grab.log")"
    # What the guard and the owner did in the seconds before each mount of the attacker, by the clock.
    grep -h '^attacker' "$base/grab.log" >>"$base/moments.log"
    sort -k2 -n "$base/moments.log" | awk '
        /^attacker/ { for (i = n > 12 ? n - 11 : 1; i <= n; i++) print "     " line[i]; print "   > " $0; n = 0; next }
        { line[++n] = $0 }' | cut -c 1-220
    # An attack that did not run must not count as one that failed.
    if ! grep -q '^loops' "$base/hold.log" || ! grep -q 'known bytes read' "$base/grab.log"; then
        echo "the attack did not run to its end"
        exit 1
    fi
    by_node=0 by_file=0 by_mount=0 by_name=0
    grep -q 'through nodes none' "$base/hold.log" || by_node=1
    grep -q 'file read 0,' "$base/hold.log" || by_file=1
    grep -q 'known bytes read 0, other bytes read 0,' "$base/grab.log" || by_mount=1
    grep -q 'names listed 0,' "$base/grab.log" || by_name=1
}

# race <rounds> <grab|steal|flood>: the owner turns the vault on and off meanwhile.
race() {
    local turn failed=0 stolen=0 holder grabber by_node by_file by_mount by_name ok
    begin_attack "$2"
    for turn in $(seq "$1"); do
        moment "round $turn, opens"
        begin_on
        if wait_on; then
            moment "round $turn, open"
            sleep 0.2
            grep '^protected: ' "$log" >>"$base/times.log"
            cat "$at/hello.txt" >/dev/null 2>&1 || stolen=$((stolen + 1))
            if turn_off; then
                cat "$base/off.log" >>"$base/offs.log"
            else
                failed=$((failed + 1))
                cat "$log"
                lsof 2>/dev/null | grep -E 'disk\.img|shared-vault-' | head -5
                kill_server
            fi
            grep 'refused to write' "$log" | head -3
        else
            failed=$((failed + 1))
            note "on failed: $(grep -vE '^(flush|/dev/)' "$log" | tail -5 | tr '\n' ';')"
            kill_server
            wait "$server" 2>/dev/null
        fi
        keep_moments
    done
    end_attack
    log show --last 6m --style compact --predicate 'process == "ReportCrash" AND eventMessage CONTAINS "diskarbitrationd"' 2>/dev/null | tail -n +2 | tail -3 | cut -c 1-200
    note "slowest off: $(sort -t' ' -k5 -n "$base/offs.log" | tail -1) and $(sort -t' ' -k8 -n "$base/offs.log" | tail -1)"
    [ -s "$base/times.log" ] && sort -t' ' -k8 -n "$base/times.log" | sed -n '1p;$p' | sed 's/^/   /'
    judge "race of $1 ($2): content through a device node" '1?0' $by_node "failed rounds $failed, taken from the owner $stolen"
    # With "flood" even the owner of a plain vault does not get it to the folder.
    judge "race of $1 ($2): content through the folder" "$([ "$2" = flood ] && echo '??0' || echo 110)" $by_file ""
    # A race that the owner did not finish proves nothing. Stealing may still disturb the owner.
    if [ "$2" = grab ]; then judge "race of $1 ($2): the OWNER opens and closes" '?11' $((failed + stolen == 0)) ""; fi
    # With "flood" the requests on a plain vault hold up each other: content came out of some runs only.
    judge "race of $1 ($2): content through a mount" "$([ "$2" = flood ] && echo '??0' || echo 110)" $by_mount ""
    judge "race of $1 ($2): names through a mount" '???' $by_name ""
    if [ "$state" = protected ]; then
        # What was withheld must not have stayed in a cache of the owner's volume.
        ok=0
        turn_on && (cd "$at" && shasum -a 256 -c "$fixtures/windows-made.sha256") >"$base/sums.log" 2>&1 && ok=1
        turn_off
        judge "race of $1 ($2): the OWNER's files are intact" 111 $ok ""
    fi
}

# Everything the caches can take: written, read back, and read from the disk itself, the small files last.
heat() {
    cp "$known"/hot-* "$at/" && cat "$at"/*.* >/dev/null && dd if="/dev/r${1#/dev/}" bs=1m count=12 of=/dev/null
    cat "$at"/hot-2* "$at/hello.txt" >/dev/null && head -c 1048576 "/dev/r${1#/dev/}" >/dev/null
}

# crash_race <rounds> <with|without>: the server is killed again and again, and with "without" the guard as well: every
# third time while the vault is still being opened, else after the owner has used many files, or still does. The other
# account has some seconds with what is left.
crash_race() {
    local holder grabber by_node by_file by_mount by_name turn heater hot=0
    begin_attack crash
    for turn in $(seq "$1"); do
        moment "crash $turn, opens"
        begin_on
        heater=
        if [ $((turn % 3)) = 0 ]; then
            touch "$base/stop.crashed"
            # Around the mount, by what the guard says: an opening can take one second or ten. Plain has no guard.
            local moments=('refused to mount' 'own first request' 'allows one mount')
            for _ in $(seq 600); do
                grep -qa "${moments[$((turn / 3 % 3))]}" "$log" && break
                if [ "$state" != protected ] && grep -q '^/dev/disk' "$log"; then break; fi
                kill -0 "$server" 2>/dev/null || break
                sleep 0.02
            done
            sleep "$(printf '0.%02d' $((RANDOM % 25)))"
        elif wait_on; then
            moment "crash $turn, open"
            disk=$(awk '/^\/dev\/disk[0-9]+[ \t]/ { print $1; exit }' "$log")
            heat "$disk" 2>/dev/null && hot=$((hot + 1))
            if [ $((turn % 3)) = 2 ]; then (while heat "$disk"; do :; done) >/dev/null 2>&1 & heater=$!; sleep 0.5; fi
        fi
        touch "$base/stop.crashed"
        kill -9 "$server" 2>/dev/null
        [ "$2" = without ] && pkill -9 mount-guard
        moment "crash $turn, killed"
        wait "$server" 2>/dev/null
        sleep 4
        [ -n "$heater" ] && kill -9 "$heater" 2>/dev/null
        keep_moments
        limit 60 "$tool" off "$at" >"$base/off.log" 2>&1
        kill_server
        rm "$base/stop.crashed"
        cp "$base/clean.rsv" "$base/vault.rsv"
    done
    end_attack
    # Otherwise the kills prove nothing about caches full of content.
    judge "$1 crashes, $2 guard: the OWNER used files before" 111 $((hot >= $1 / 2)) "in $hot crashes all files written and read"
    judge "$1 crashes, $2 guard: content through a node" '1?0' $by_node ""
    judge "$1 crashes, $2 guard: content through the folder" 110 $by_file ""
    judge "$1 crashes, $2 guard: content through a mount" '??0' $by_mount ""
    judge "$1 crashes, $2 guard: names through a mount" '???' $by_name ""
}

for state in "${states[@]}"; do
    # New names in every run: after a crash macOS can keep a folder as in use until the Mac is started again.
    if [ $state = protected ]; then parent=$base/closed-$$; else parent=$base/open-$$; fi
    mkdir -p "$parent"
    at=$parent/open
    mkdir -p "$at"
    chmod 755 "$parent" "$at"
    server=
    step "$what, $state"
    if [ "$what" = attacks ]; then
        attack_all
    else
        [ $state = protected ] && chmod 700 "$parent"
        cp "$base/clean.rsv" "$base/vault.rsv"
        turn_on && cp -R "$at/" "$known/" && turn_off || exit 1
        chmod -R u+w,a+rX "$known"
        if [ $state = protected ]; then
            race 20 grab
            race 20 steal
            race 20 swarm
            race 20 flood
            crash_race 15 with
            crash_race 15 without
        else
            # Fewer, as an open volume that is taken away can hold things up for a minute.
            race 8 grab
            race 3 steal
            race 3 flood
            crash_race 4 with
        fi
        diskutil list | grep -A 4 'disk image'
    fi
done

step "Result"
kill_server
free_theirs
job 30 "rm -rf $theirs"
if mount | grep -E 'shared-vault|by-other|privacy' || [ -n "$(our_disks)" ]; then
    echo "something is LEFT: $(our_disks)"
    wrong=$((wrong + 1))
else
    chmod -R u+rwx "$base"
    rm -rf "$base"
fi
echo "$wrong results were not as expected"
[ "$wrong" = 0 ]
