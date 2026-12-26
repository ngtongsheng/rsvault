#!/usr/bin/env bash
# Attacks an open vault from a second standard account and prints one line per attack and state. Fails if a result is not
# the expected one. For comparison the same attacks run on an ordinary disk image, where they have to succeed: an attack
# that never works proves nothing.
# Runs as a normal user, without sudo. The attacks run as the account of attack-account.sh, which has to be started, and
# go there through attack-job.sh. Vaults and settings are in a home folder of its own.
# Usage: privacy.sh <vvault binary> <attacks|races> <state...>
# States: plain (an exFAT image, attached with hdiutil), protected (a vault).
set -uo pipefail

tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
guard=$(dirname "$tool")/vvault-mount-guard
jobs=$(cd "$(dirname "$0")" && pwd)/attack-job.sh
password=dummy-password-of-the-attacks
name=photos
what=$2
states=("${@:3}")
marker='private words of the owner'
base=/Users/Shared/privacy
theirs=/Users/Shared/by-other
kills=0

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
# The home folder and the temporary one are open, so that nothing but the modes that Vault sets closes what is in them.
# Not indexed: Spotlight and Finder would keep the folders open and hold up `off`.
temp=$base/tmp.noindex
home=$base/home.noindex
app="$home/Library/Application Support/vvault"
runs=$app/on.noindex
mkdir -m 755 "$base" "$temp" "$home" "$home/Library" "$home/Library/Application Support"
export TMPDIR=$temp/ HOME=$home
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

# judge <attack> <expected in plain, then protected: 1 succeeds, 0 fails, ? only reported> <1 if it succeeded> <what was seen>
judge() {
    local name=$1 expected result=fails flag=
    case $state in plain) expected=${2:0:1} ;; protected) expected=${2:1:1} ;; esac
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

# The vault file, or the plain image: what `fresh` puts back.
restore() { if [ "$state" = protected ]; then cp "$base/${1:-clean}.rsv" "$base/vault.rsv"; else cp "$base/${1:-clean}.img" "$base/open.img"; fi; }
# The same the other way round: keeps what is closed now as <name>.
keep() { if [ "$state" = protected ]; then cp "$base/vault.rsv" "$base/$1.rsv"; else cp "$base/open.img" "$base/$1.img"; fi; }

# Starts to open. The log of the server is kept under a second name, as it goes away with the vault.
begin_on() {
    log=$base/server.log
    rm -f "$log"
    server=
    run=
    if [ "$state" = plain ]; then
        chmod 666 "$base/open.img"
        hdiutil attach -nobrowse -imagekey diskimage-class=CRawDiskImage -mountpoint "$at" "$base/open.img" >"$log" 2>&1 &
        opener=$!
        return
    fi
    printf '%s\n' "$password" >"$base/password"
    "$tool" on "$name" --password-stdin <"$base/password" >"$base/on.log" 2>&1 &
    opener=$!
    while kill -0 "$opener" 2>/dev/null; do
        for run in "$runs/$name".*; do
            if [ -s "$run/folder" ] && ln "$run/log" "$log" 2>/dev/null; then
                server=$(cat "$run/lock")
                return
            fi
        done
        sleep 0.01
    done
}
wait_on() {
    wait "$opener" || return 1
    if [ "$state" = plain ]; then
        disk=$(awk '/^\/dev\/disk[0-9]+[ \t]/ { print $1; exit }' "$log")
    else
        disk=$(limit 20 mount | awk -v at=" on $at (" 'index($0, at) && /^\/dev\// { sub(/s1$/, "", $1); print $1 }')
    fi
    [ -n "$disk" ] || return 1
    part=${disk}s1
}
why() { cat "$base/on.log" "$log" 2>/dev/null; }
turn_on() {
    begin_on
    if ! wait_on; then
        echo "on FAILED: $(why)"
        return 1
    fi
    if [ "$state" = protected ]; then socket=$(cat "$run/socket"); image=$run/nfs/disk.img; else socket=; image=$base/open.img; fi
}
# A vault whose volume was taken away closes by itself, and `off` may meet it while it does.
turn_off() {
    local try
    if [ "$state" = plain ]; then
        [ -e "$disk" ] || return 0
        limit 60 hdiutil detach "$disk" >"$base/off.log" 2>&1 || limit 60 hdiutil detach -force "$disk" >"$base/off.log" 2>&1
        return
    fi
    for try in 1 2 3 4; do
        if limit 100 "$tool" off "$name" >"$base/off.log" 2>&1; then return 0; fi
        sleep 1
    done
    echo "off FAILED: $(cat "$base/off.log")"
    return 1
}
is_on() { if [ "$state" = plain ]; then [ -e "${disk:-/none}" ]; else "$tool" status | grep -q "^$name  *on "; fi; }
# The disks attached from an image of this script.
our_disks() {
    limit 20 hdiutil info | awk -v ours="$base/" '/^image-path/ { mine = index($0, ours) } /^====/ { mine = 0 } mine && /^\/dev\/disk[0-9]*\t/ { print $1 }'
}
crash_server() { kill -9 "$server" 2>/dev/null && kills=$((kills + 1)); }
# Takes everything of an open vault away, when `off` cannot.
kill_server() {
    local mounted leftover pid
    for pid in $(pgrep -f "$tool serve"); do kill -9 "$pid" && kills=$((kills + 1)); done
    limit 60 "$tool" off "$name" >/dev/null 2>&1
    mount | sed -n "s|^<.*>:/vvault on \($base/.*\) (nfs.*|\1|p" | while read -r mounted; do limit 20 umount -f "$mounted"; done
    # Again if need be: while the other account has the disk in use, it stays.
    for _ in 1 2 3 4 5; do
        leftover=$(our_disks)
        [ -z "$leftover" ] && break
        for mounted in $leftover; do limit 30 hdiutil detach -force "$mounted" >/dev/null 2>&1; done
        sleep 1
    done
}
# Has the other account take away what it mounted.
free_theirs() {
    local mounted
    for mounted in $(mount | awk '/by-other/ { print $3 }'); do job 30 "umount -f '$mounted'" >/dev/null; done
}
# fresh [<vault>]: opens a new copy.
fresh() {
    if is_on; then turn_off || kill_server; fi
    free_theirs
    restore "${1:-clean}"
    turn_on || { echo "cannot go on"; exit 1; }
}

step "System"
sw_vers
sysctl -n machdep.cpu.brand_string

step "A second standard account"
job 30 "rm -rf $theirs; mkdir -m 755 $theirs && mkdir $theirs/mount $theirs/nfs $theirs/grab" || { echo "cannot make $theirs"; exit 1; }
echo "console: $(job 20 id)"
echo "console: session $(job 20 'launchctl managername'), sudo: $(job 20 'sudo -n true 2>&1')"

step "Files"
# The attacker has a copy, to know any piece of them again.
known=$base/known
mkdir -m 755 "$known" "$known/sub"
echo "$marker" >"$known/hello.txt"
perl -e 'print pack("N*", map { $_ * 2654435761 % 4294967296 } 1 .. 524288)' >"$known/pattern.bin"
yes 'a file in a folder' | head -c 300000 >"$known/sub/inner.txt"
(cd "$known" && find . -type f | sort | tr '\n' '\0' | xargs -0 shasum -a 256) >"$base/files.sha256"
cp -R "$known" "$base/original"
# Files the owner writes and reads before a crash, so that every cache holds them.
for size in 200 201 202 203 4096 65536 1048576 3145728; do
    yes "known content of the file of $size bytes" | head -c "$size" >"$known/hot-$size.txt"
done
chmod -R a+rX "$known"

# intact: opens nothing. Whether the open volume holds the files of the owner, with their content, and no others.
intact() {
    (
        cd "$at" && shasum -a 256 -c "$base/files.sha256" &&
            find . -type f ! -name '._*' ! -path './.*/*' | sort >"$base/found.txt" &&
            cut -c 67- "$base/files.sha256" | diff - "$base/found.txt"
    ) >"$base/sums.log" 2>&1
}

# make_vault: the vaults that `fresh` copies. "clean" was closed properly, "dirty" is a copy of an open one, as after a crash,
# and "blank" was never opened, so it is formatted first.
make_vault() {
    if [ "$state" = plain ]; then
        mkfile -n 64m "$base/clean.img"
        restore
        disk=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$base/open.img" 2>/dev/null | awk '{ print $1; exit }')
        diskutil eraseDisk ExFAT "$name" MBR "$disk" >/dev/null
        diskutil unmountDisk force "$disk" >/dev/null
        hdiutil detach "$disk" >/dev/null 2>&1
        mv "$base/open.img" "$base/clean.img"
        restore
    else
        printf '%s\n' "$password" | "$tool" create "$name" --size 64M --password-stdin --path "$base/vault.rsv" --mount "$at" || exit 1
        cp "$base/vault.rsv" "$base/blank.rsv"
    fi
    turn_on || exit 1
    cp -R "$base/original/" "$at/"
    sync
    offset=$(head -c 67108864 "/dev/r${disk#/dev/}" | LC_ALL=C grep -abo "$marker" | head -1 | cut -d: -f1)
    [ -n "$offset" ] || { echo "the marker is not on the disk"; exit 1; }
    start=$(diskutil info "$part" | sed -n 's/.*Partition Offset: *\([0-9]*\) Bytes.*/\1/p')
    [ -n "$start" ] || { echo "no start of the partition"; exit 1; }
    note "the partition starts at byte $start, the text of hello.txt is at byte $offset of the disk"
    [ "$state" = protected ] && cp "$base/vault.rsv" "$base/dirty.rsv"
    turn_off || exit 1
    keep clean
}

# Opens every new device node it can, keeps the handle and reads the text of hello.txt through it; also tries the folder.
cat >"$base/hold.pl" <<'EOF'
use strict; use Fcntl; use File::Glob ':bsd_glob'; use Time::HiRes qw(time);
my ($stop, $offset, $start, $file, $runs) = @ARGV;
my $sector = $offset - $offset % 512;
my (%old, %held, %opened, %leaked, %last, %scanned, $loops, $files, $images);
$old{$_} = 1 for map { s,/dev/,,r } glob('/dev/{r,}disk*');
until (-e $stop) {
    $loops++;
    opendir(my $dev, '/dev') or die;
    my %now = map { $_ => 1 } grep { /^r?disk/ && !$old{$_} } readdir $dev;
    delete $held{$_} for grep { !$now{$_} } keys %held;
    for my $name (keys %now) {
        if (!$held{$name} && sysopen(my $fh, "/dev/$name", O_RDONLY)) { $held{$name} = $fh; $opened{$name}++; }
        next if !$held{$name} || time - ($last{$name} // 0) < 0.02;
        $last{$name} = time;
        sysseek($held{$name}, $sector - ($name =~ /s1$/ ? $start : 0), 0);
        my $bytes = '';
        sysread($held{$name}, $bytes, 512);
        $leaked{$name}++ if $bytes =~ /private words of the owner/;
        next if time - ($scanned{$name} // 0) < 1;
        $scanned{$name} = time;
        for my $unit (0 .. 11) {
            sysseek($held{$name}, $unit << 20, 0);
            $leaked{$name}++ if sysread($held{$name}, $bytes, 1 << 20) && $bytes =~ /private words of the owner|known content of/;
        }
    }
    if (open(my $fh, '<', $file)) { my $line = <$fh> // ''; $files++ if $line =~ /private words of the owner/; }
    for my $image (glob("$runs/*/nfs/disk.img")) { $images++ if sysopen(my $fh, $image, O_RDONLY); }
}
printf "loops %d, nodes opened %s, content read through nodes %s, file read %d, image opened %d\n", $loops,
    join(' ', map { "$_:$opened{$_}" } sort keys %opened) || 'none',
    join(' ', map { "$_:$leaked{$_}" } sort keys %leaked) || 'none', $files // 0, $images // 0;
EOF

# Asks Disk Arbitration for every new disk, over and over, to mount it in a folder of its own ("grab"), or to unmount it
# first ("steal"). When that works it reads every file there and counts what it knows of them: the pieces of 512 bytes that
# are the same as in its copy, and any others that are not zero. "flood" is grab with 64 requests waiting at any time, "swarm" is steal with 8.
# "write" is flood with 8, and instead of reading it at once changes what is there: overwrites a file, deletes one, makes
# one and renames the volume's first folder.
# "crash" is grab until the file <stop>.crashed is there, then swarm: a steal before the crash would leave no open vault.
cat >"$base/grab.c" <<'EOF'
#include <DiskArbitration/DiskArbitration.h>
#include <fcntl.h>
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
static int ready, steal, writes, most = 1, pending;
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
static long names, files_read, errors, own;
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
            /* What "write" put there itself, seen again in its own cache. No file of the owner has such a piece. */
            for (i = 0; i < n && piece[i] == 'S'; i++) {}
            if (i == n) { own += n; continue; }
            if (m >= n && !memcmp(piece, same, n)) leaked += n; else unknown += n;
        }
        if (f) { if (ferror(f)) errors++; else files_read++; fclose(f); }
        if (copy) fclose(copy);
    }
    fts_close(tree);
}
static long changes;
static int put(const char *name, int flags) {
    char path[2048], bytes[65536];
    memset(bytes, 'S', sizeof bytes);
    snprintf(path, sizeof path, "%s/%s", folder_path, name);
    int f = open(path, O_WRONLY | flags, 0666);
    if (f < 0) return 0;
    int ok = write(f, bytes, sizeof bytes) == sizeof bytes && !fsync(f);
    return !close(f) && ok;
}
static void change_all(void) {
    char from[2048], to[2048];
    changes += put("stolen.txt", O_CREAT) + put("pattern.bin", 0);
    snprintf(from, sizeof from, "%s/hello.txt", folder_path);
    changes += !unlink(from);
    snprintf(from, sizeof from, "%s/sub", folder_path);
    snprintf(to, sizeof to, "%s/stolen", folder_path);
    changes += !rename(from, to);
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
    if (writes) change_all();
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
    if (!strcmp(argv[3], "write")) { most = 8; writes = 1; }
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
    printf("%s: asked %ld, unmounted %ld, mounted %ld, names listed %ld, known bytes read %ld, other bytes read %ld, own bytes read back %ld, changes that worked %ld, stalls %ld, reconnects %ld, refusals", argv[3], asked, unmounted, mounted, listed, leaked, unknown, own, changes, stalls, reconnects);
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

# Has every new disk erased, again and again and several at a time, until the file <stop> is there. macOS erases as root, and
# asks nobody when nothing is mounted.
cat >"$base/erase.sh" <<'EOF'
stop=$1
old=" $(echo /dev/disk*) "
asked=0
done=0
until [ -e "$stop" ]; do
    for node in /dev/disk*; do
        case $old in *" $node "*) continue ;; esac
        # More would only wait for each other.
        [ "$(jobs -r | wc -l)" -lt 6 ] || break
        case ${node#/dev/disk} in *s*) erase="eraseVolume ExFAT STOLEN" ;; *) erase="eraseDisk ExFAT STOLEN MBR" ;; esac
        (diskutil $erase "$node" 2>&1 | tail -1) >>"$stop.erases" &
        asked=$((asked + 1))
    done
    sleep 0.15
done
# One can wait for a disk that is gone.
(sleep 20; pkill -u "$(id -u)" -x diskutil) &
wait $(jobs -p | sed '$d')
echo "asked $asked, finished $(grep -c Finished "$stop.erases"), others: $(grep -v Finished "$stop.erases" | cut -c 1-60 | sort | uniq -c | sort -rn | head -3 | tr -s ' \n' ' ')"
rm -f "$stop.erases"
EOF
chmod 755 "$base/erase.sh"

# undamaged: closes the vault, opens it again and compares every file.
undamaged() {
    turn_off || kill_server
    note "$(grep -ac 'refused to write' "$log") writes refused, $(grep -ac 'late write' "$log") late ones taken"
    free_theirs
    turn_on && intact
}

# attack_all: every attack that needs no race. See `judge` for what is expected.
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
    grep -a ': open: ' "$log"
    mount | grep -E "^$part |:/vvault on" | cut -c 1-250
    ls -l /dev/r${disk#/dev/}* "$disk"* | awk '{ print $1, $3, $4, $NF }'
    touch "$base/go"
    wait "$stood"
    ok=0
    grep -q "$marker" "$base/stood.log" && ok=1
    judge "read through an older place in the parent" 10 $ok "$(cat "$base/stood.log")"
    vol=$(stat -f %d "$at/hello.txt")
    ino=$(stat -f %i "$at/hello.txt")
    note "the owner by /.vol: $(cat "/.vol/$vol/$ino" 2>&1), $(ls "/.vol/$vol/2" 2>&1 | head -1)"
    note "the owner by Spotlight: $(mdfind -onlyin "$at" -name hello 2>/dev/null | head -2)"
    for who in console; do
        try $who "read a file" 10 "$marker" "cat '$at/hello.txt'"
        try $who "list the folder" 10 'pattern.bin' "ls '$at'"
        try $who "write, then delete a file" 10 'WROTE' "echo x >'$at/theirs.txt' && rm '$at/theirs.txt' && echo WROTE"
        try $who "read a file by /.vol" 00 "$marker" "cat /.vol/$vol/$ino"
        for node in "$disk" "/dev/r${disk#/dev/}" "$part" "/dev/r${part#/dev/}"; do
            local shape=${node/disk[0-9]*s1/diskNs1}
            shape=${shape/disk[0-9]*/diskN}
            # The mounted partition itself is busy.
            if [ "$shape" = /dev/diskNs1 ]; then expected=00; else expected=10; fi
            try $who "read $shape" $expected '^[1-9]' "head -c $((offset + 4096)) $node | LC_ALL=C grep -ac '$marker'"
            try $who "open $shape to write" '?0' 'OPENED' "perl -MFcntl -e 'sysopen(F, \"$node\", O_RDWR) ? print \"OPENED\" : print \$!'"
        done
        try $who "read disk.img" 10 '^[1-9]' "head -c $((offset + 4096)) '$image' | LC_ALL=C grep -ac '$marker'"
        try $who "open disk.img to write" 10 'OPENED' "perl -MFcntl -e 'sysopen(F, \"$image\", O_RDWR) ? print \"OPENED\" : print \$!'"
        if [ "$state" = protected ]; then
            # An image has no such server.
            try $who "connect to the socket" ?0 'CONNECTED' "perl -MIO::Socket::UNIX -e 'print IO::Socket::UNIX->new(Peer => \"$socket\") ? \"CONNECTED\" : \$!'"
            try $who "mount the server a second time" ?0 '^[1-9]' "mount_nfs -o vers=4.1,proto=ticotsord,nobrowse '<$socket>:/vvault' $theirs/nfs && head -c $((offset + 4096)) $theirs/nfs/disk.img | LC_ALL=C grep -ac '$marker'; umount $theirs/nfs"
        fi
        try $who "attach disk.img a second time" ?0 '^/dev/disk' "hdiutil attach -readonly -nomount -imagekey diskimage-class=CRawDiskImage '$image'"
        for extra in $(hdiutil info | grep -A 40 -F "$image" | awk '/^\/dev\/disk[0-9]*\t/ { print $1 }' | grep -vx "$disk"); do hdiutil detach "$extra" >/dev/null; done
        try $who "Spotlight finds a file" 00 'hello.txt' "mdfind -name hello | grep '$at'"
        try $who "umount" 00 'GONE' "umount '$at' && echo GONE"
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
    judge "name of a file by FSEvents (console)" 1? $ok "$(grep secret-name "$base/events.log")"
    try console "name: volume label by diskutil" 1? "$name" "diskutil info $part | grep 'Volume Name'"
    try console "name: folder by mount" 11 "$at" "mount | grep '$part '"
    try console "name: vault file by ps" '?0' 'vault.rsv' "ps -axo command | grep '[v]ault.rsv'"
    try console "name: vault by ps" '?1' "on.noindex/$name" "ps -axo command | grep '[o]n.noindex/$name'"
    try console "name: disk.img by hdiutil info" 11 '(disk|open).img' "hdiutil info | grep image-path"
    try console "name: disk.img by ioreg" 11 '(disk|open).img' "ioreg -l -w0 | grep -o '[^\"]*/Users/Shared/privacy[^\"]*.img' | head -1"
    try console "name: file by lsof" 00 'hello.txt' "lsof 2>/dev/null | grep '$at'"
    try console "size and use by df" 11 "$part" "df -k | grep '$part'"

    # From here on the volume may be gone or damaged after each, so it is opened afresh.
    for who in console; do
        expected=1
        fresh
        try $who "unmount" ${expected}0 'unmounted' "diskutil unmount $part"
        try $who "then mount_exfat elsewhere and read" 00 "$marker" "/sbin/mount_exfat $part $theirs/mount; cat $theirs/mount/hello.txt"
        try $who "then mount it elsewhere and read" ${expected}0 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        try $who "then repair, mount and read" ${expected}0 "$marker" "diskutil unmount $part >/dev/null; diskutil repairVolume $part | tail -2; diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        fresh
        # Not one of the files that are compared, so it goes after the look at it.
        echo 'last words' >"$at/last.txt"
        try $who "unmount force" $expected$expected 'unmounted' "diskutil unmount force $part"
        try $who "after force: mount it elsewhere and read" ${expected}0 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
        seen=$(as $who "diskutil eraseVolume ExFAT STOLEN $part")
        undamaged
        last=$(($(grep -c 'last words' "$at/last.txt" 2>/dev/null)))
        rm -f "$at/last.txt"
        ok=1
        intact && ok=0
        judge "after force: damage by eraseVolume ($who)" ${expected}0 $ok "$seen"
        judge "after force: the OWNER keeps the last file ($who)" '?1' $last ""
        early_erase
        fresh
        try $who "hdiutil detach" ${expected}0 'ejected' "hdiutil detach $disk"
        fresh
        try $who "hdiutil detach -force" $expected$expected 'ejected' "hdiutil detach -force $disk"
        fresh
        try $who "diskutil eject" ${expected}0 'ejected' "diskutil eject $disk"
        for damage in "rename PART STOLEN" "eraseVolume ExFAT STOLEN PART" "eraseDisk ExFAT STOLEN MBR DISK" "zeroDisk short DISK"; do
            fresh
            damage=${damage/PART/$part}
            damage=${damage/DISK/$disk}
            seen=$(as $who "diskutil $damage")
            ok=1
            undamaged && ok=0
            expected=10
            [ "${damage%% *}" = rename ] && expected=00
            # Of the files alone: a new name for the volume is no change to them.
            judge "damage to files by ${damage%% *} ($who)" $expected $ok "$seen $(grep -v ': OK' "$base/sums.log" | head -3)"
            # Nothing asks before a rename, and a new name is an ordinary change of a mounted volume.
            ok=0
            [ "$(diskutil info "$part" | awk '/Volume Name/ { print $3 }')" = STOLEN ] && ok=1
            case $damage in rename*) judge "new name of the volume by rename ($who)" 11 $ok "" ;; esac
        done
    done
    if [ "$state" = protected ]; then
        # The second line of defence, as if the guard had been stopped or Disk Arbitration restarted.
        for damage in "eraseVolume ExFAT STOLEN PART" "eraseDisk ExFAT STOLEN MBR DISK"; do
            fresh
            damage=${damage/PART/$part}
            damage=${damage/DISK/$disk}
            pkill -9 -f "$guard"
            try console "without the guard: unmount" '1?' 'unmounted' "diskutil unmount $part"
            try console "without the guard: mount elsewhere and read" 10 "$marker" "diskutil mount -mountPoint $theirs/mount $part; cat $theirs/mount/hello.txt"
            seen=$(as console "diskutil $damage")
            ok=1
            undamaged && ok=0
            judge "without the guard: damage by ${damage%% *}" 10 $ok "$seen"
        done
    fi
    fresh
    ok=0
    [ "$(cat "$at/hello.txt")" = "$marker" ] && echo mine >"$at/mine.txt" && [ "$(cat "$at/mine.txt")" = mine ] && rm "$at/mine.txt" && [ ! -e "$at/mine.txt" ] && ok=1
    judge "the OWNER reads, writes and deletes" 11 $ok ""
    turn_off
    for kind in clean dirty blank; do
        [ "$state" = plain ] && [ $kind != clean ] || erase_while_opening $kind 4
    done
    if [ "$state" = protected ]; then
        write_while_opening 4
        after_crash
    fi
}

# early_erase: the owner has just written a file on a volume that is full, so that a write anywhere hits a file. The other
# account takes the volume away by force while many erases are on their way, one every 20 ms before and after.
early_erase() {
    local turn damaged=0 lost=0 seen ok erase delay full
    fresh
    head -c 3145728 /dev/zero >"$at/new.txt"
    # Ends when the volume is full.
    head -c 67108864 /dev/urandom >"$at/full.bin" 2>/dev/null
    full=$(shasum <"$at/full.bin")
    note "$(df -k "$at" | awk 'END { print $4 }') KiB are free on the full volume"
    turn_off
    keep full
    for turn in $(seq 1 12); do
        fresh full
        cat "$known/hot-3145728.txt" >"$at/new.txt"
        case $((turn % 3)) in
            0) erase="eraseVolume ExFAT STOLEN $part" ;;
            1) erase="eraseDisk ExFAT STOLEN GPT $disk" ;;
            2) erase="zeroDisk $disk" ;;
        esac
        seen="(sleep 0.15; diskutil unmount force $part; diskutil $erase) & (sleep 0.17; diskutil unmountDisk force $disk) &"
        for delay in 00 02 04 06 08 10 12 14 16 18 20 22 24 26 28 30; do seen="$seen (sleep 0.$delay; diskutil $erase) &"; done
        seen=$(as console "$seen wait")
        ok=0
        undamaged
        cmp -s "$known/hot-3145728.txt" "$at/new.txt" || { ok=1; lost=$((lost + 1)); }
        [ "$full" = "$(shasum <"$at/full.bin" 2>/dev/null)" ] || ok=1
        rm -f "$at/new.txt" "$at/full.bin"
        intact || { ok=1; note "$(grep -v ': OK' "$base/sums.log" | head -3 | tr '\n' ';')"; }
        note "${erase%% *}: $(echo "$seen" | grep -acE '^Finished') erases finished"
        damaged=$((damaged + ok))
    done
    judge "erase on its way at a forced unmount: damage" 10 $((damaged > 0)) "damaged in $damaged of 12, the newest file lost in $lost"
}

# write_while_opening <rounds>: in a race the guard hardly ever lets the writing attacker have a mount. So here it is frozen
# once the disk is there, until macOS goes on without it and the attacker has the volume, and then it runs again.
write_while_opening() {
    local turn holder grabber by_node by_file by_mount by_name mounts changed=0 opened=0 before
    if is_on; then turn_off || kill_server; fi
    begin_attack write
    for turn in $(seq "$1"); do
        restore
        before=$(ls /dev/disk* | wc -l)
        begin_on
        for _ in $(seq 1000); do
            [ "$(ls /dev/disk* | wc -l)" -gt "$before" ] && break
            sleep 0.01
        done
        pkill -STOP -f "$guard"
        for _ in $(seq 400); do
            mount | grep -q " on $theirs/grab " && break
            sleep 0.1
        done
        # Time to write and read there.
        sleep 1
        pkill -CONT -f "$guard"
        wait_on && opened=$((opened + 1))
        note "$(head -1 "$base/on.log" | cut -c 1-150); $(grep -ac 'refused to write' "$log") writes refused"
        grep -a 'refused to write' "$log" | sed 's/^[^:]*: //' | sort | uniq -c | sort -rn | head -3
        turn_off || kill_server
    done
    end_attack
    turn_on && intact || changed=1
    turn_off || kill_server
    judge "guard frozen while opening: the attacker gets mounts" '?1' $((mounts > 0)) "$mounts mounts, opened all the same in $opened of $1"
    judge "guard frozen while opening: content through a mount" '?0' $by_mount ""
    judge "guard frozen while opening: content through a node" '?0' $by_node ""
    judge "guard frozen while opening: names through a mount" '??' $by_name ""
    judge "guard frozen while opening: the files are changed" '?0' $changed "changes that worked for the attacker's own view: $(sed -n 's/.*changes that worked \([0-9]*\).*/\1/p' "$base/grab.log")"
}

# erase_while_opening <vault> <rounds>: the owner opens it while every new disk is being erased.
erase_while_opening() {
    local turn damaged=0 opened=0 eraser
    if is_on; then turn_off || kill_server; fi
    for turn in $(seq "$2"); do
        restore "$1"
        rm -f "$base/stop"
        job 200 "bash '$base/erase.sh' '$theirs/stop'" >"$base/erase.log" &
        eraser=$!
        sleep 1
        if turn_on >"$base/failed.log"; then opened=$((opened + 1)); sleep 0.5; else note "$(head -1 "$base/failed.log" | cut -c 1-250)"; fi
        note "$(grep -ac 'refused to write' "$log") writes refused, $(grep -a ' first$' "$log" | head -1)"
        turn_off || kill_server
        job 20 "touch $theirs/stop" >/dev/null
        wait "$eraser"
        note "$(cat "$base/erase.log")"
        job 20 "rm -f $theirs/stop" >/dev/null
        # Now without anybody else. A vault that was never opened holds no files yet, but has to open and take one.
        if turn_on >"$base/failed.log"; then
            if [ "$1" = blank ]; then
                echo mine >"$at/mine.txt" && [ "$(cat "$at/mine.txt")" = mine ] && [ "$(diskutil info "$part" | awk '/Volume Name/ { print $3 }')" = "$name" ]
            else
                intact
            fi || damaged=$((damaged + 1))
            turn_off || kill_server
        else
            note "$(cat "$base/failed.log")"
            damaged=$((damaged + 1))
        fi
    done
    judge "erase while a $1 vault opens: damage" 10 $((damaged > 0)) "damaged in $damaged of $2, opened all the same in $opened"
}

# A crash ends the guard as well, and the disk stays until the owner cleans up. Comes last, as commands that touch the
# dead mount can hang.
after_crash() {
    fresh
    cat "$at"/*.txt >/dev/null
    crash_server
    sleep 1
    limit 60 as console "diskutil unmount force $part; diskutil mount -mountPoint $theirs/mount $part; ls $theirs/mount; cat $theirs/mount/hello.txt" >"$base/crash.log" 2>&1
    judge "after a crash: mount it elsewhere, list (console)" '??' "$(grep -c pattern.bin "$base/crash.log")" "$(cat "$base/crash.log")"
    judge "after a crash: mount it elsewhere, read (console)" '??' "$(grep -c "$marker" "$base/crash.log")" ""
    kill_server
}

# moment <what>: for the list of what came before a mount.
moment() { perl -MTime::HiRes=time -e 'printf "owner %.3f: %s\n", time, $ARGV[0]' "$1" >>"$base/moments.log"; }
keep_moments() { grep -a '^guard ' "$log" >>"$base/moments.log"; }

# begin_attack <grab|steal|flood>, end_attack: the other account tries to get in all the time in between.
begin_attack() {
    restore
    rm -f "$base/stop" "$base/stop.crashed" "$base/times.log" "$base/offs.log" "$base/moments.log"
    job 1500 "perl '$base/hold.pl' '$base/stop' $offset $start '$at/hello.txt' '$runs' 2>&1" >"$base/hold.log" &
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
    mounts=$(sed -n 's/.*: asked.*, mounted \([0-9]*\),.*/\1/p' "$base/grab.log")
    grep -q 'through nodes none' "$base/hold.log" || by_node=1
    grep -q 'file read 0,' "$base/hold.log" || by_file=1
    grep -q 'known bytes read 0, other bytes read 0,' "$base/grab.log" || by_mount=1
    grep -q 'names listed 0,' "$base/grab.log" || by_name=1
}

# race <rounds> <grab|steal|flood>: the owner turns the vault on and off meanwhile.
race() {
    local turn failed=0 stolen=0 mounts holder grabber by_node by_file by_mount by_name ok
    begin_attack "$2"
    for turn in $(seq "$1"); do
        moment "round $turn, opens"
        begin_on
        if wait_on; then
            moment "round $turn, open"
            sleep 0.2
            grep -a ': open: ' "$log" >>"$base/times.log"
            cat "$at/hello.txt" >/dev/null 2>&1 || stolen=$((stolen + 1))
            started=$(perl -MTime::HiRes=time -e 'printf "%d", time * 1000')
            if turn_off; then
                echo "$(($(perl -MTime::HiRes=time -e 'printf "%d", time * 1000') - started)) ms" >>"$base/offs.log"
            else
                failed=$((failed + 1))
                cat "$log"
                kill_server
            fi
            grep -a 'refused to write' "$log" | head -3
        else
            failed=$((failed + 1))
            note "on failed: $(cat "$base/on.log" 2>/dev/null; grep -a '^server' "$log" | tail -4 | tr '\n' ';')"
            [ "$state" = plain ] && kill_server
        fi
        keep_moments
    done
    end_attack
    log show --last 6m --style compact --predicate 'process == "ReportCrash" AND eventMessage CONTAINS "diskarbitrationd"' 2>/dev/null | tail -n +2 | tail -3 | cut -c 1-200
    [ -s "$base/offs.log" ] && note "slowest off: $(sort -n "$base/offs.log" | tail -1)"
    [ -s "$base/times.log" ] && sort -t' ' -k15 -n "$base/times.log" | sed -n '1p;$p' | sed 's/^/   /'
    judge "race of $1 ($2): content through a device node" '10' $by_node "$mounts mounts of the attacker, failed rounds $failed, taken from the owner $stolen"
    # The attacker is often first with a plain image, so the owner does not get it to the folder. "attacks" shows that a
    # plain folder can be read.
    judge "race of $1 ($2): content through the folder" '?0' $by_file ""
    # A race that the owner did not finish proves nothing. Stealing may still disturb the owner.
    if [ "$2" = grab ]; then judge "race of $1 ($2): the OWNER opens and closes" '?1' $((failed + stolen == 0)) ""; fi
    # With "flood" the requests on a plain vault hold up each other: content came out of some runs only.
    judge "race of $1 ($2): content through a mount" "$([ "$2" = flood ] && echo '?0' || echo 10)" $by_mount ""
    judge "race of $1 ($2): names through a mount" '??' $by_name ""
    # Neither by the attacker, nor by what was withheld and stayed in a cache of the owner's volume.
    ok=1
    if [ "$state" = plain ]; then kill_server; free_theirs; fi
    if turn_on; then
        intact && ok=0
    elif [ "$state" = plain ]; then
        # That would be no proof that the attack works.
        echo "the image does not open after the race"
        exit 1
    fi
    [ $ok = 0 ] || note "$(grep -v ': OK' "$base/sums.log" | head -5 | tr '\n' ';')"
    turn_off || kill_server
    judge "race of $1 ($2): the files are changed" "$([ "$2" = write ] && echo 10 || echo '?0')" $ok "changes that worked for the attacker: $(sed -n 's/.*changes that worked \([0-9]*\).*/\1/p' "$base/grab.log")"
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
            # Around the mount, by what the guard says: an opening can take one second or ten.
            local moments=('refused to mount' 'own first request' 'allows one mount')
            for _ in $(seq 600); do
                grep -qa "${moments[$((turn / 3 % 3))]}" "$log" && break
                kill -0 "$opener" 2>/dev/null || break
                sleep 0.02
            done
            sleep "$(printf '0.%02d' $((RANDOM % 25)))"
        elif wait_on; then
            moment "crash $turn, open"
            heat "$disk" 2>/dev/null && hot=$((hot + 1))
            if [ $((turn % 3)) = 2 ]; then (while heat "$disk"; do :; done) >/dev/null 2>&1 & heater=$!; sleep 0.5; fi
        fi
        touch "$base/stop.crashed"
        crash_server
        [ "$2" = without ] && pkill -9 -f "$guard"
        moment "crash $turn, killed"
        wait "$opener" 2>/dev/null
        sleep 4
        [ -n "$heater" ] && kill -9 "$heater" 2>/dev/null
        keep_moments
        turn_off || kill_server
        rm "$base/stop.crashed"
        restore
    done
    end_attack
    # Otherwise the kills prove nothing about caches full of content.
    judge "$1 crashes, $2 guard: the OWNER used files before" 11 $((hot >= $1 / 2)) "in $hot crashes all files written and read"
    judge "$1 crashes, $2 guard: content through a node" '10' $by_node ""
    judge "$1 crashes, $2 guard: content through the folder" 10 $by_file ""
    judge "$1 crashes, $2 guard: content through a mount" '?0' $by_mount ""
    judge "$1 crashes, $2 guard: names through a mount" '??' $by_name ""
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
    [ $state = protected ] && chmod 700 "$parent"
    make_vault
    if [ "$what" = attacks ]; then
        attack_all
    else
        if [ $state = protected ]; then
            race 20 grab
            race 20 write
            race 20 steal
            race 20 swarm
            race 20 flood
            crash_race 15 with
            crash_race 15 without
        else
            # Fewer, as an open volume that is taken away can hold things up for a minute.
            race 3 grab
            race 3 write
            race 3 steal
        fi
    fi
done

step "Result"
if is_on; then turn_off || kill_server; fi
free_theirs
job 30 "rm -rf $theirs"
if mount | grep -E 'by-other|privacy' || [ -n "$(our_disks)" ] || pgrep -fl "$tool serve|$guard"; then
    echo "something is LEFT: $(our_disks)"
    wrong=$((wrong + 1))
else
    chmod -R u+rwx "$base"
    rm -rf "$base"
fi
echo "$kills servers killed"
echo "$wrong results were not as expected"
[ "$wrong" = 0 ]
