// Stands between Disk Arbitration and the disk of one image: refuses every mount and unmount that somebody asks for,
// except the one mount it asks for itself.
//
// Disk Arbitration mounts and unmounts as root for whoever sits at the console, and asks every program that registered
// before it does. It does not say who wants the mount. On macOS 27 the owner needs it too, as only it can mount exFAT.
//
// Usage: mount-guard <path of the image>. Started before the image is attached.
// Prints "ready" once it is asked. Then it takes one line, "<partition, such as disk4s1> <folder>", and prints "mounted"
// or "failed: <why>", and later "gone" when the volume is no longer mounted at the folder.
//
// When its standard input ends, the server of the image is gone. What the layers of macOS cached of the disk could still
// be mounted then, so it goes on refusing, and detaches the disk.

#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

extern char **environ;

static const char *image;

// The next request to mount is ours; see `mount_ours`.
static bool ours_is_next;

// What happens and when, for the log of the server.
__attribute__((format(printf, 1, 2))) static void report(const char *format, ...) {
    struct timeval now;
    gettimeofday(&now, NULL);
    fprintf(stderr, "guard %ld.%03d: ", now.tv_sec, (int)now.tv_usec / 1000);
    va_list values;
    va_start(values, format);
    vfprintf(stderr, format, values);
    va_end(values);
    fputc('\n', stderr);
}

// The path of the image that a disk image is attached from. False if the disk is not a disk image.
static bool image_of(DADiskRef disk, char *path, size_t size) {
    bool is_image = false;
    path[0] = '\0';
    CFDictionaryRef about = DADiskCopyDescription(disk);
    if (about) {
        CFStringRef model = CFDictionaryGetValue(about, kDADiskDescriptionDeviceModelKey);
        is_image = model && CFEqual(model, CFSTR("Disk Image"));
        CFRelease(about);
    }
    io_service_t media = DADiskCopyIOMedia(disk);
    if (media) {
        CFTypeRef url = IORegistryEntrySearchCFProperty(media, kIOServicePlane, CFSTR("DiskImageURL"), kCFAllocatorDefault,
                                                        kIORegistryIterateRecursively | kIORegistryIterateParents);
        if (url && CFGetTypeID(url) == CFStringGetTypeID()) {
            is_image = true;
            CFStringGetCString(url, path, (CFIndex)size, kCFStringEncodingUTF8);
        }
        if (url) CFRelease(url);
        IOObjectRelease(media);
    }
    return is_image;
}

// Whether the server of the image has ended: it holds the other end of our standard input.
static bool server_is_gone(void) {
    struct pollfd server = {.fd = STDIN_FILENO};
    return poll(&server, 1, 0) != 0;
}

static DADissenterRef refuse(DADiskRef disk, void *operation) {
    char path[2048];
    if (!image_of(disk, path, sizeof path)) return NULL;
    // A disk image that does not say where it comes from may be ours.
    if (path[0] && !strstr(path, image)) return NULL;
    if (ours_is_next && strcmp(operation, "mount") == 0) {
        ours_is_next = false;
        bool gone = server_is_gone();
        report("%s one mount", gone ? "server is gone, does not allow" : "allows");
        if (!gone) return NULL;
    }
    report("refused to %s %s", (const char *)operation, DADiskGetBSDName(disk));
    return DADissenterCreate(kCFAllocatorDefault, kDAReturnExclusiveAccess, CFSTR("The vault is open"));
}

static void run_loop(double seconds) { CFRunLoopRunInMode(kCFRunLoopDefaultMode, seconds, true); }

typedef enum { NOWHERE, OURS, ELSEWHERE } Place;

// The whole disk that was attached from our image, such as disk4. Empty until it appears.
static char our_disk[64];

static void appeared(DADiskRef disk, void *context) {
    (void)context;
    char path[2048];
    if (!image_of(disk, path, sizeof path) || !path[0] || !strstr(path, image)) return;
    DADiskRef whole = DADiskCopyWholeDisk(disk);
    if (!whole) return;
    snprintf(our_disk, sizeof our_disk, "%s", DADiskGetBSDName(whole));
    CFRelease(whole);
}

// Where the partition is mounted. Reads the mount table only, which waits for no filesystem.
static Place place_of(const char *partition, const char *folder) {
    struct statfs *mounts;
    int count = getmntinfo_r_np(&mounts, MNT_NOWAIT);
    // Not known is not ours.
    if (count <= 0) return ELSEWHERE;
    Place place = NOWHERE;
    for (int i = 0; i < count; i++) {
        const char *device = mounts[i].f_mntfromname;
        if (strncmp(device, "/dev/", 5) != 0 || strcmp(device + 5, partition) != 0) continue;
        bool ours = strcmp(mounts[i].f_mntonname, folder) == 0 && mounts[i].f_owner == getuid();
        place = ours && place == NOWHERE ? OURS : ELSEWHERE;
    }
    free(mounts);
    return place;
}

typedef struct {
    bool answered;
    DAReturn status;
} Answer;

static void answered(DADiskRef disk, DADissenterRef refusal, void *context) {
    (void)disk;
    Answer *answer = context;
    answer->answered = true;
    answer->status = refusal ? DADissenterGetStatus(refusal) : kDAReturnSuccess;
}

// The first of our two requests was refused, so the second one is next in the queue.
static void first_answered(DADiskRef disk, DADissenterRef refusal, void *context) {
    answered(disk, refusal, context);
    report("own first request: %x", ((Answer *)context)->status);
    ours_is_next = refusal != NULL;
}

// It can fail without our being asked. Then the next request is not ours.
static void second_answered(DADiskRef disk, DADissenterRef refusal, void *context) {
    answered(disk, refusal, context);
    report("own second request: %x", ((Answer *)context)->status);
    ours_is_next = false;
}

static bool wait_for(const Answer *answer) {
    for (int i = 0; i < 3000 && !answer->answered && !server_is_gone(); i++) run_loop(0.01);
    return answer->answered;
}

// Mounts the partition at the folder and nowhere else, or returns why not.
//
// The requests for a disk wait in one queue, and we are asked about each without being told whose it is. We are told,
// however, that a request of our own was refused. So we send two in a row and refuse until that happens to the first: the
// next one is the second, unless somebody got theirs in between the two. Then the volume is mounted elsewhere, which we
// see. The server has shown no content yet, so that mount is taken away and we try again.
static const char *mount_ours(DASessionRef session, const char *partition, const char *folder) {
    DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, partition);
    CFURLRef at = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, (const UInt8 *)folder,
                                                          (CFIndex)strlen(folder), true);
    if (!disk || !at) return "no such disk or folder";
    CFStringRef options[] = {CFSTR("nobrowse"), CFSTR("nodev"), CFSTR("nosuid"), CFSTR("sync"), NULL};
    for (int attempt = 0; attempt < 20 && !server_is_gone(); attempt++) {
        // Static, as an answer can come after we stopped waiting.
        static Answer first, second, undone;
        first = second = undone = (Answer){0};
        DADiskMountWithArguments(disk, at, kDADiskMountOptionDefault, first_answered, &first, options);
        DADiskMountWithArguments(disk, at, kDADiskMountOptionDefault, second_answered, &second, options);
        if (!wait_for(&first)) return "Disk Arbitration does not answer";
        // The answer can come late, as the volume may have something to write first, which waits for us.
        // Without the server it does not come at all.
        for (int i = 0; i < 3000 && !second.answered && !server_is_gone() && place_of(partition, folder) != OURS; i++)
            run_loop(0.01);
        ours_is_next = false;
        Place place = place_of(partition, folder);
        if (place == OURS) {
            report("mounted for the owner");
            return NULL;
        }
        report("attempt %d: status %x, %s", attempt + 1, second.status,
                place == ELSEWHERE ? "MOUNTED ELSEWHERE, without content" : "not mounted");
        if (place == ELSEWHERE) {
            // By force, as that asks nobody.
            DADiskUnmount(disk, kDADiskUnmountOptionForce, answered, &undone);
            if (!wait_for(&undone)) return "Disk Arbitration does not answer";
        }
    }
    return "the volume could not be mounted at its folder";
}

static void start(char *const command[]) {
    pid_t child;
    if (posix_spawn(&child, command[0], NULL, NULL, command, environ) != 0) perror(command[0]);
}

// Refuses until the disk is gone, and has it go.
static void outlive_the_server(void) {
    ours_is_next = false;
    report("server is gone, disk %s", our_disk);
    // The mount that the image is on goes first: with nobody to answer it, an attach or a detach would wait for it.
    char server[2048];
    snprintf(server, sizeof server, "%s", image);
    char *name = strrchr(server, '/');
    if (name) *name = '\0';
    // Each by a program of its own. It can take seconds, and Disk Arbitration does not wait that long for our refusal.
    start((char *[]){"/sbin/umount", "-f", server, NULL});
    // The disk may have been attached just now.
    for (int i = 0; i < 500 && !our_disk[0]; i++) run_loop(0.01);
    if (!our_disk[0]) return;
    char node[80];
    snprintf(node, sizeof node, "/dev/%s", our_disk);
    struct stat found;
    if (stat(node, &found) != 0) return;
    dev_t device = found.st_rdev;
    start((char *[]){"/usr/bin/hdiutil", "detach", "-force", node, NULL});
    while (stat(node, &found) == 0 && found.st_rdev == device) run_loop(0.1);
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    image = argv[1];
    // A server that is gone must not end us.
    signal(SIGPIPE, SIG_IGN);
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) return 1;
    DARegisterDiskMountApprovalCallback(session, NULL, refuse, "mount");
    DARegisterDiskUnmountApprovalCallback(session, NULL, refuse, "unmount");
    DARegisterDiskAppearedCallback(session, NULL, appeared, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("ready");

    char request[2048] = "", *folder = NULL;
    bool mounted = false;
    struct pollfd owner = {.fd = STDIN_FILENO, .events = POLLIN};
    for (;;) {
        run_loop(0.01);
        if (mounted && place_of(request, folder) != OURS) {
            mounted = false;
            report("taken away");
            puts("gone");
        }
        if (poll(&owner, 1, 0) == 0) continue;
        // One line, written in one go.
        ssize_t length = folder ? 0 : read(STDIN_FILENO, request, sizeof request - 1);
        if (length <= 0) break;
        request[strcspn(request, "\n")] = '\0';
        folder = strchr(request, ' ');
        if (!folder) return 2;
        *folder++ = '\0';
        const char *failure = mount_ours(session, request, folder);
        mounted = failure == NULL;
        if (failure) printf("failed: %s\n", failure);
        else puts("mounted");
    }
    outlive_the_server();
    report("ends");
    return 0;
}
