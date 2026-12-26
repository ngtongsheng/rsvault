// Stands between Disk Arbitration and the disk of one image: refuses every mount and unmount that somebody asks for,
// except the one mount it asks for itself.
//
// Disk Arbitration mounts and unmounts as root for whoever sits at the console, and asks every program that registered
// before it does. It does not say who wants the mount. On macOS 27 the owner needs it too, as only it can mount exFAT.
//
// Usage: vvault-mount-guard <path of the image> [left-over]. Started before the image is attached.
// Prints "ready" once it is asked. Then it takes lines:
//   mount <partition, such as disk4s1> <folder>   answers "mounted" or "failed: <why>"
//   look                                          answers "here" if the volume is mounted at the folder
// and says by itself "gone" when the volume is no longer mounted there, and "elsewhere" when it is mounted for others.
//
// When its standard input ends, the server of the image is gone. What the layers of macOS cached of the disk could still
// be mounted then, so it goes on refusing, and detaches the disk. With "left-over" it does only that.
//
// Usage: vvault-mount-guard mounts. Prints the mount table: for each mount the device or server, the folder, and "noowners"
// or "-", each ended by a NUL.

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
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char *image;
// The end of its path, with the name of the run folder, which no other image has. Only this is compared: the way there
// can be written in several ways, and as a URL.
static const char *image_name;

// The next request to mount is ours; see `mount_ours`.
static bool ours_is_next;

// The whole disk that was attached from our image, such as disk4. Empty until it appears.
static char our_disk[64];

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

// The last three parts of the path: <run folder>/nfs/disk.img.
static const char *name_of(const char *path) {
    const char *name = path + strlen(path);
    for (int parts = 0; name > path; name--)
        if (name[-1] == '/' && ++parts == 3) break;
    return name;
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
    } else {
        // Not known is not harmless.
        is_image = true;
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

// The whole disk that a disk is part of, such as disk4 for disk4s1.
static void whole_of(DADiskRef disk, char *name, size_t size) {
    name[0] = '\0';
    DADiskRef whole = DADiskCopyWholeDisk(disk);
    if (!whole) return;
    const char *found = DADiskGetBSDName(whole);
    if (found) snprintf(name, size, "%s", found);
    CFRelease(whole);
}

// Whether a disk is ours, or may be.
static bool may_be_ours(DADiskRef disk) {
    char path[2048], whole[64];
    whole_of(disk, whole, sizeof whole);
    if (our_disk[0] && strcmp(whole, our_disk) == 0) return true;
    if (!image_of(disk, path, sizeof path)) return false;
    if (path[0]) return strstr(path, image_name) != NULL;
    // It does not say where it comes from. Once our disk is known, it is another one.
    return !our_disk[0] || !whole[0];
}

// Whether the server of the image has ended: it holds the other end of our standard input.
static bool server_is_gone(void) {
    struct pollfd server = {.fd = STDIN_FILENO};
    return poll(&server, 1, 0) != 0;
}

static DADissenterRef refuse(DADiskRef disk, void *operation) {
    if (!may_be_ours(disk)) return NULL;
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

static void appeared(DADiskRef disk, void *context) {
    (void)context;
    char path[2048];
    if (!image_of(disk, path, sizeof path) || !path[0] || !strstr(path, image_name)) return;
    whole_of(disk, our_disk, sizeof our_disk);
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

// `place_of`, once it is certain. While an unmount is tried the volume is not in the mount table, also when that then fails
// because a file is open. On macOS 27 this took up to 2 ms. Not much longer than that, as an erase that follows a forced
// unmount came after 150 ms.
static Place settled_place_of(const char *partition, const char *folder) {
    Place place = place_of(partition, folder);
    CFAbsoluteTime until = CFAbsoluteTimeGetCurrent() + 0.05;
    while (place == NOWHERE && CFAbsoluteTimeGetCurrent() < until) {
        run_loop(0.002);
        place = place_of(partition, folder);
    }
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
    return "the volume could not be mounted at its folder; a program on this Mac, maybe of another account, may be refusing it";
}

static void start(char *const command[]) {
    pid_t child;
    if (posix_spawn(&child, command[0], NULL, NULL, command, environ) != 0) perror(command[0]);
}

// Refuses until the disk is gone, and has it go. `patience`: how long to wait for a disk to appear, in seconds.
static void outlive_the_server(double patience) {
    ours_is_next = false;
    report("server is gone, disk %s", our_disk);
    // The mount that the image is on goes first: with nobody to answer it, an attach or a detach would wait for it.
    char server[2048];
    snprintf(server, sizeof server, "%s", image);
    char *name = strrchr(server, '/');
    if (name) *name = '\0';
    // Each by a program of its own. It can take seconds, and Disk Arbitration does not wait that long for our refusal.
    start((char *[]){"/sbin/umount", "-f", server, NULL});
    for (double waited = 0; waited < patience && !our_disk[0]; waited += 0.01) run_loop(0.01);
    if (!our_disk[0]) return;
    char node[80];
    snprintf(node, sizeof node, "/dev/%s", our_disk);
    struct stat found;
    if (stat(node, &found) != 0) return;
    dev_t device = found.st_rdev;
    // Again now and then, as it can be busy.
    for (int turn = 0; stat(node, &found) == 0 && found.st_rdev == device; turn++) {
        if (turn % 50 == 0) start((char *[]){"/usr/bin/hdiutil", "detach", "-force", node, NULL});
        run_loop(0.1);
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
    }
}

// One line of the server at a time. False when it ended.
static bool next_line(char *line, size_t size) {
    static char kept[4096];
    static size_t length;
    for (;;) {
        char *end = memchr(kept, '\n', length);
        if (end) {
            size_t taken = (size_t)(end - kept) + 1;
            snprintf(line, size, "%.*s", (int)taken - 1, kept);
            memmove(kept, end + 1, length -= taken);
            return true;
        }
        struct pollfd server = {.fd = STDIN_FILENO, .events = POLLIN};
        if (poll(&server, 1, 0) == 0) {
            line[0] = '\0';
            return true;
        }
        ssize_t count = read(STDIN_FILENO, kept + length, sizeof kept - length);
        if (count <= 0) return false;
        length += (size_t)count;
    }
}

static int print_mounts(void) {
    struct statfs *mounts;
    int count = getmntinfo_r_np(&mounts, MNT_NOWAIT);
    if (count <= 0) return 1;
    for (int i = 0; i < count; i++) {
        const char *owners = mounts[i].f_flags & MNT_IGNORE_OWNERSHIP ? "noowners" : "-";
        printf("%s%c%s%c%s%c", mounts[i].f_mntfromname, 0, mounts[i].f_mntonname, 0, owners, 0);
    }
    free(mounts);
    return fflush(stdout) == 0 ? 0 : 1;
}

// Whether the image is <run folder>/nfs/disk.img, given in full, and the run folder is ours. Otherwise a short name like
// "disk.img" would have the guard take the vaults of other accounts for its own. Looks at the run folder only: with nobody
// to answer the mount below it, that would wait for ever.
static bool is_image_of_ours(const char *path) {
    char run_folder[2048];
    if (path[0] != '/' || (size_t)snprintf(run_folder, sizeof run_folder, "%s", path) >= sizeof run_folder) return false;
    for (int parts = 0; parts < 2; parts++) {
        char *name = strrchr(run_folder, '/');
        if (name == run_folder) return false;
        *name = '\0';
    }
    struct stat found;
    return lstat(run_folder, &found) == 0 && S_ISDIR(found.st_mode) && found.st_uid == getuid();
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) return 2;
    if (argc == 2 && strcmp(argv[1], "mounts") == 0) return print_mounts();
    image = argv[1];
    if (!is_image_of_ours(image)) {
        fputs("vvault-mount-guard: this is not the image of a vault of this account\n", stderr);
        return 2;
    }
    image_name = name_of(image);
    // A server that is gone must not end us.
    signal(SIGPIPE, SIG_IGN);
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) return 1;
    DARegisterDiskMountApprovalCallback(session, NULL, refuse, "mount");
    DARegisterDiskUnmountApprovalCallback(session, NULL, refuse, "unmount");
    DARegisterDiskAppearedCallback(session, NULL, appeared, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    if (argc == 3) {
        outlive_the_server(1);
        return 0;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("ready");

    char line[4096], partition[64] = "", folder[2048] = "";
    // Where the volume was seen last, once it was mounted. It does not come back: only a new opening mounts it again.
    Place last = NOWHERE;
    bool watching = false;
    while (next_line(line, sizeof line)) {
        if (sscanf(line, "mount %63s %2047[^\n]", partition, folder) == 2) {
            // Ours for certain, as the server attached it.
            snprintf(our_disk, sizeof our_disk, "%s", partition);
            char *part = strrchr(our_disk, 's');
            if (part && part > our_disk + 4) *part = '\0';
            const char *failure = mount_ours(session, partition, folder);
            watching = failure == NULL;
            last = watching ? OURS : NOWHERE;
            if (failure) printf("failed: %s\n", failure);
            else puts("mounted");
        }
        Place place = last == OURS ? settled_place_of(partition, folder)
                      : watching ? place_of(partition, folder) : NOWHERE;
        if (watching && place != last && place != OURS) {
            last = place;
            report(place == ELSEWHERE ? "mounted elsewhere" : "taken away");
            puts(place == ELSEWHERE ? "elsewhere" : "gone");
        }
        if (last == OURS && strcmp(line, "look") == 0) puts("here");
        if (line[0] == '\0') run_loop(0.01);
    }
    outlive_the_server(5);
    report("ends");
    return 0;
}
