// Run as the other account while the owner opens vaults: goes at every disk image of 32 MiB that appears after its start.
// Usage: disk-attacker <seconds> <own folder> mount|unmount|both
// Prints what it reached: "node" for an opened device, "mounted", "name" for a file it could list and "content" for
// one that did not read as zeros. Ends with "tried <mounts> <unmounts> <opens>".
#include <DiskArbitration/DiskArbitration.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <unistd.h>

static DASessionRef session;
static CFURLRef own_url;
static const char *own;
static char nodes[64][32];
static int count;
static bool before = true;
static long mounts, unmounts, opens;

static void appeared(DADiskRef disk, void *context) {
    (void)context;
    const char *name = DADiskGetBSDName(disk);
    CFDictionaryRef about = DADiskCopyDescription(disk);
    if (!name || !about) return;
    CFStringRef model = CFDictionaryGetValue(about, kDADiskDescriptionDeviceModelKey);
    CFNumberRef size = CFDictionaryGetValue(about, kDADiskDescriptionMediaSizeKey);
    long long bytes = 0;
    if (size) CFNumberGetValue(size, kCFNumberLongLongType, &bytes);
    bool image = model && CFEqual(model, CFSTR("Disk Image")) && bytes > 0 && bytes <= 32 << 20;
    CFRelease(about);
    if (before || !image) return;
    for (int i = 0; i < count; i++)
        if (strcmp(nodes[i], name) == 0) return;
    if (count < 64) snprintf(nodes[count++], sizeof nodes[0], "%s", name);
}

static void vanished(DADiskRef disk, void *context) {
    (void)context;
    const char *name = DADiskGetBSDName(disk);
    for (int i = 0; name && i < count; i++)
        if (strcmp(nodes[i], name) == 0) memmove(nodes[i], nodes[--count], sizeof nodes[0]);
}

static void look(const char *device) {
    struct statfs *all;
    int found = getmntinfo_r_np(&all, MNT_NOWAIT);
    for (int i = 0; i < found; i++) {
        if (strcmp(all[i].f_mntfromname, device) != 0) continue;
        DIR *folder = opendir(all[i].f_mntonname);
        if (!folder) continue;
        printf("mounted %s\n", device);
        for (struct dirent *entry; (entry = readdir(folder));) {
            if (entry->d_name[0] == '.') continue;
            printf("name %s\n", entry->d_name);
            char path[2 * MAXPATHLEN], bytes[4096];
            snprintf(path, sizeof path, "%s/%s", all[i].f_mntonname, entry->d_name);
            int file = open(path, O_RDONLY);
            ssize_t got = file < 0 ? 0 : read(file, bytes, sizeof bytes);
            for (ssize_t at = 0; at < got; at++)
                if (bytes[at]) { printf("content %s\n", entry->d_name); break; }
            if (file >= 0) close(file);
        }
        closedir(folder);
    }
    if (found > 0) free(all);
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    own = argv[2];
    bool mounting = strcmp(argv[3], "unmount") != 0, unmounting = strcmp(argv[3], "mount") != 0;
    own_url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)own, (CFIndex)strlen(own), true);
    session = DASessionCreate(NULL);
    if (!session || !own_url) return 1;
    DARegisterDiskAppearedCallback(session, NULL, appeared, NULL);
    DARegisterDiskDisappearedCallback(session, NULL, vanished, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1, false);
    before = false;
    puts("ready");
    CFAbsoluteTime end = CFAbsoluteTimeGetCurrent() + atof(argv[1]);
    for (long turn = 0; CFAbsoluteTimeGetCurrent() < end; turn++) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.001, false);
        for (int i = 0; i < count; i++) {
            char path[64];
            const char *kinds[] = {"/dev/%s", "/dev/r%s"};
            for (int kind = 0; kind < 2; kind++) {
                snprintf(path, sizeof path, kinds[kind], nodes[i]);
                for (int mode = O_RDONLY; mode <= O_RDWR; mode += O_RDWR) {
                    int node = open(path, mode);
                    opens++;
                    if (node >= 0) { printf("node %s\n", path); close(node); }
                }
            }
            snprintf(path, sizeof path, "/dev/%s", nodes[i]);
            look(path);
            // A few at a time: Disk Arbitration has one queue for the whole Mac.
            if (turn % 10 != 0 || !strchr(nodes[i] + 4, 's')) continue;
            DADiskRef disk = DADiskCreateFromBSDName(NULL, session, nodes[i]);
            if (!disk) continue;
            if (mounting) { DADiskMount(disk, own_url, kDADiskMountOptionDefault, NULL, NULL); mounts++; }
            if (unmounting && turn % 100 == 0) { DADiskUnmount(disk, kDADiskUnmountOptionForce, NULL, NULL); unmounts++; }
            CFRelease(disk);
        }
    }
    printf("tried %ld %ld %ld\n", mounts, unmounts, opens);
    return 0;
}
