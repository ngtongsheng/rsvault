// Refuses to let Disk Arbitration mount or unmount the disk of one image, for as long as its standard input stays open.
//
// Disk Arbitration mounts and unmounts as root for whoever sits at the console, and asks every program that registered
// before it does. The owner mounts and unmounts without Disk Arbitration, so nothing of theirs is refused.
//
// Usage: mount-guard <path of the image>. Started before the image is attached. Prints "ready" once it is asked.

#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

static const char *image;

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

static DADissenterRef refuse(DADiskRef disk, void *operation) {
    char path[2048];
    if (!image_of(disk, path, sizeof path)) return NULL;
    // A disk image that does not say where it comes from may be ours.
    if (path[0] && !strstr(path, image)) return NULL;
    fprintf(stderr, "refused to %s %s\n", (const char *)operation, DADiskGetBSDName(disk));
    return DADissenterCreate(kCFAllocatorDefault, kDAReturnExclusiveAccess, CFSTR("The vault is open"));
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    image = argv[1];
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) return 1;
    DARegisterDiskMountApprovalCallback(session, NULL, refuse, "mount");
    DARegisterDiskUnmountApprovalCallback(session, NULL, refuse, "unmount");
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    puts("ready");
    fflush(stdout);

    struct pollfd owner = {.fd = STDIN_FILENO, .events = POLLIN};
    while (poll(&owner, 1, 0) == 0) CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
    return 0;
}
