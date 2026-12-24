// Refuses to let Disk Arbitration mount or unmount one disk, for as long as its standard input stays open.
//
// Disk Arbitration mounts and unmounts as root for whoever sits at the console, and asks every program that registered
// before it does. The owner mounts and unmounts without Disk Arbitration, so nothing of theirs is refused.
//
// Usage: mount-guard <disk>, such as disk4. Prints "ready" once it is asked.

#include <DiskArbitration/DiskArbitration.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

static const char *guarded;

static DADissenterRef refuse(DADiskRef disk, void *operation) {
    const char *name = DADiskGetBSDName(disk);
    size_t length = strlen(guarded);
    if (!name || strncmp(name, guarded, length) || (name[length] != '\0' && name[length] != 's')) return NULL;
    return DADissenterCreate(kCFAllocatorDefault, kDAReturnExclusiveAccess, CFSTR("The vault is open"));
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    guarded = argv[1];
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) return 1;
    DARegisterDiskMountApprovalCallback(session, NULL, refuse, NULL);
    DARegisterDiskUnmountApprovalCallback(session, NULL, refuse, NULL);
    DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
    puts("ready");
    fflush(stdout);

    struct pollfd owner = {.fd = STDIN_FILENO, .events = POLLIN};
    while (poll(&owner, 1, 0) == 0) CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
    return 0;
}
