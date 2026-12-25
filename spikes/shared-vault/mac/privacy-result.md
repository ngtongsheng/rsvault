Verdict: closed except a user at the console can close the vault by force and rename its volume, and only on macOS 26

No way was found for another standard account to read or change a file of a vault that is on. That holds for macOS 26.7.3
on Intel. **On macOS 27.0.1 the protected way does not open the vault at all**: it fails closed, but there is no protection
to use there yet. Names of a few things stay visible to everybody.

Tested with `privacy.sh` on GitHub's runners. The attacker is a second standard account, in two places:

- **Console:** a process of that account inside the session at the screen, as after fast user switching. macOS gives it
  rights over disks that a remote login does not have. It was started with `sudo -u` in the runner's session; a real second
  login at the screen was not tested.
- **Remote:** a real `ssh` login.

"Plain" is `hdiutil attach` with nothing closed on purpose (`on --plain`). "Protected" is what `on` does now. "Both" means
console and remote gave the same result.

## Contents

macOS 26.7.3, Intel.

| Attack | Plain | Protected |
|---|---|---|
| Mount folder by path: read, list, write, delete | works, both | permission denied |
| The same from a process that stood in the parent folder before it was closed | works (console) | permission denied |
| `/.vol/<device>/<inode>` | fails (1) | fails |
| Read `/dev/diskN`, `/dev/rdiskN`, `/dev/rdiskNs1` | works, both | permission denied |
| Read `/dev/diskNs1` | resource busy (2) | permission denied |
| Open any of the four nodes for writing | permission denied (3) | permission denied |
| `disk.img` on the NFS mount: read, open for writing | works, both | permission denied |
| Connect to the server's socket | works, both | permission denied |
| Second `mount_nfs` of the same server, then read | works, both | permission denied |
| Attach `disk.img` a second time | fails (4) | permission denied |
| `umount` | not permitted (3) | permission denied |
| `diskutil unmount`, then mount elsewhere and read | works at the console, fails remote | refused |
| The same with a repair in between | works at the console, fails remote | refused |
| `mount_exfat` elsewhere after the unmount | fails (3) | permission denied |
| `diskutil unmount force`, then mount elsewhere and read | works at the console, fails remote | the unmount **works at the console**, the mount fails |
| `hdiutil detach`, `diskutil eject` | works at the console, fails remote | refused |
| `hdiutil detach -force` | works at the console, fails remote | **works at the console** |
| Erase the volume, erase the disk, zero the disk | works at the console, fails remote | fails, all files intact |
| Erase the volume after a forced unmount | works at the console, fails remote | fails, all files intact |
| Rename the volume | works at the console, fails remote | **works at the console** |
| Spotlight (`mdfind`) | finds nothing (5) | finds nothing |

Never seen succeeding, so the "protected" cell proves nothing by itself:

1. It fails for the owner too: exFAT here does not support it.
2. The partition is mounted. Its raw node `/dev/rdiskNs1` gives the same bytes.
3. macOS refuses this to other standard accounts by default.
4. The image is in use: "Resource temporarily unavailable".
5. The owner finds nothing either, also after `mdutil -i on` for the volume.

**Race.** The attacker polls for new nodes, mounts and images, and asks Disk Arbitration over and over to mount the new disk
in a folder of its own ("grab"), or to unmount it by force first ("steal"), while the owner turns the vault on and off.
Counts are of one run each; other runs gave the same picture.

| | Rounds | Nodes opened | Mounts, content read | Owner |
|---|---|---|---|---|
| Plain, grab | 8 | all four, every round | 68, 68 | no round went through |
| Plain, steal | 3 | all four | 21, 21 | 1 round failed, 1 lost the volume |
| Protected, grab | 20 | none | 0, 0 | all 20 opened and closed |
| Protected, steal | 5 | none | 0, 0 | no opening failed, 4 lost the volume (forced unmount) |

Plain had 8 and 3 rounds instead of 20, because each round in which the attacker holds the disk takes half a minute.

## Names and sizes

| What another account learns | Plain | Protected |
|---|---|---|
| Names of files that change (FSEvents) | yes | no |
| Names of open files (`lsof`) | no (never seen) | no |
| Label of the volume (`diskutil info`) | yes | **yes** |
| Path of the mount folder (`mount`) | yes | **yes** |
| Path of the vault file (`ps`, from the command line) | yes | **yes** |
| Path of the server's work folder (`hdiutil info`, `ioreg`) | yes | **yes** |
| Size and space used (`df`) | yes | **yes** |

The path of the vault file can be kept out of `ps` by not passing it as an argument. The others come with a mounted disk.

## What the protection is

1. The mount folder must be in a folder that belongs to the owner with mode 0700, or `on` refuses. This is what closes the
   files: on exFAT macOS treats every account as the owner, whatever modes `ls` shows.
2. The mount folder itself is made unwritable (0500) before the mount and stays so. If the volume is taken away, a program
   that goes on writing gets an error and does not leave plain files on the Mac's own disk.
3. The server's work folder and socket folder are 0700, `disk.img` is 0600, and the server refuses requests from other
   accounts. Root and the services of macOS are let in, because they attach the image.
4. Before the attach, a helper (`mount-guard.c`) registers with Disk Arbitration and refuses to mount or unmount this disk.
   It has to be there first: without it the attacker once mounted the volume and read a file in 20 rounds.
5. `diskutil image attach --noMount`, not `hdiutil attach`: its nodes get the mode of the image, 0600, from the start.
   `hdiutil` gives 0640 with a group that every account is in. `on` checks owner and mode of all four nodes.
6. `mount_exfat -o nobrowse,nodev,nosuid,sync -u <uid> -g <gid> -m 700` by the owner, without Disk Arbitration.
7. Once mounted, the server shows the 24 sectors of exFAT's boot regions as zeros, and `on` waits until the device shows
   them so. A mounted volume does not need them, and a second mount finds no filesystem.
8. From then on the server refuses writes to the boot regions, except the volume's flags, and all writes once the volume is
   no longer mounted for the owner.
9. `off` unmounts the folder, detaches the disk, and has the server itself unmount the NFS mount.

Steps 7 and 8 are the second line. With the helper killed, the console user could unmount, but mounting elsewhere, erasing
the volume and erasing the disk all failed and the files were intact.

## What is left open

- **macOS 27 (serious for the plan, not a leak).** On 27.0.1, Apple silicon, all 25 protected openings failed:
  `mount_exfat: exfat filesystem is not available`. It asks for `exfat.kext`, which an ordinary user could not load there.
  The attacker got nothing. The later ones said `Operation not supported by device`. The plain way opened on 27, and the races read content there. `mount -F -t exfat`, which uses the
  newer file system framework, was refused to the owner on 26.7.3 and was not tried on 27. What remains is a mount through
  Disk Arbitration, which the helper would have to tell apart from the attacker's, or another reader.
- **Closing by force (nuisance).** A console user can unmount by force or detach. Programs of the owner lose the folder. A
  file written just before was still there, and nothing can be read or erased afterwards.
- **Renaming the volume (nuisance).** A console user can change the label. Nothing asks the helper before a rename.
- **Short windows.** The server accepts late writes for 1 s after an unmount, because macOS sends the last ones then. For a
  volume that was already marked dirty, after a crash, that is 60 s. An erase that starts in that time could do damage.
- **A crash of the server.** The helper ends with it, and the disk stays until `off`. The console user's attempt to mount it
  then hung for 60 s and gave nothing, once. In another run the attacker's mounts of a disk whose server had been killed
  succeeded 18 times, with no content read. Which disk state allowed that was not traced.
- **Disk Arbitration restarting** drops the helper's refusal. Then only the second line is left. Not tested as such, only
  with the helper killed.
- **Denial of service.** In a few steal rounds of earlier runs the volume was gone before `on` finished, and `on` failed.

Out of scope: an **administrator** can become root, and root can read the folder, the nodes and the memory of the server, or
replace any of its programs. Malware running as the owner can do what the owner can.

## Found on the way

These were defects in the spike, each seen in a run and fixed. The Mac version has to avoid them too.

- An unmount of the NFS mount from outside could hang for minutes: macOS stops listing the mount before it is done with the
  server, and `fuser` ends the server as soon as it is not listed. So the server unmounts itself.
- Refusing writes as soon as the mount was not listed lost the last writes of an ordinary `off`.
- The server must never wait for `mount` during a write: `mount` waited for the volume, which waited for the write.
- `diskutil image attach` keeps what it read. After a crash the boot sector stayed readable for up to 20 s and more, until
  a change of a file made macOS write it. `on` now makes such a change.
- With `diskutil image attach` an fsync returned before the data reached the server, and a server killed at that moment
  lost the file. The NFS mount and the exFAT mount are now both `sync`. `roundtrip.sh` checks the kill with a full fsync
  (`F_FULLFSYNC`), which is what macOS asks for against a loss of power. After a plain fsync the file was also there in the
  three Intel runs that tried it.

The helper is C, as the spike forbids `unsafe` and Disk Arbitration has no safe wrapper in use here. The Mac version has to
decide how to ship it.

## Runs

| System | Run | Result |
|---|---|---|
| macOS 26.7.3, Intel | 51708162435 | every job green on code commit `48a9fe4`. The protected race job was started a second time: the first time creating the test account hung, before any attack |
| macOS 27.0.1, Apple silicon | 51705715706 | plain races: content read through nodes, folder and mounts, as on Intel. Protected races: every opening failed, attacker got nothing. Round trip and single attacks: **pending, not tested**; a later push cancelled them while they were queued |
