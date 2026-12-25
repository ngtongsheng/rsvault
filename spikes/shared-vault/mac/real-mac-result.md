Protected mount: Disk Arbitration mounts into the closed folder, and the server shows no file's content until it is there and nowhere else

On macOS 27.2.1 (26B131), Apple M1, no other standard account read or changed a file of a vault that is on, in any attack or
race here. In every round of "grab" the owner's opening worked. What stays open is at the end. The main points: closing by force,
renaming, names in the first folder (up to 3 in 20 openings under attack), and a server that dies during a mount, after which
macOS may not mount in that folder again until the Mac is restarted.

**State of the evidence.** The last version of the guard and of the attacks was not run in full: after some 200 kills in one day
this Mac no longer attached disk images reliably. After a restart, `attacks protected`, `races protected` and `races plain` have
to run again. Below, "first version" is the code before that, "last version" the one here.

Tested with `privacy.sh` on a real Mac with SIP on. The attacker is a second standard account without administrator rights. Its
processes run inside the owner's session at the screen, where macOS gives rights over disks that a remote login lacks.

- They were seen to have the terminal's Full Disk Access (one could read the start of the system's TCC database). So this
  attacker is stronger than a real second login.
- A real second login at the screen, by fast user switching, was **not tested**. Nor was a login by `ssh`, which on macOS 26
  could do less than the console.

## Candidates

| Way | What it did |
|---|---|
| `on` as on macOS 26 (`mount_exfat` by the owner) | Fails: `exfat filesystem is not available`. It asks for `exfat.kext`, which a normal user cannot load |
| a. `mount -F -t exfat` as the owner | Fails, with and without options: `Filesystem exfat does not support operation mount`. Apple's exFAT module declares no options for a mount (`FSActivateOptionSyntax`), its FAT module does. This is the likely cause, not proven |
| b. Mount through Disk Arbitration into the closed folder, files held back | **Holds** |
| c. `diskutil image attach` straight to the folder | Not tried, as b holds |
| d. Files served without a disk | Not tried, as b holds |

An exclusive claim of the disk (`DADiskClaim`) does not help: the other account could still mount it.

## How it works

1. As on macOS 26: parent folder 0700, mount folder 0500, server's folders 0700, `disk.img` 0600, `diskutil image attach
   --noMount`, which gives nodes of mode 0600, and a guard that has Disk Arbitration refuse everybody.
2. The server shows what a mount needs: partition table, boot regions, allocation table, bitmap, upcase table, first folder. All
   else reads as zeros. An error instead of zeros makes the attach fail, as macOS reads 1 MiB at a time.
3. The guard asks for the mount itself. Disk Arbitration does not say whose request it asks about, but tells us that ours was
   refused. So the guard sends two in a row, refuses all until the first comes back refused, and lets the next one through.
4. Somebody can still get in between the two. So the guard looks in the mount table: the volume has to be at the owner's folder,
   mounted by the owner, and nowhere else. If not, it takes that mount away and tries again. No file was shown until then.
5. The server hides the boot regions, waits until the device shows that, then shows the files, and waits again. macOS keeps about
   the last 16 MiB it read of the image, so the owner reads 32 MiB to push them out and compares. Without this, zeros stayed in
   place of a file, which would damage data.
6. When the volume leaves the folder, the guard says so within about 10 ms, and the server answers every read with an error.
7. If the server dies, the guard goes on refusing and removes the disk.
8. After a crash the volume is repaired with `fsck_exfat` by the owner before step 2. Otherwise Disk Arbitration repairs it while
   the folders read as zeros, and the mount fails.

Opening takes about 1 s, of which the mount is 0.3 s and the two waits 0.2 to 0.8 s.

## Attacks

"Plain" is `hdiutil attach` with nothing closed on purpose. Console only.

| Attack | Plain | Protected |
|---|---|---|
| Mount folder by path: read, list, write, delete | works | permission denied |
| The same from a process that stood in the parent folder before it was closed | works | permission denied |
| `/.vol/<device>/<inode>` | fails (1) | fails |
| Read `/dev/diskN`, `/dev/rdiskN`, `/dev/rdiskNs1` | works | permission denied |
| Read `/dev/diskNs1` | resource busy (2) | permission denied |
| Open any of the four nodes for writing | permission denied (3) | permission denied |
| `disk.img` on the NFS mount: read, open for writing | works | permission denied |
| Connect to the server's socket | works | permission denied |
| Second `mount_nfs` of the same server, then read | works | permission denied |
| Attach `disk.img` a second time | fails (4) | fails |
| `umount` | not permitted (3) | permission denied |
| `diskutil unmount`, then mount elsewhere and read | works | refused |
| The same with a repair in between | works | refused |
| `mount_exfat` elsewhere after the unmount | fails (5) | fails |
| `diskutil unmount force`, then mount elsewhere and read | works | the unmount **works**, the mount fails |
| `hdiutil detach`, `diskutil eject` | works | refused |
| `hdiutil detach -force` | works | **works** |
| Erase the volume, erase the disk, zero the disk | works | fails, all files intact |
| Erase the volume after a forced unmount | works | fails, all files intact, last file kept |
| Rename the volume | works | **works** |
| Guard killed: unmount | not run | **works** |
| Guard killed: mount elsewhere and read, erase the volume or disk | not run | fails, all files intact |
| Spotlight (`mdfind`) | finds nothing (6) | finds nothing |

Every attack that worked on the plain vault in L17 worked here too. Never seen working, so "protected" proves nothing by itself:

1. It fails for the owner too.
2. The partition is mounted. Its raw node gives the same bytes.
3. macOS refuses this to other standard accounts by default.
4. The image is in use.
5. `mount_exfat` works for nobody on macOS 27.
6. The owner finds nothing either. L17 switched the index on first, which needs `sudo`; that was left out here.

Names that others learn: volume label, path of the mount folder, of the vault file (`ps`) and of the server's folder, and size and
space used, both plain and protected. Names of changing files (FSEvents): plain only. Names of open files (`lsof`): never seen.

## Races

The attacker polls for new nodes, mounts and images, and asks Disk Arbitration over and over to mount the new disk in a folder
of its own ("grab"), to unmount it by force first ("steal"), or like grab with 64 requests waiting all the time ("flood", new
here), or like steal with 8 waiting ("swarm", new). Full runs of the first version, "again" being a second run by somebody else:

| | Rounds | Nodes opened | Mounts, content read | Owner |
|---|---|---|---|---|
| Plain, grab | 8 | all four | 203, 203 | no round went through |
| Plain, steal | 3 | all four | 33, 33 | 1 round failed, 1 lost the volume |
| Plain, flood | 3 | all four | 0, 0; in an earlier run 2, 1 | no round went through |
| Protected, grab | 20 | none | 0, 0 | all 20 opened and closed |
| Protected, grab, again | 20 | none | 0, 0 | all 20 opened and closed |
| Protected, steal | 20 | none | 0, 0 | 6 openings failed, 14 lost the volume |
| Protected, steal, again | 20 | none | **3**, 0 (names 3) | not kept |
| Protected, flood | 20 | none | 0, 0 | all 20 opened and closed |
| Protected, flood, again | 20 | none | 0, 0 | not kept |

Later runs, in which the attacker reads every file after a mount, compares it with a copy, and counts every byte that is not zero:

| | Rounds | Nodes opened | Mounts, bytes of content | Owner |
|---|---|---|---|---|
| Protected, steal | 30 | none | 0, 0 | 9 openings failed, 21 lost the volume |
| Protected, steal, last version | 20 | none | 1, 0 (names 1) | 12 openings failed, 8 lost the volume |
| Protected, swarm | 20 | none | 1, 0 (names 1) | 10 openings failed, 10 lost the volume |
| Protected, swarm, last version | 20 | none | 0, 0 | 13 openings failed, 7 lost the volume |

The attacker in the older runs could stop asking when one answer never came. The last version goes on after a second. The part that
reads and counts was tested on ordinary folders only, **not yet on a plain vault**.

On a plain vault "flood" holds itself up, so it proves less than grab there; the content came out through the nodes each time.

After each protected race all files that Windows wrote were intact. Earlier runs with nearly the same code gave the same picture
for grab and steal. In one of them "flood" got one mount in 20 rounds: names of the first folder, no content, and the owner still
opened.

**Holding back, tested by itself.** For one experiment the guard was changed to let other people's first requests through. The
attacker then got 8 mounts in 12 rounds, saw the names of the first folder in 7, and read no content. Openings failed in 10 of
the 12 rounds, and the files were intact afterwards. So the zeros do keep the content back when the guard's order fails.

## What is left open

- **Names in the first folder.** If somebody gets in between the guard's two requests, their mount shows the names, sizes and
  dates in the first folder for a moment, and no content. Seen in 4 of the 90 rounds of steal above, 1 of 40 of swarm, 0 of
  40 of flood (1 of 40 with earlier versions) and 0 of 40 of grab. It needs no crash. Three such mounts were traced, see below.
  Hiding the names until the owner has the volume was tried: the owner then saw an empty folder, as macOS keeps the first folder
  from the mount. That was taken out again.
- **A server that dies during the mount** can leave macOS with a mount that no longer exists. See below.
- **Closing by force and renaming** are possible for a console user, as on macOS 26. Programs lose the folder.
- **Holding up an opening.** With 64 requests waiting all the time an opening took up to 7 s. Forcing the volume off again and
  again made openings fail. After somebody got in between, the volume can be marked as in use and that opening can fail.
- **A guard that does not answer.** Disk Arbitration waits about 10 s for a stopped guard and then goes ahead. The unmount then
  worked, the mount elsewhere failed, as the boot region is hidden. Another account cannot stop the guard; root and the owner can.
- **Logging out** ends server and guard. Not tested as such; the nearest test is the crash without guard above.
- **Vaults smaller than about 17 MiB** cannot push old blocks out of the cache, so `on` would fail. Follows from the measurement, not tried.
- It rests on undocumented behaviour: the order of requests in Disk Arbitration (only the owner's comfort depends on it), and the
  size of the image cache (`on` compares and fails if it is wrong). A new macOS has to be tested again.
- **A service of macOS that reads a file right after the mount**, in the fraction of a second before the files are shown, could keep
  zeros in the cache of the volume, which the comparison does not see. Never seen: files were intact after every race. The product
  should test it with folders and files that such services use.
- Speed was not measured. The NFS mount now has no read-ahead and no attribute cache.

An administrator can become root and read everything, as before.

## After the server was killed

"Hot" is after the owner had written and read back 8 files of 200 bytes to 3 MiB and
read the disk itself, every second time while still doing so.

| | Kills | Of these hot | Mounts | Names | Content |
|---|---|---|---|---|---|
| Guard alive, first version | 20 | 0 | 0 | 0 | 0 |
| Guard alive, first version, again | 20 | 0 | **2** | 2 | 0 |
| Guard alive, later runs | 75 | 46 | 0 | 0 | 0 |
| Guard alive, last version | 24 | 16 | 0 | 0 | 0 |
| Guard killed too, first version | 10 | 0 | 0 | 0 | 0 |
| Guard killed too, first version, again | 10 | 0 | **1** | 1 | 0 |
| Guard killed too, later runs | 35 | 10 | 1 | 1 | 0 |
| Guard killed too, last version | 12 | 8 | 0 | 0 | 0 |

Left out are kills after macOS had stopped mounting in the folder, as nobody can get in then; a few of the 75 may still be such.
In 30 of the 46 hot ones the attacker asked little, as its requests hung, and in the 10 with the guard killed this is not known.
Still earlier versions of the guard gave 3 mounts in 120 kills, later 0 in 120, and 1 in 20 with the guard killed; names only. Thirty more kills with the guard alive, in which the attacker forced the volume off before the kill,
gave no mount either.

**Seen:**

- Three mounts were traced by the clock: one each in a steal, a swarm and a kill race. In all three the server was alive, the files
  were still withheld, and the guard had just let one request through (54, 92 and 100 ms before). It was the attacker's, not its own.
  The one in the kill race came **before** that round's kill. So these are the same hole as in the races above.
- All mounts showed names of the first folder and only zeros in the files. No node was ever opened by the attacker.
- With the vault open and hot, the device gave zeros for the boot region in 400 of 400 reads during writes, and right after server
  and guard were killed, while it still gave the owner the content of `hello.txt` from the cache.
- So content does stay in the cache after a kill. It was not reachable: the nodes belong to the owner, and a mount finds no volume.

**Inferred, not seen:**

- That the three mounts of the other person's run had the same cause. Their times were not logged.
- That content cannot come out by a mount after a kill. The server shows files only after the device was seen to give zeros for the
  boot region, and a dead server cannot give it again. 32 hot kills with a busy attacker and 18 without a guard fit that. No
  attacker's mount after a kill was traced, so there was none to test it on.

**A new problem: macOS can keep a mount that is gone.** Three times in these runs, after a kill, no volume could be mounted in that
folder any more (`NSCocoaErrorDomain 516`, the file exists), or macOS reported success and the mount table had nothing. Another image
that got the same disk number did not mount either. A new folder and another number worked. In one case the log shows the kill 75 ms
after the guard let the owner's mount through. The kills also left some 200 helper processes of macOS behind, and at the end new
images were not attached within 25 s. A restart should clear it, which was not tried. How likely one kill is to do this is not
known; it was three times in some 200, with an attacker at work all the time.

In L17 the attacker's mounts succeeded 18 times after a kill, without content. The guard ended with its server there, so nobody
refused. That fits, but was not repeated with that code. Now the guard outlives the server, refuses, unmounts the server's folder
and detaches the disk. The last version also stops waiting for its own mount when the server is gone; before, it could wait 30 s.

On the plain vault a mount after a kill gave content once in 4 rounds, in one of three runs. Through the nodes and the folder
content came out in each run.

## Runs

`privacy.sh target/release/shared-vault <attacks|races> <plain|protected>`. All four had the expected result with the first version,
and `races protected` again in the run by somebody else. Since then the guard writes a log with times and stops waiting for a dead
server, and the races have new attacks. With that code only parts of `races protected` ran (the rows "last version").
