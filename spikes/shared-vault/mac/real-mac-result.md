Protected mount: Disk Arbitration mounts into the closed folder, and the server shows no file's content until it is there and nowhere else

On macOS 27.2.1 (26B131), Apple M1, no other standard account read or changed a file of a vault that is on, in any attack or
race here. In every round of "grab" the owner's opening worked. What stays open is at the end. The main points: closing by force,
renaming, names in the first folder (up to 3 in 20 openings under attack), and a server that dies during a mount, after which
macOS may not mount in that folder again until the Mac is restarted.

**State of the evidence.** Below, "first version" is the code before the guard's log and the newer attacks, "last version" the one
here. "Last version, full run" is one run of each command on 2026-12-26, after a restart of the Mac.

- **Measured on the last version, full run:** `attacks protected`, `races protected` and `races plain`. No result was unexpected, and
  no content was read from a protected vault. Names of the first folder came out in 1 of 20 rounds of swarm.
- `races protected` still ended with exit code 137. **That came from the script, not from the vault or an attack:** its own time limit
  went off by mistake while the script was ending, after "0 results were not as expected". The other two had the same fault and
  exit code 0 by luck. It is fixed in `privacy.sh`: the old lines failed so in 39 of 300 tries by themselves, the new ones in 0 of 300.
- **Run again with the fixed script, same day, same boot:** `races protected` ended with exit code 0 and 0 unexpected results. No
  content was read. The attacker got one mount that listed names, in 1 of 20 rounds of steal (6 names, 4 files read, all zeros);
  this one was not traced. None in swarm, flood, grab or the 30 further kills.
- `attacks plain` then ran on the last version too: exit code 0, 0 unexpected, content read in the ways expected.
- **Inferred:** that no content can come out by a mount after a kill. No attacker was seen to get a mount after a kill, see the end.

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

Last version, full run:

| | Rounds | Nodes opened | Mounts, bytes of content | Owner |
|---|---|---|---|---|
| Plain, grab | 8 | all four | 247, 40,490,216 | no round went through |
| Plain, steal | 3 | all four | 43, 7,048,904 | 1 round failed |
| Plain, flood | 3 | all four | 0, 0 | no round went through |
| Protected, grab | 20 | none | 0, 0 | all 20 opened and closed |
| Protected, steal | 20 | none | 0, 0 | 1 opening failed, 19 lost the volume |
| Protected, swarm | 20 | none | **1**, 0 (names 1) | 2 openings failed, 17 lost the volume |
| Protected, flood | 20 | none | 0, 0 | all 20 opened and closed |

The attacker in the older runs could stop asking when one answer never came. The last version goes on after a second. The part that
reads and counts is now seen to work on a plain vault: each of the 292 mounts there, two in the kill race included, gave 163,928
bytes that it knew. The one mount of the protected vault gave 6 names and 4 files, read to the end without an error, all zeros.

On a plain vault "flood" holds itself up, so it proves less than grab there; the content came out through the nodes each time.

After each protected race all files that Windows wrote were intact. Earlier runs with nearly the same code gave the same picture
for grab and steal. In one of them "flood" got one mount in 20 rounds: names of the first folder, no content, and the owner still
opened.

**Holding back, tested by itself.** For one experiment the guard was changed to let other people's first requests through. The
attacker then got 8 mounts in 12 rounds, saw the names of the first folder in 7, and read no content. Openings failed in 10 of
the 12 rounds, and the files were intact afterwards. So the zeros do keep the content back when the guard's order fails.

## What is left open

- **Names in the first folder.** If somebody gets in between the guard's two requests, their mount shows the names, sizes and
  dates in the first folder for a moment, and no content. Seen in 5 of 130 rounds of steal, rerun included, 2 of 80 of swarm, 0 of
  80 of flood (1 of 40 with earlier versions) and 0 of 80 of grab. It needs no crash. Four such mounts were traced, see below.
  Hiding the names until the owner has the volume was tried: the owner then saw an empty folder, as macOS keeps the first folder
  from the mount. That was taken out again.
- **A server that dies during the mount** can leave macOS with a mount that no longer exists. See below.
- **Closing by force and renaming** are possible for a console user, as on macOS 26. Programs lose the folder.
- **Holding up an opening.** With 64 requests waiting all the time an opening took up to 7 s. In the last run of swarm the mount
  of one opening took 21 s; the log shows two openings per race, so others may have taken longer. Forcing the volume off again and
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
- **Other disk images.** While a vault is on, `hdiutil attach` of an unrelated image fails. See "Daily use on this Mac".
- Speed is under "Daily use on this Mac".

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
| Guard alive, last version, full run | 15 | 10 | 0 | 0 | 0 |
| Guard killed too, first version | 10 | 0 | 0 | 0 | 0 |
| Guard killed too, first version, again | 10 | 0 | **1** | 1 | 0 |
| Guard killed too, later runs | 35 | 10 | 1 | 1 | 0 |
| Guard killed too, last version | 12 | 8 | 0 | 0 | 0 |
| Guard killed too, last version, full run | 15 | 10 | 0 | 0 | 0 |

Left out are kills after macOS had stopped mounting in the folder, as nobody can get in then; a few of the 75 may still be such.
In 30 of the 46 hot ones the attacker asked little, as its requests hung, and in the 10 with the guard killed this is not known.
Still earlier versions of the guard gave 3 mounts in 120 kills, later 0 in 120, and 1 in 20 with the guard killed; names only. Thirty more kills with the guard alive, in which the attacker forced the volume off before the kill,
gave no mount either.

**What the 30 kills of the full run show, and what not.** The attacker got a mount in 0 of 30, so no names and no content, and it
opened no node. In 20 of them the owner had used all files before; the other 10 fell into the opening.

- They show that this attacker did not get in after a kill, with or without the guard.
- They do **not** show that a mount after a kill would hold only zeros. There was no such mount to look into.
- The attacker was slowed down: 38 and 47 times in the two sets of 15 it waited a full second for an answer that did not come. In the
  20 rounds of grab that never happened, so most of it was probably after the kills, where it had only some 4 s each time.
- The plain vault gives no comparison here. Its 2 mounts with content in the kill race both came while round 1 was still opening,
  **before** the kill. Content through nodes and folder came out in that race, but the log does not say whether before or after a kill.
- The single crash in `attacks protected` shows nothing either: the disk was already gone when the attacker asked for it.

**Seen:**

- Four mounts were traced by the clock: one in a steal, two in swarms (one of them in the full run) and one in a kill race. In all four
  the server was alive, the files were still withheld, and the guard had just let one request through (45, 54, 92 and 100 ms before). It was the attacker's, not its own.
  The one in the kill race came **before** that round's kill. So these are the same hole as in the races above.
- All mounts showed names of the first folder and only zeros in the files. No node was ever opened by the attacker.
- With the vault open and hot, the device gave zeros for the boot region in 400 of 400 reads during writes, and right after server
  and guard were killed, while it still gave the owner the content of `hello.txt` from the cache.
- So content does stay in the cache after a kill. It was not reachable: the nodes belong to the owner, and a mount finds no volume.

**Inferred, not seen:**

- That the three mounts of the other person's run had the same cause. Their times were not logged.
- That content cannot come out by a mount after a kill. The server shows files only after the device was seen to give zeros for the
  boot region, and a dead server cannot give it again. 32 hot kills with a busy attacker and 18 without a guard fit that, and so do
  the 20 hot ones of the full run, with a slower attacker. No attacker's mount after a kill was traced, so there was none to test it on.

**A new problem: macOS can keep a mount that is gone.** Three times in these runs, after a kill, no volume could be mounted in that
folder any more (`NSCocoaErrorDomain 516`, the file exists), or macOS reported success and the mount table had nothing. Another image
that got the same disk number did not mount either. A new folder and another number worked. In one case the log shows the kill 75 ms
after the guard let the owner's mount through. The kills also left some 200 helper processes of macOS behind, and at the end new
images were not attached within 25 s. After a restart images attached again and all three commands ran through. Whether a restart also
frees a folder that was blocked was not tried, as each run uses a new one. In the full run it did not happen: after 9 of the 10
kills during an opening the next opening in the same folder worked, and after the tenth there was none. How likely one kill is to
do this is not known; it was three times in some 200 before the restart, with an attacker at work all the time.

In L17 the attacker's mounts succeeded 18 times after a kill, without content. The guard ended with its server there, so nobody
refused. That fits, but was not repeated with that code. Now the guard outlives the server, refuses, unmounts the server's folder
and detaches the disk. The last version also stops waiting for its own mount when the server is gone; before, it could wait 30 s.

In earlier runs of the kill race on the plain vault a mount gave content once in 4 rounds, in one of three runs, and nodes and folder
in each run. Whether that was before or after the kill was not checked.

## Runs

`privacy.sh target/release/shared-vault <attacks|races> <plain|protected>`.

| | First version | Last version, full run |
|---|---|---|
| `attacks plain` | as expected | 0 unexpected, exit code 0 |
| `attacks protected` | as expected | 0 unexpected, exit code 0 |
| `races plain` | as expected | 0 unexpected, exit code 0 |
| `races protected` | as expected, twice | 0 unexpected, exit code 137 from the script's time limit (see the top); run again with the script fixed: 0 unexpected, exit code 0 |

Between the two the guard got a log with times and stops waiting for a dead server, and the races got new attacks. The other rows
"last version" above are from parts of `races protected` before the restart.

## Daily use on this Mac

The spike's checks again, 2026-12-26, macOS 27.2.1, M1, page size 16384, signed-in desktop, time zone offset +08:00. The
hosted numbers are those of `mount-result.md` (Apple silicon, macOS 27.0.1), which ran without the guard.

**Runs of `roundtrip.sh`.** The first failed in the first kill: `off: exit 1`, `umount ... Resource busy`, and the empty
work and socket folders stayed. Cause: the guard now unmounts the server's folder itself, at the same time as `off`. `off`
in `src/mac.rs` now tries again until the mount is gone. After that: one full run, exit code 0, and two runs without the
kill sections (a copy of the script outside the repository, to save kills), both exit code 0. So the fix has run through the
five kills of one full run only. Afterwards `attacks protected` was run again (exit code 0, 0 unexpected), the races were not; the change is in the cleanup after a dead server.

| Check | Hosted machine | This Mac |
|---|---|---|
| Files written by Windows, write, delete, second opening | all as expected | all hashes right, in each run |
| Vault file opaque, wrong password refused | passes | passes |
| `on` | 1.2 to 2.8 s | 1.1 to 1.35 s |
| `off` | 0.4 to 0.7 s, once 11.0 s | 0.15 to 0.3 s |
| Write 24 MiB with `fsync`, nine tries | 25 to 75 MB/s | 75 to 89 MB/s |
| Read 24 MiB after `off` and `on`, nine tries | 98 to 244 MB/s | 423 to 486 MB/s |
| Plain image, write and read | 90 and 516 MB/s | 913 to 1369 and 1909 to 2029 MB/s |
| `off` right after a kill | 8.4 to 8.6 s | 3.1 to 3.3 s; 8.2 s with `--plain` |
| Folder used after a kill, before `off` | hung, or lost a write | no hang: empty, read "no such file", write "permission denied" |
| File synced before the kill, `fsync` and full fsync | there | there, one kill each |
| `on --diskutil` | works | works |

The reads may come from the system's cache of the encrypted vault file.

**Time stamps.**
- A file written here has the clock's time, to the second. A time set with `touch` is read back exactly.
- A file written by Windows (on a PC at +08:00, stored offset +8 h) shows the same time here.
- **Difference:** macOS stores its own times with offset **-8 h**, on a Mac at +08:00: written at 08:37:46 +08:00, stored as
  the day before 16:37:46 -8 h. That is the same moment, so a reader that uses the offset shows it right. A reader that
  ignores it would be 16 hours off. Why -8 is not known. Not tested: that Windows shows these times right (look at a file
  written on the Mac, on the PC), and a Mac at another offset.

**Finder.** No prompt was seen. Nobody watched the screen; this is from the list of windows.
- **`open <folder>` shows no window for the volume's root**, with exit code 0. Also `open -a Finder` and a trailing slash.
  Finder logs `FileIDTreeBeginTransaction ... returned -36`. A subfolder of the vault opens, and so does an ordinary temp
  folder. Unprotected exFAT images mounted by `diskutil` at a temp folder, `nobrowse` or not, did not open either, so this is
  not from the protection. A volume under `/Volumes`, and a folder outside the temp folder, were not tried. The product has
  to find another way to show the root.
- No `.DS_Store` appeared, after opening a subfolder either.
- **Every new file got a `._` file**, with `cp`, `cp -X` and `ditto`, and folders too. The hosted machines had none with
  `cp -X`. Inferred: macOS puts `com.apple.provenance` on what a desktop app's processes write, and exFAT has no place for it
  but `._`. Other attributes are kept the same way.
- Copying with Finder's own engine was **not tested**: asking Finder by AppleScript would have raised a prompt (the system
  answered -1744, consent needed). `cp` and `ditto` were used.

**Idle.** On and left alone for 615 s, display on, no sleep. Then a 1 MiB file not read since the opening had the right
hash and a new file was written, together 0.3 s.

**Spotlight and Time Machine.**
- `mdutil -s` on the open volume: `Error: unknown indexing state`. No `.Spotlight-V100` or `.fseventsd` on it.
- `mdfind` found no file in it by name or content. It found none in an ordinary temp folder either, so this **proves
  nothing**. Whether Spotlight would read a vault opened outside the temp folder is not tested.
- `tmutil isexcluded` says excluded for the folder and its files. It says the same for the vault file in the temp folder
  and "included" for a file in the home folder, so this may be from the location. No backup destination is set up; a backup
  was not tested.

**Other disk images while a vault is on.** `hdiutil attach` of an unrelated image, a new exFAT `.dmg` or a raw one, fails
with `no mountable file systems`, and the guard logs `refused to mount` for it. With the vault off the same command works.
`diskutil image attach` works with the vault on, and so does `--noMount` followed by `diskutil mount`. Inferred: at that
moment the image does not say where it comes from, and the guard refuses such images. It takes nothing away from the
protection, but the user is stopped from opening some images. Opening a `.dmg` in Finder was not tested. Not fixed here: a
change to the guard needs the attacks and races again.

**Not tested:** sleep, the look in Finder, logging out, a disk over 32 MiB, power loss.

Six servers were killed for these checks. Afterwards nothing of the spike was mounted or attached.

