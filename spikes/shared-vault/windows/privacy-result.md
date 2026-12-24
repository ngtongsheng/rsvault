Verdict: closed

An exFAT volume can be closed to every account but its owner, SYSTEM and Administrators, but not by an access list alone.
The volume also has to be marked as portable before it starts, and rsvault has to hold back the filesystem's first sector
until that is done. Tested with `privacy.ps1` in Windows Sandbox, Windows 11 Enterprise build 26100.10251, with a virtual
disk. **A real iSCSI disk was not tested here.**

## Attacks

The attacker is a second standard account that holds the usual right to skip traverse checks. "List only" is the first
candidate: an access list on the volume device, set through a handle. "With" is the method below. Error 5 is access denied.

| Attack | Without | List only | With |
|---|---|---|---|
| Mount folder | reads, writes | reads, writes | error 5 |
| Drive letter | reads, writes | reads, writes | error 5 |
| `\\?\Volume{GUID}\` | reads, writes | reads, writes | error 5 |
| `\\?\GLOBALROOT\Device\HarddiskVolumeN\` | reads, writes | reads, writes | error 5 |
| `\\?\HarddiskNPartition1\` | reads, writes | reads, writes | error 5 |
| Device interface path (`\\?\STORAGE#Volume#...\`) | reads, writes | reads, writes | error 5 |
| Directory listing | sees names | sees names | error 5 |
| Change notifications | sees names | sees names | error 5 |
| Raw volume, read or write | error 5 (1) | error 5 | error 5 |
| Raw volume, open without data access | opens | error 5 | error 5 |
| `\\.\PhysicalDriveN`, read or write | error 5 (1) | error 5 | error 5 |
| `\\.\PhysicalDriveN`, open without data access | opens | opens | opens (2) |
| Open by file ID | error 1 (3) | error 1, 5 | error 5 |
| Older file handle: read | reads | reads | error 1006 |
| Older folder handle: listing, notifications | sees names | sees names | error 1006 |
| Older folder handle: open a file under it | reads | reads | error 433 |
| Older folder handle: open by file ID | error 1 (3) | error 1 | error 433 |
| Older volume handle: open a file under it | error 3 (4) | error 3 | error 433 |

Never seen succeeding, so the "with" row proves nothing by itself:

1. Windows gives standard accounts no read or write access to these devices by default.
2. Gives no data: reading and writing are refused. The disk's existence and size stay visible.
3. exFAT does not support opening by ID; it fails for everyone.
4. A handle on the volume device is not a folder, so nothing can be opened relative to it.

**Attach race.** The attacker tried every volume number the disk could get, in a loop, while it came online. Counts are for
the script as it is now, over four runs: three full ones and one with held-sector rounds only.

| | Rounds | File opened | Handles that still reach the file | Attach failed |
|---|---|---|---|---|
| Plain attach, then the method | 15 | 15, for 0.11 to 0.19 s | none | 0 |
| First sector held back until the volume is closed | 150 | 0 | none | 0 |

The attacker found the volume in all 165 rounds. Every attach worked at the first restart. With the sector held back it
took about 0.2 s, at worst 16 s.

**The first version of the method sometimes could not attach.** It took the disk offline and online with `diskpart`.
In 50 held-sector rounds, 3 failed after all five restarts: 1 of 5 in an independent rerun, 2 of 25 in a traced run,
0 of 20 in two other runs. One plain round failed too, before there were retries. It failed closed: the filesystem was never
shown. In both traced failures the attacker read nothing, but in one of them (and in 6 traced rounds that attached) it was
looking at the wrong volume numbers. The failed round of the rerun did not print what the attacker got.

- **Cause.** `diskpart` works through the Virtual Disk Service. When the disk goes offline, that service sometimes deletes the
  volume's device key, and `DeviceCharacteristics` with it. Windows then makes a new key with the same name, without the
  value, and the volume starts as an ordinary one. The value was written only once, so every retry failed as well.
- **Evidence.** Without any attacker the key disappeared within milliseconds of the offline step in 7 of 40 and 9 of 40
  restarts, and each of those volumes came back ordinary. The other 64 kept key and value and came back portable. Windows
  logs each deletion (Kernel-PnP event 420), mostly under the process ID of `vds.exe`.
- **Not the cause.** The attacker, handles that stay open, a different key name, or removing `HotplugSecurityDescriptor` too
  early.
- **Fix.** Set the disk offline and online with `IOCTL_DISK_SET_DISK_ATTRIBUTES`, and write the value again before every
  restart. The key then stayed in 120 of 120 restarts, 60 of them with the Virtual Disk Service running.

**Owner.** A standard account. Through the drive letter and the mount folder it reads, writes, renames, deletes, makes
folders and lists. Label, free space, drive type (fixed) and the shell's drive name and item list are right. This was
checked through the shell's COM objects, not by clicking in Explorer.

## Why a list alone fails

Windows checks a device's access list when the device itself is opened. For a path on the volume it does so only if the
device carries the flag `FILE_DEVICE_SECURE_OPEN`, which ordinary volumes do not. The claim that disk devices always get a
traverse check did not hold for path opens on exFAT.

The volume manager (`volmgr.sys`) sets that flag in one case we can use: a volume marked removable or portable, when the
registry value `HotplugSecurityDescriptor` exists. It then also gives the volume the list in that value. It reads both when
the volume starts, so the volume is never there without them. This comes from reading the disassembled driver, and the
runs agree with it.

**Trap for tests with virtual disks.** The filter `FsDepends` puts the VHD file's own access list on the volume at every
mount, and sets the same flag. Left alone it makes the first candidate look as if it worked. The script keeps it off the
volume; an iSCSI disk should never meet it.

## Method

1. Serve the partition's first sector as zeros. Not sector 0: the volume must exist, without a filesystem.
2. Attach the disk. A volume without files appears.
3. While the volume is present, as SYSTEM, set `DeviceCharacteristics` (DWORD) to `0x40000` in
   `HKLM\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume\<this volume>`.
   Do not create that key by hand while the disk is offline: the volume then did not appear at all.
4. Take the disk offline with `IOCTL_DISK_SET_DISK_ATTRIBUTES`, not with `diskpart`. Every older handle dies here.
5. Set `HotplugSecurityDescriptor` (binary, self-relative) in `HKLM\SYSTEM\CurrentControlSet\Control\Storage` to
   `O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;<owner SID>)`.
6. Bring the disk online the same way, then put the registry value back as it was.
7. Read the volume device's access list back. If it is not the one from step 5, repeat from step 3, and detach after a few
   tries. Nothing is exposed until here.
8. Serve the real first sector, then force a dismount (`fsutil volume dismount`). Windows finds the filesystem on the next
   open, and the list stays.

In the service, `held_sector.rs` has to hold another sector than it does now, and the registry steps work with `reg.exe`
(step 3 was run as SYSTEM). Offline, online and reading the list back (steps 4, 6 and 7) are Win32 calls. As rsvault forbids
`unsafe`, they need PowerShell with `Add-Type`, as in the script, or a crate with a safe wrapper; none was chosen or tried.
WMI may be able to do offline and online, but `Set-Disk` did not find the virtual disk in the sandbox, so that is open.

## Does it last?

- A forced dismount and remount: stays closed.
- Disk offline and online without step 5: **open again**. Only an administrator can do that.
- Detach and attach: **open again**, and the volume gets a new registry key. Every attach needs all steps. The service must
  hold the sector back at every new iSCSI login, including a reconnect after sleep.

## What is left open

- **iSCSI.** Not tested: the method on a real iSCSI disk, reconnects, and whether the disk may be taken offline and online
  while the session stays up. L18's elevated run has to repeat the table and the race.
- **Undocumented parts.** The registry value and the portable mark are not a documented contract. A Windows update can
  change them, which is why step 7 has to fail closed.
- **Shared registry value.** While it is set, any removable or portable volume that starts gets the vault's list. The value
  may already be in use by a policy, so save and restore it, also after a crash.
- **Other programs that manage disks.** Anything that uses the Virtual Disk Service on the vault's disk during an attach
  could still delete the key. The check in step 7 catches that, and the retry writes the value again.
- **Portable mark.** Policies for removable storage may start to apply to the vault. Not tested.
- **Services that read as SYSTEM.** exFAT has no access list per file, so a search index or a backup of the volume may show
  its content to others. Not tested.
- **Denial of service.** The attacker could not make an attach fail in 150 rounds, only slow one down to 16 s. That is no
  proof that it cannot be done.
- Other accounts still see that the disk exists and how large it is.

UDF and NTFS with our own reader on the Mac were not assessed, as this method works.
