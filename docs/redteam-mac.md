# Red-team review: Mac accounts and prepared shared vaults

What can an ordinary second account, or somebody who prepares or changes a vault file, do to Vault on a Mac and to
shared vaults on Windows? The reviewer did not build the program. Out of reach by design: administrators, and programs
that run as the owner.

Mac results come from attacks that ran: each has a script in `scripts/mac/redteam/`, on Apple silicon, with 32 MiB
vaults, a throwaway `HOME` and a real second account. Exit code 0 means that the attack ran and was held off, 1 that it
got through, 2 that nothing was shown. Windows was reviewed by reading only, as the reviewer had no Windows PC.

## Summary

No attack that ran let the second account read or change files in a vault that was on. One finding is high, by reading
only: a used vault whose first data sector reads as zeros was taken for a new one and formatted. Two are medium: a
replaced vault file lost writes without a word, and an app in a folder that others can change could give the password
away. The rest are ways to disturb the owner. No high or medium finding is open.

| Id | Severity | Finding | Evidence | Status |
|---|---|---|---|---|
| RM-04 | High | A damaged used vault is formatted | by reading | Fixed |
| RM-05 | Medium | Vault file replaced while on: writes are lost, `off` reports success | `12` | Fixed; a crash meanwhile stays open |
| RM-06 | Medium | App swapped after the check: a planted program gets the password | `14` | Fixed |
| RM-03 | Low | Force takes a vault off | `06`, `16` | Open, the owner is told |
| RM-07 | Low | Another account can write lines into the mount list that Vault trusts | `17`, `20` | Fixed |
| RM-08 | Low | Another account's mount guard keeps vaults off | `16` | Partly fixed; others can still refuse |
| RM-09 | Low | A named pipe in place of a vault file hangs `status` and `on` | `11` | Fixed |
| RM-10 | Low | An account that can only read a vault file can keep it off | `10` | Fixed |
| RM-01 | Low | Vault files can be read by all (mode 0644) | seen | Fixed |
| RM-02 | Low | Windows: settings of the whole PC change while a vault opens | by reading | Fixed; a short moment stays open |
| RM-11 | Low | Windows: `NoAutoMount` stays set after a crash | by reading | Fixed |

What stays open is in [debt.md](debt.md) with its reason. The findings below describe the state before the fixes.

## Findings

### RM-04 · High · A damaged used vault is formatted

- **Attack.** `is_blank(0)` in `src/vault/mod.rs` is true when the first data sector decrypts to zeros, and also when it
  is zero in the file. The second is meant for a new sparse file, but a used vault looks the same once that one sector is
  zero: after a bad copy, a sync that stopped halfway, a disk error, or a change by somebody who can write the file.
- **What follows from the code.** On a Mac, `on` chooses `Work::Format`. The check before the commit looks only at the
  *new* volume (empty, right label), so the new file tables and first folder are written over the old ones and `on`
  reports success. Windows asks the same question in `server.rs` and then formats too.
- **Evidence.** By reading only. The run was not permitted in the review's environment, so there is no script yet.
- **Why high.** Damage to 512 bytes, which a partition table rebuild would repair, becomes the loss of all file names
  and places, and nobody is asked.
- **Fixed.** "New" is now encrypted zeros in the first data sector, which `create` always writes and damage cannot make;
  zeros in the file count only when the whole data area is zero. All else without a partition table is refused before
  the system sees the disk, for NTFS vaults too, and the file stays as it is (`docs/format.md`, "New, used or damaged").
  Tests `rm_04_*` in `src/vault/new_vault.rs`, on a disk in memory, and in `src/windows/mount.rs`. Not run on a real mount.

### RM-05 · Medium · Vault file replaced while on

- **Attack.** The vault file is in a folder that the other account can write. While the vault is on, that account puts
  an older copy in its place.
- **Evidence.** `12-shared-swap.sh`: the server goes on writing to the file that is no longer in the folder. `off`
  answers `ok`, and the next `on` shows the old state. The new files are gone.
- **Limits.** Not possible in `~/vvault`, nor for a file directly in a folder with the sticky bit. A sync program that
  replaces the file would do the same by accident.
- **How to fix.** At `off`, and now and then while on, compare device and inode of the path with the open file. If they
  differ, say so and keep the open file under another name. Warn at `create` and `add` about a folder others can write.
- **Fixed.** When the vault closes and the path leads to another file or none, the open one is saved in `~/vvault` under a
  new name, and `off` fails with that name; if nobody waits, the next `on` says it. Tests `rm_05_*` in
  `src/mac/served_file.rs`, `the_owner_is_told_*` in `tests/mac_mount.rs` and `12`. There is no warning at `create` and
  `add`: nothing is lost any more, and every USB stick would give one. On Windows the open file cannot be replaced.

### RM-06 · Medium · App swapped after the check

- **Attack.** The app belongs to the owner and is closed, but the folder that holds it can be written by others.
  `helper.rs` checks the program and its folder, not the folders above. The other account swaps the whole app between the
  start of the command and the start of the server.
- **Evidence.** `14-swapped-app.sh`: within 42 tries a planted `vvault serve` ran as the owner and got the request and
  the password. Such an account can also replace the app before it is started, so the gap adds little; the check promises
  more than it holds.
- **How to fix.** Walk the folders above, as `private_folder::check` does for a mount folder, and refuse with the same
  words before the password is asked for.
- **Fixed.** Every folder above the app is checked before the password is read; the window has asked for it by
  then, but passes it to no program. Administrators may write there. Tests
  `rm_06_*` in `src/mac/helper.rs` and `14`.

### RM-03 · Low · Force takes a vault off

- **Attack.** `diskutil unmount force` or `hdiutil detach -force` from the other account.
- **Evidence.** `06-forced-unmount.sh`, `16-foreign-guard.sh`: the volume goes away. The other account gets no mount and
  no read from it, files that were synced are there at the next `on`, and a late write does not land on the Mac's own
  disk. In `07` it once made the first `on` of a new vault fail. What a program had not saved yet can be lost.
- **How to fix.** macOS allows this for every disk, and the guard is not asked. Document it, and tell the owner that the
  vault was taken off.
- **Open.** The owner is told at the next `off` or `on` that something else took the volume away.

### RM-07 · Low · Lines of others in the mount list

- **Attack.** Vault reads the text that `mount` prints. The other account mounts an image of its own at a folder whose
  name holds ` on <folder> (` or line breaks, and so writes a line of its choice.
- **Evidence.** `17-mount-names.sh`: `off` takes 20 s in place of 0. `20-forged-mount-line.sh`: the check that refuses a
  mount folder on a disk that ignores owners is passed, and the vault turns on there. The other account was still
  refused on the test disk, as macOS gave its folders to the owner who had mounted it. A disk that gives them to
  everybody was not at hand; there the volume would be open.
- **Also, by reading.** `clean_up` waits for the same text, so a lasting line for a leftover folder makes it fail.
- **How to fix.** Ask with `getmntinfo` or `statfs`, which give fields, not text.
- **Fixed.** The guard program prints the mount table as fields, each ended by a NUL. Tests `rm_07_*` in
  `src/mac/mount_listing.rs`, `17` and `20`.

### RM-08 · Low · Another account's mount guard

- **Attack.** `vvault-mount-guard` finds its disk by the end of the image path. Run by the other account with
  `disk.img`, it takes every vault of the Mac for its own.
- **Evidence.** `16-foreign-guard.sh`: it refuses the owner's mount, so `on` fails for as long as it runs. Any program
  can refuse mounts in this way through Disk Arbitration; Vault's own helper only makes it easy.
- **How to fix.** The refusal cannot be prevented. Let the error name who refused, and have the guard take only a full
  path in a folder of its own account.
- **Partly fixed.** The guard takes only a full path in a folder of its own account, so `disk.img` no longer stands for
  every vault. Tried once more after the fix: an account that copies the name of the run folder, which the mount table
  shows, into a folder of its own still gets the guard to take that vault off. That is no more than RM-03 allows. Test `rm_08_*` in
  `src/mac/mount_guard.rs` and `16`. An account that writes a program of its own can still refuse. No public
  call of macOS names it, so the error only says that somebody may.

### RM-09 · Low · A named pipe in place of a vault file

- **Evidence.** `11-shared-pipe.sh`: in a folder that others can write, `status` and `on` wait without end.
- **How to fix.** Open with `O_NONBLOCK` and refuse anything that is not a regular file, before reading.
- **Fixed** that way, for `status`, `on`, `add` and `delete`. Tests `rm_09_*` in `src/vault/vault_file.rs` and `11`.

### RM-10 · Low · A lock by a reader

- **Evidence.** `10-shared-lock.sh`: a shared `flock` by an account that may only read the file makes `on` fail with
  "already on under another name". The lock works between programs that ask for it; it does not stop writes by others.
- **How to fix.** RM-01 removes it for most files. The message should not claim to know the reason.
- **Fixed.** By RM-01 for files made from now on; the message says what may be the reason. Test `10`. A file of an older
  version keeps its mode; in `~/vvault` nobody else gets to it.

### RM-01 · Low · Vault files can be read by all

New vault files have mode 0644. In `~/vvault` (0700) nobody gets to them. Elsewhere others can copy the encrypted file,
which the password still protects, and use RM-10. **Fix:** create them with 0600.
**Fixed** that way, on a Mac. On Windows a new file gets the access list of its folder. Test `rm_01_*` in
`src/vault/vault_file.rs`.

### RM-02 · Low · Windows: settings of the whole PC (by reading)

While a vault's volume restarts, `HotplugSecurityDescriptor` and `HotplugSecureOpen` hold the vault's list. Another
portable disk plugged in at that moment gets that list: its user is shut out until it is plugged in again, and the
vault's owner may open it. If the service ends in between, this lasts until the service starts again. `put_back` stops at
the first value it cannot write, which leaves the others changed and every vault off. **Fix:** put back each value on
its own, the two for the whole PC first, and set the service to restart after a crash.
**Fixed** that way. Tests `rm_02_*` in `src/windows/saved_settings.rs` and `RT-16-shared-crash`, where the service now has to
come back by itself. The moment in which another disk gets the list cannot be avoided.

### RM-11 · Low · Windows: `NoAutoMount` after a crash (by reading)

`automount.rs` puts the setting back only in `Drop`. After a crash the PC gives new disks no drive letter, and the next
run takes that for the earlier setting. **Fix:** keep it in the saved file of RM-02.
**Fixed.** In a file of its own, by the same code. Test `rm_11_*` in `src/windows/automount.rs`.

## What held on a Mac

- **Reading a vault that is on** (`01`): files, device nodes, image, run folder and socket were refused. The same reads
  worked on an open folder and an ordinary image. The volume's name and folder can be seen by all in the mount list.
- **Unmount and mount without force** (`02`): refused; an ordinary image was unmounted.
- **While a vault opens** (`07`): the other account asked for mounts and forced unmounts and opened the device nodes in
  a tight loop, over openings of used and of new vaults. No node, name or content was reached; an ordinary image was.
- **Erase** (`08`): an ordinary image was erased, the vault kept its files.
- **Crash** (`03`): after a kill of the server the disk was gone in about 5 s and the vault turned on again.
- **Mount folders** (`04`, `09`): folders that others can write or replace are refused, also when they appear only
  after `create`.
- **Vault file swapped before and while it opens** (`12`): a link to a private file and garbage were refused, and
  the private file stayed as it was. In a loop of swaps, `on` opened the right vault or refused.
- **Planted helper and app** (`13`): a folder or guard that others can write, an access list, a link, a missing guard
  and an app of the other account were refused; a guard planted next to a link to the app was not used.
- **Two accounts at once** (`15`): both turned vaults of the same name on and off, with no failure on either side.
- **Hostile disks** (`18`): 23 disks with wrong partition tables, sizes and offsets, chains that loop or leave the disk,
  and odd labels and names. Each opened or was refused in under 30 s, a refused file stayed the same, nothing was left.
  macOS shows `..` and `/` in names with other characters.
- **Input of the server and the guard** (`19`): broken, short and endless requests are refused. A password size of some
  EiB ends the server; only the owner's own programs can send it. The guard showed no memory error.
- **Names in `ps`**: only `vvault serve`, and the guard with the path of the image. Request and password go through a pipe.
- **Prepared headers** (`05`, `tests/redteam_shared.rs`): unknown codes, large key costs and wrong sizes are refused. One
  damaged header opens from the backup, with a warning.

## Windows, by reading: is there a way in?

None was found.

- **Between the arrival of the volume and the check.** The volume's first sector reads as a marker until the list was
  checked. Other sectors are not hidden, but only an administrator can read a fixed disk's volume raw, and the mark that
  makes it portable is removed before each connection. Taking the disk offline ends handles that were opened before.
- **A new connection.** Each login hides the volume again before the first request of it is answered, with a new marker,
  and an old marker does not show it.
- **A second portable disk.** See RM-02: it disturbs that disk and opens nothing in the vault.
- **The saved settings.** The file is in a folder for SYSTEM and administrators, and is written in one step.
- **A crash at each step.** The service itself serves the disk, so the disk ends with it. What stays is settings
  (RM-02, RM-11).
- **Looked at.** `volume_key` listed the registry keys once, before it waited; a key that came later was never seen, and
  the vault stayed off after 30 s. It now lists them each time.

These rest on how Windows is said to treat such volumes, and need a run on a PC to be more than reading.

## Not tried

- The Mac going to sleep while a vault is on: it would have stopped the review's own session.
- A used vault that looks new (RM-04): see there.
- An external disk that gives its folders to everybody (RM-07): needs hardware.
- Bugs in the exFAT driver and `fsck_exfat` of macOS, beyond the 23 disks.

## Run it again

`bash scripts/build-mac.sh`, then `sudo /bin/bash scripts/mac/attack-account.sh` in a terminal of its own, then any
script in `scripts/mac/redteam/`. `03` kills the server of its own vault once. All end with 0; `06` shows only that force
gives the other account nothing.
