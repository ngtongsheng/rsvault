# Spike: shared vault

Throwaway code, not part of rsvault and never released. It exists to find out whether one vault file can be opened on both
Windows and macOS without a third-party kernel extension, and whether other accounts can be kept out of it while it is
open. The verdict goes to `docs/decisions.md`; the Mac version, if there is one, starts from this folder and then removes
it.

**Tool.** `src/` is its own crate that builds the vault core from the main crate's `src/vault` and `src/block.rs`,
unchanged, on Windows and macOS. From this folder, `cargo run --release -- import <image> <vault>` puts a raw disk image
into a new sparse vault, `export <vault> <image>` writes the disk back out, and `info <vault>` prints the sector count, the
first MBR partition and its filesystem name. Each takes the password as the first line of stdin. Import skips all-zero
sectors, and the spike reads a sector the vault file holds as zeros back as zeros (`SparseDisk` in `src/image.rs`). The
released rsvault does not, so it cannot read a vault imported that way. `import --dense` seals every sector, as rsvault
does; the result opens with the plain vault code.

**Mac mount.** On macOS, `on <vault> <folder>` opens a dense vault as a folder and serves it until `off <folder>`.
`mac/roundtrip.sh` tests it, `mac/mount-result.md` has the result.

**Mac privacy.** `on` keeps other accounts out: the folder has to be in a folder of mode 0700, and `mac/mount-guard.c`, which
`build.rs` compiles with `clang`, has Disk Arbitration mount the disk there and refuses everybody else. The server shows zeros in
place of the files until the volume is seen in that folder and nowhere else. This is for macOS 27. `on --plain` and
`on --diskutil` leave it out, to show what it is for. `mac/privacy.sh` (now for the product, in `scripts/mac/`) attacks an open vault from a second account, which
`mac/attack-account.sh` makes and `mac/attack-job.sh` hands jobs to. `mac/real-mac-result.md` has the result on macOS 27,
`mac/privacy-result.md` the one of the earlier way, on macOS 26.

**Windows disk.** `pwsh -File windows/make-exfat.ps1` starts Windows Sandbox (none may be running), has Windows partition,
format and fill a 32 MiB disk there, and prints the temp folder that holds `windows-made.img` and the SHA-256 list
`windows-made.sha256`. It needs no elevation on the host. Most of `pattern.bin` is zeros so that the packed vault stays
small.

**Fixture.** `fixtures/windows-made.rsv.gz` is that image imported with the dummy password `spike-dummy-password`, packed
with `gzip -9 -n`; unpack it with `gzip -dk`. `fixtures/windows-made.sha256` lists the files inside, with paths from the
volume root.

**Checks.** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and for the Mac side from
Windows `cargo check --target aarch64-apple-darwin`.

## What the Mac version has to do

The verdict is yes (`docs/decisions.md`, 2026-12-26). This is what the product takes over from here.

**Where the files go**

| Spike | Product |
|---|---|
| `src/mac.rs` | `src/mac/`, split: server process, opening, closing and clean-up, work folder |
| `src/mac/disk_fs.rs`, `src/disk_file.rs` | `src/mac/`, without `open_to_all` |
| `src/guarded_disk.rs`, `src/exfat_metadata.rs` | `src/mac/`, with their tests |
| `src/mount_listing.rs` | `src/mac/`, with its tests; `disk_of_image` goes, see "Closing" |
| `src/mac/mount_guard.rs`, `mac/mount-guard.c`, `build.rs` | `src/mac/`, main `build.rs`; helper found next to the program |
| `mac/privacy.sh`, `mac/attack-job.sh`, `mac/attack-account.sh` | `scripts/mac/`; no plain way of opening in a release |
| `mac/roundtrip.sh` | its checks become `tests/mac_mount.rs` |
| `src/main.rs`, `src/image.rs` (`SparseDisk`, import, export) | not taken over |

**Opening, in this order**

1. Refuse macOS below 27. The parent of the mount folder must be the owner's with mode 0700: on exFAT every account
   counts as the owner, so only the way to it can be closed. `only_ours` looks at the mode, not at access lists; the
   product has to refuse a parent whose list lets others in.
2. Set the mount folder itself to 0500. When the volume is taken away, programs get an error and leave no plain files on
   the Mac's disk.
3. Make the work folder (0700) and mount the NFS side, `sync,actimeo=0,readahead=0`. This comes before the password and
   keys are in memory, as a watcher that forks would copy them.
4. Read the password, unlock, look at the disk. Not exFAT, or not one partition: an error, never a format.
5. Start the guard and wait for `ready`. It has to be asked before the disk exists, or somebody mounts first.
6. Hold the files back (`withhold_files`). Zeros, not errors: macOS reads 1 MiB at a time and an error fails the attach.
7. `diskutil image attach --noMount`, which gives nodes of mode 0600; `hdiutil` gives 0640 to a group everybody is in.
   Check owner and mode of all four nodes.
8. Marked as in use after a crash: `fsck_exfat` by the owner, with the files shown to our own nodes and the guard
   refusing mounts, and only then hold the files back (instead of step 6). Otherwise Disk Arbitration repairs it while
   folders read as zeros.
9. The guard mounts it with two requests in a row, then looks that it is at the folder, by the owner, and nowhere else.
10. Hide the boot regions (`close`) and wait until the device shows that: a second mount then finds no filesystem.
11. Show the files, read 32 MiB to push old blocks out of the cache and compare. Zeros left there would damage data
    later.
12. Check that the guard lives and the volume is still at its folder. Only now say that the vault is on.

**Closing.** Unmount the folder with `umount`, detach the disk, have the server unmount itself, flush, drop the keys.
The product remembers the disk's name in the work folder: `hdiutil info`, which the spike's `off` still asks, can hang
on a dead server. After a dead server: NFS mount first, by force, then the disk, then the folders, and try again while
the guard does the same.

**What must fail closed.** Any of these takes everything down again and says why:
- the parent folder or a node is open to others, or the system is too old;
- the guard is missing, not ours, not `ready`, silent, or ends. While a vault is on, its end makes every read an error;
- the volume is mounted elsewhere, not at the folder, or by somebody else, or the mount table cannot be read;
- the boot regions or zeros in place of files are still in the cache after 20 s;
- the volume leaves its folder later: every read is an error, and writes end after the short time an unmount needs.

The spike does not manage this for one case: if the output of `diskutil image attach` is not understood,
`open_protected` returns before its clean-up and the disk stays attached. The clean-up has to cover every step from the
attach on.

**What the product has to add**
- **The writing attacker.** `write_later` in `disk_fs.rs` keeps a write for up to 5 s until the owner has the volume.
  Such a write could come from somebody's mount in between. When the guard finds the volume elsewhere, the server has to
  fail all waiting writes and take none from before the owner's mount. Add an attacker that writes, creates and deletes
  in its mount to the races, seen to work on a plain vault, and compare all files and the first folder afterwards.
- **The early erase.** Late writes are taken for 1 s after the volume is gone, 60 s if it is marked as in use. That is
  for the last writes of an unmount, but an erase could use it. Make the time as short as an ordinary `off` allows when
  nobody asked for `off`, and attack it: force the volume off during a write and erase at once, also with a volume that
  was marked before it was opened.
- **Rename.** Print the comparison of the files after a rename as a result of its own. Expected: only the label differs.
- **Unrelated images.** The guard refuses every disk image that does not say where it comes from. Once our own disk is
  known by name, it should refuse only that disk; before that, during the opening, refusing all is right. If this cannot
  be done safely, it stays, and the docs say to use `diskutil image attach` or turn the vault off. Try a `.dmg` in
  Finder and two vaults on at once: each has a guard, and neither may refuse the other's mount.
- **Any change to the guard, to the order above or to what the server shows means running the attacks and races again**,
  plain and protected. Do these changes first and run them once. Few kills per start of the Mac: after about 200 Disk
  Arbitration hung.
- **A folder that macOS blocks.** After a server died during a mount, macOS may not mount in that folder until a
  restart. Make the mount folder new before each opening (whether that helps is not tested); if the mount still fails,
  say so and name the way out: another folder or a restart.
- **Small vaults.** Below about 17 MiB step 11 cannot push out old blocks and `on` fails. `create` has to refuse a
  shared vault under 32 MiB, on both systems, and no test vault may be smaller.
- **Keys.** Memory pages on Apple silicon have 16384 bytes, and key slots are aligned to 4096.
- **Finder.** `open <folder>` shows no window for the root of the volume, at a temp folder; try it in the home folder
  and find another way if need be. Every new file gets a `._` file next to it. Times are stored with an odd offset;
  check them on Windows.

**Defects that must not come back** (each seen in a run of the spike; "Found on the way" in `mac/privacy-result.md` has
the first five)
- An `umount` of the NFS mount from outside hung for minutes. The server unmounts itself.
- Refusing writes as soon as the mount was not listed lost the last writes of an ordinary `off`. They come up to a
  second later.
- The server waited for `mount` during a write, and `mount` for that write. Never wait for it there without a limit.
- The boot sector stayed readable in the cache after it was hidden. Compare what the device shows, do not assume.
- `fsync` returned before the data reached the server. Both mounts are `sync`.
- `off` failed with `Resource busy` after a kill, as the guard cleaned up at the same time. Try again until it is gone.
- The guard ended with its server, and the disk was left with nobody refusing. It outlives the server and detaches the
  disk.
- The guard waited 30 s for its own mount after the server had died.
