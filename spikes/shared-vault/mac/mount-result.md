Verdict: works

A vault made on Windows opens on macOS as a normal folder, for a normal user, with no kernel extension and no `sudo`. Its
files match the hash list, new files are written, and after `off` only the vault file is left. Tested with
`roundtrip.sh` on GitHub's hosted runners, on a 32 MiB exFAT disk in a dense vault, opened with the plain vault code.

| Runner | System | Result |
|---|---|---|
| `macos-26-intel` | macOS 26.7.3 (25G342), x86_64 | passes |
| `xcode-27` | macOS 27.0.1 (26A434), arm64 | passes |
| `macos-26` | macOS 26.7.3 (25G342), arm64 | not completed |

The evidence is run 51668098256, commit a7f430e; the tool and `roundtrip.sh` have not changed since. On `macos-26` an
earlier version of the tool passed the round trip and the speed test, then hung in the cleanup after a killed server, which is
fixed (see "Killed server"). The fixed version never ran there: the job sat in GitHub's queue for Apple silicon runners
for over 40 minutes and was cancelled. Not tested: macOS 27.2.1, a physical Mac, a disk over 32 MiB, sleep, and power loss.

## How it works

1. `on` makes a folder with mode 0700 under `$TMPDIR` and serves one file in it, `disk.img`, with `fuser` 0.23.0 from
   crates.io, feature `experimental-macos-nfs`. The server is in our process and listens on a Unix socket in a second
   0700 folder. fuser runs:
   `mount_nfs -o vers=4.1,proto=ticotsord,rsize=1048576,wsize=1048576,actimeo=1,nonegnamecache,hard,intr,nobrowse,nodev,nosuid,deadtimeout=300 '<socket>:/shared-vault' <work>/nfs`
2. It reads the password, unlocks the vault, and runs
   `hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -mountpoint <folder> <work>/nfs/disk.img`
3. `off` runs `hdiutil detach <disk>` and `umount <work>/nfs`. That ends the server, which flushes the vault file, drops
   the keys and removes its folder.

fuser states macOS 27 or later as its requirement for this feature. It worked on 26.7.3 too.

macOS shows the volume as `exfat, local, nodev, nosuid, noowners, noatime, nobrowse, fskit`, with everything owned by the
user who opened it and mode 0700. Whether that keeps other accounts out is the next task's question.

## Numbers

From that run. The write ends with `fsync`. The read comes after `off` and `on`, but the encrypted vault file can still be in the
system's file cache. "Plain" is the same disk as an ordinary image file, one try. Shared runners vary a lot.

| | Intel, macOS 26 | Apple silicon, macOS 27 |
|---|---|---|
| `on`, of which key derivation is a large part | 2.1 to 6.1 s | 1.2 to 2.8 s |
| `off` | 0.5 to 1.2 s | 0.4 to 0.7 s, once 11.0 s |
| Write 24 MiB, three tries | 19, 30, 47 MB/s | 25, 38, 75 MB/s |
| Read 24 MiB, three tries | 26, 133, 149 MB/s | 98, 244, 143 MB/s |
| Plain write, read | 64, 652 MB/s | 90, 516 MB/s |

## Flush

Each write that reached the vault was followed by a flush of the vault file: the two counts were equal every time a vault
was closed. A file written with `fsync` was there after the server was killed with `kill -9` 3 s later.

## Killed server

After `kill -9` the disk and the folder stay mounted, and the NFS mount, socket and work folder stay behind.

| | Without a watcher | With fuser's `AutoUnmount` watcher |
|---|---|---|
| NFS mount | stays | removed within the 3 s before the check |
| List the folder | answers from the cache | answers from the cache |
| Read a file not in the cache | hangs, stopped after 15 s of polling | input/output error |
| Write a small file | hangs, stopped after 15 s of polling | **reports success, and the data is lost** |
| `hdiutil info` | hangs, stopped after 15 s of polling | answers |

- `off` notices that nobody answers on the socket and cleans up: `umount -f` of the NFS mount first, then `hdiutil detach
  -force`, then the folders. It took 8.4 to 8.6 s right after the kill and 0.3 to 1.2 s in the later cases. Nothing was left, and the
  vault opened again with all hashes right.
- In that state the order matters. A plain `hdiutil detach` gave up after 120 s, and an `off` that began with `hdiutil info`
  hung for over 90 s. So `off` finds the vault through a note in the work folder and the output of `mount`.
- The watcher is a fork that keeps a copy of the process's memory. `on` therefore mounts first and unlocks after, so the
  copy is made before the keys and the password are read.

## Surprises

- The first `off` on Apple silicon took about 11 s, on macOS 26 and 27, nearly all of it in `hdiutil detach` where that was
  timed. Later ones, and all on Intel, took about a second or less. Cause not known.
- macOS 27 calls `hdiutil attach` and `detach` deprecated. `diskutil image attach --mountOptions nobrowse --mountPoint
  <folder> <image>` also works over the same NFS mount, on both systems (`on --diskutil`). L18 should use it.
- No `._` files or `.fseventsd` appeared on the volume. The script copies with `cp -X`; Finder was not tried.
- From reading the code, not tested: `src/vault/crypto.rs` locks key memory in 4096-byte slots so that no two share a
  page. Apple silicon has 16384-byte pages, so there two slots can share one, and unlocking the first would unlock the
  second. L18 must align to the real page size.

## Fallbacks

None was needed, so neither was tried: serving the files of the exFAT directly over the socket, and FSKit, which needs an Apple
entitlement.
