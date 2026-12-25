Verdict: works

Windows reads the vault that macOS changed: all hashes match, `chkdsk` finds no problems, it takes new files, and the written
disk goes into a new vault that the spike tool opens. Tested with `read-back.ps1` in Windows Sandbox on the `mac-written`
artifact of `spike-mac` run 51708162435 (commit 48a9fe4), a dense vault with a 32 MiB exFAT disk.

| | Version |
|---|---|
| Writer of the changes | macOS 26.7.3 (25G342), x86_64, GitHub's `macos-26-intel` runner, clock in UTC |
| Reader | Windows Enterprise build 26100.10251 in Windows Sandbox, clock in UTC+8, virtual disk |

## Results

| Check | Result |
|---|---|
| 8 files of the hash list, including the 5 MiB files, nested folders, accented and Chinese names | all match |
| Names | same code points as in the list (composed, NFC), from Windows and from macOS alike |
| `hello.txt`, deleted on the Mac | gone |
| `fsutil dirty query`, before anything was written | not dirty |
| `chkdsk` without repair, before and after writing | "Windows has scanned the file system and found no problems." |
| Write one file, write and delete another | works |
| Detach, `import --dense` into a new vault, `info` | 65536 sectors, partition type 7 at 128, `EXFAT` |
| Export of the new vault against the written disk | byte for byte the same |

`chkdsk` also prints "Insufficient storage available to create either the shadow copy storage file or other shadow copy
data." and goes on; it exits 0.

A tampered hash list (one wrong hash, one name in decomposed form) makes the script report `MISMATCH` and `MISSING` and exit
1, so the comparison does see a difference.

## Time stamps

| File written on | Written at (UTC) | Read on the other system |
|---|---|---|
| Windows (the fixture) | 2026-12-24 17:58 | macOS showed `Dec 24 17:58` (run log, clock in UTC) |
| Mac | 2026-12-25 02:18:45, the write step of the run log | Windows shows 2026-12-25T02:18:45Z |

Both are right. exFAT stores a local time and its offset from UTC, and both systems write the offset: Windows wrote UTC+8,
macOS wrote UTC+0 (read from the directory entries of the exported disk). **Not tested:** a Mac whose clock is not in UTC.
#06 should check one file on the owner's Mac.

## Files added by the systems

- **macOS: none.** No `._*`, `.DS_Store`, `.Spotlight-V100` or `.fseventsd`. The volume was mounted with `nobrowse` and the
  files were copied with `cp -X`; Finder, which makes `.DS_Store` and `._*` files, was not used.
- **Windows:** `System Volume Information` with empty folders, which it adds to a volume it mounts.

## Not tested

A real iSCSI disk (left to L18), a Mac with a physical disk or Finder, a disk over 32 MiB, and reading on the Mac what this
run wrote on Windows.
