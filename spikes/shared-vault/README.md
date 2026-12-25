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
`on --diskutil` leave it out, to show what it is for. `mac/privacy.sh` attacks an open vault from a second account, which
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
