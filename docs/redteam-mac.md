# Red-team review: Mac local accounts and prepared shared vaults

An independent attacker review of what an ordinary second account, a stolen or copied file, or a prepared vault file
can do to Vault on macOS, and to shared vaults on Windows (by reading). The reviewer did not build the program.

Scope and method follow the loop's attack task. Live work ran on Apple silicon against `Vault.app` from
`scripts/build-mac.sh`, in a throwaway `HOME`, with 32 MiB `--quick` shared vaults and dummy passwords. The second
account was driven only through `scripts/mac/attack-job.sh`. The scripts that reproduce each attack are in
`scripts/mac/redteam/`; the prepared-file checks are in `tests/redteam_shared.rs`.

## Summary

No high or critical finding. The core property held under every attack tried: a second account cannot read or write a
vault that is on, cannot take its volume away or mount it a second time, and a killed server leaves nothing decrypted
mounted. Prepared files with crafted headers never open silently, never make key derivation allocate or spin without
bound, and a size that does not match the file is refused. Two low / informational notes are below.

## Findings

### RM-01 · Low / informational · Vault files are world-readable (mode 0644)

- **Attack.** A vault file created by `create` is mode `0644`. Another local account that can reach the file's
  directory can copy the encrypted blob.
- **Evidence (shown).** `stat` on a freshly created `*.rsv` shows `-rw-r--r--`. Inside the default `~/vvault` (mode
  `0700`) no other account can traverse to it, so this is moot there; it matters only if the owner stores a vault in a
  directory other accounts can read.
- **Impact.** None beyond the documented threat model: "a stolen or copied vault file cannot be read without the
  password." The file is not writable by others (`0644`), so a second account cannot tamper with the ciphertext of a
  vault that is on. Reading the blob is the "copied file" case, which the password and Argon2id already cover.
- **How to fix (defence in depth).** Create vault files `0600`. This changes nothing for the default location and
  removes the blob from other accounts when the file sits in a shared directory. Low priority.

### RM-02 · Low / informational · Windows · PC-wide hotplug registry values change during a volume restart (by reading)

- **Attack.** `src/windows/new_volume_list.rs` sets the machine-wide `HKLM\...\Control\Storage\HotplugSecurityDescriptor`
  and `HotplugSecureOpen` to the vault's values while the vault's volume goes offline and online, then restores the
  previous values. During that window any other portable volume that happens to start would receive the vault's access
  list (which names the vault owner's SID), not Windows' default.
- **Evidence (by reading only).** The change is bracketed by `save` / `put_back`; the saved state lives in a folder only
  SYSTEM and Administrators can write, and `put_back` runs on the next service start after a crash. The window is short
  and the values are PC-wide by Windows' design (there is no per-volume setting for this on the affected builds).
- **Impact.** A transient, self-healing effect on an unrelated removable volume's ACL; not a path for another account
  to read a vault. Inherent to the only documented mechanism that makes Windows enforce a list for exFAT paths.
- **How to fix.** None cleanly available without a different Windows mechanism; accept and document. Low priority.

## What held

### Mac, second account (step 1)

- **Files, work folders.** The run folder lives under `~/Library/Application Support/vvault/on.noindex/<vault>.<pid>-<nanos>/`,
  created `0700`; the vault-file directory and mount-folder parent are `0700`. The second account (`attack-job.sh`,
  uid 600) gets "Permission denied" listing any of them, even with the terminal's Full Disk Access — TCC does not
  override POSIX directory-execute permission. `scripts/mac/redteam/01-second-account-read.sh`.
- **Device nodes.** `/dev/disk*`, `/dev/rdisk*` for the attached image are `brw-------` / `crw-------`, owner only;
  `dd` from the second account is refused. `opening.rs` checks each node with `only_ours` before mounting. Shown in 01.
- **Image, socket.** The decrypted disk is served as one file over a loopback NFS server whose socket sits in a
  `fuser-<rand>` directory at mode `0700` under the owner's per-user `TMPDIR` (`fuser` crate `socket_dir.rs`). The
  second account cannot reach the directory. Even if it could, `DiskFs::refuses` rejects any request from a uid that is
  not the owner and is >= 500. Shown in 01 (socket dir `0700`, read refused).
- **Mount races, the helper.** The mount guard (`mount-guard.c`) registers with Disk Arbitration and refuses every
  mount and unmount of the vault's disk but the single mount it makes itself. From the second account,
  `diskutil unmount` is refused with a dissenter ("The vault is open"); `diskutil mount` is a no-op because the volume
  is already mounted, and the mount table keeps exactly one mount at the owner's folder.
  `scripts/mac/redteam/02-mount-guard.sh`.
- **The helper and its input, planted helper/app folder.** `helper.rs` runs a neighbouring program only if it and its
  folder belong to the owner or root, are not group/other-writable, have no access-list entry that lets others change
  them, and the path is not a symlink. The password is handed to the server over a pipe (stdin), never on a command
  line.
- **Replaced folders and links in every path.** `private_folder::check` canonicalises the mount folder and walks every
  ancestor, refusing one that other accounts can write (without the sticky bit), one on a `noowners` volume, or one with
  an access-list entry that lets others replace a child. Turning a vault on from a world-writable `HOME` is refused:
  "can be replaced by other accounts ... use a folder ... (chmod 700)". `scripts/mac/redteam/04-bad-mount-location.sh`.
- **Crash and leftovers, sleep of the server.** Killing the server (SIGKILL) closes the guard's stdin; the guard
  refuses further mounts, unmounts the NFS and detaches the disk by itself within a few seconds, leaving nothing
  decrypted mounted. `status` then reports the vault off, `off` removes the leftover run folder, and the vault opens
  again cleanly. `scripts/mac/redteam/03-crash-leftover.sh`. The server otherwise blocks waiting on volume/guard events;
  a system sleep was not reproducible in this harness, but the same crash-recovery path cleans any dangling mount.
- **Names in `ps`.** The server is started with only the argument `serve`; the request (name, file, folder) and the
  password arrive over stdin. `ps` shows no secret — only `vvault serve` and the mount guard with the image path (which
  contains no secret).
- **Two accounts at the same time.** Each account has its own `HOME`, app directory and run folders, and the guard
  matches disks by the unique run-folder name in the image path, so two owners' guards do not act on each other's disk
  (by reading; each account's state is isolated by `0700` directories).

### Both systems, prepared shared vault (step 2)

- **Header codes.** `Header::decode` rejects an unknown magic, a version other than 2, a non-zero extra-factor code, and
  an unknown or impossible guest-fs / adapter pair, each before any key derivation. Bytes 0..97 are AEAD associated
  data, so a flip there (or in the wrapped key) reads as the shared "wrong password, or the vault header was modified".
  `tests/redteam_shared.rs`.
- **Sizes.** The file-length and data-size checks run after the tag verifies; a file grown or shrunk from what the
  header claims is refused, and a file too short to hold a header is "not a vvault file". `inspect` reports the kind
  without a password and rejects a size that does not fit the file. Shown in `tests/redteam_shared.rs` and in
  `scripts/mac/redteam/05-prepared-file.sh` (a grown file is refused at `add`).
- **Argon2id bounds.** A crafted memory cost far above the cap (≈4 TiB) is rejected by the bounds check before Argon2
  runs, so a prepared header cannot make unlock allocate or spin without bound. Shown in `tests/redteam_shared.rs`
  (returns promptly with "out of range").
- **Single-header damage.** Flipping one header byte in the primary copy only still opens, from the byte-identical
  backup at the end of the file, and the user is warned that the primary is damaged. This is the documented backup
  behaviour; confirmed live in 05 ("warning: the primary vault header is damaged ...").
- **A hostile exFAT inside.** Vault's own metadata reader (`exfat_metadata.rs`) is memory-safe Rust: cluster chains are
  capped (`LONGEST_CHAIN`), cluster and heap bounds are checked against the disk (`fits`), and every read is bounds-
  checked, so a crafted volume yields an `InvalidData` error, not a crash or a hang. The actual exFAT format, repair
  (`fsck_exfat`) and mount are performed by Apple's FSKit exFAT implementation (the live mount shows `fskit`); a
  memory-safety bug there would be macOS's, not Vault's, and is out of this program's reach. (By reading, plus the
  bounded behaviour exercised indirectly by the unit tests in `exfat_metadata.rs`.)
- **A disk that looks unformatted but is not — would it be formatted?** Yes, and that is the safe outcome. `never_formatted`
  is `is_blank(0)`: true only when the first data sector is zero on disk or decrypts to zero. A brand-new vault is
  formatted on first `on`; a vault that has been used keeps a non-zero partition table (ending `55 AA`) at sector 0, so
  `is_blank(0)` is false and it is never reformatted — no owner data is destroyed. A volume planted inside a would-be-new
  vault is overwritten by a fresh format, not trusted. `scripts/mac/redteam/05-prepared-file.sh`.
- **A file changed while on.** AES-256-XTS has no integrity (documented), so write access to the vault file allows
  undetected rollback or scrambling of sectors. On a Mac the file is `0600`-or-`0644` inside a `0700` directory, so a
  second account cannot write it; the server also holds an exclusive `flock` while the vault is on. The remaining case
  (a shared vault on storage the owner deliberately makes writable to others) is the documented XTS limitation.

### Windows, by reading (step 3)

- **The closed-volume path.** `closed_volume.rs` closes the exFAT volume to all but the owner (a confirmed SID), SYSTEM
  and Administrators, and — because exFAT keeps no ACL and some Windows builds ignore the hotplug list — it *proves* the
  list is enforced by probing a path open before it reveals the filesystem (`hidden_volume` keeps it hidden until both
  the probe and the exact list check pass), and fails closed otherwise. `device_list::is_closed` accepts only the exact
  protected DACL (owner `0x1301bf`, SYSTEM and Administrators `FA`, no Everyone / RC, no inherited or deny ACE); the unit
  tests reject many near-miss lists.
- **The registry value.** See RM-02. The hotplug values are set only for the restart and restored afterwards, crash-safe
  through a SYSTEM/Administrators-only saved file; `automount.rs` likewise restores `NoAutoMount` on drop.
- **The reconnect.** `client_account.rs` does not trust the client's claimed process-owner SID (a PID can be reused); it
  proves the client holds the account by creating a named pipe only that SID may open and opening it while impersonating
  the client. SIDs are validated (`ipc::validate_sid`) before use in any descriptor, and the IPC endpoint itself has a
  protected DACL. A reconnecting initiator reaches the loopback target that is protected by a one-time CHAP secret
  (README / `iscsi`).

## Step coverage

Step 1 (Mac, second account): files — held (01); device nodes — held (01); image — held (01); socket — held (01);
mount races — held (02); the helper and its input — held (by reading, helper.rs; password over stdin); work folders —
held (0700, 01); crash and leftovers — held (03); sleep of the server — not reproduced in this harness, recovery path
shown by 03; names in `ps` — held (shown, only `serve` in argv); replaced folders and links in every path — held (04,
by reading `private_folder::check`); a planted helper or app folder — held (by reading helper.rs); two accounts with
Vault at the same time — held (by reading, per-account `0700` isolation).

Step 2 (both systems, prepared shared vault): header codes — held (`redteam_shared.rs`); sizes — held
(`redteam_shared.rs`, 05); a hostile exFAT inside — Vault's parser safe (by reading / unit tests), the FS driver is
Apple's FSKit (out of reach); a disk that looks unformatted but is not — would be formatted, safe (05); a file changed
while on — not reachable by a second account on a Mac (perms + flock), otherwise the documented XTS limitation.

Step 3 (Windows, by reading): the closed-volume path — held, fails closed; the registry value — restored, see RM-02;
the reconnect — held (confirmed-account + CHAP).

## Reproducing

Build once: `bash scripts/build-mac.sh`. Start the job runner once (needs the person at this Mac):
`sudo /bin/bash scripts/mac/attack-account.sh`. Then run any of `scripts/mac/redteam/0*.sh`. The prepared-file checks
run with `cargo test --test redteam_shared` on any platform. Scripts 01 and 02 need the job runner; 03 kills the server
once. Each script uses a throwaway `HOME` and leaves nothing mounted.
