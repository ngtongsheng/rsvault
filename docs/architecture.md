# How Vault works

Vault keeps private files in one encrypted file on Windows. While the vault is on, the file shows up as an ordinary
folder or drive that any program can use. While it is off, there is only the file. This article covers why the folder
comes from a loopback iSCSI disk, how the keys are derived, where the trust boundaries sit, what `on` and `off` do,
and what an attacker-style review found in our own code.

It describes Vault, a beta that no outside human has reviewed. [SECURITY.md](../SECURITY.md) has the short
version of what it protects against and what it does not.

## The problem

One program, with nothing else to install, should create a password-locked vault file, turn it on so the contents
appear as a normal folder that any program can use, and turn it off so nothing readable is left: no decrypted copy on
disk, no folder, no key in memory. The crypto should use the same well-known building blocks as disk encryption
tools. We did not want to write a filesystem or make users install a third-party kernel driver.

![A vault is one file: off it is opaque bytes, on it is a normal folder backed by the same file.](architecture/01-off-and-on.svg)

*Off, the vault is a single opaque file; on, the same file is presented as a normal folder.*

## Showing a file as a folder on Windows

Encrypting a file is the easy part. Presenting it as a live folder is where the choices are:

1. **Decrypt to a folder, re-encrypt on close.** Plaintext lands on the SSD, and deleting it does not erase it.
2. **A user-mode filesystem** (WinFsp-style). Vault would implement a whole filesystem, and the driver must be
   installed.
3. **A virtual-disk driver** (ImDisk-style). Windows runs its own NTFS on the disk, but the driver is a third-party
   kernel component.
4. **Loopback iSCSI.** Windows ships an iSCSI initiator. Vault runs a small iSCSI target on 127.0.0.1 that serves
   decrypted sectors; the initiator attaches it as a local disk and Windows' own NTFS mounts it. No third-party
   driver, no own filesystem, plaintext only in memory and in the mounted volume.

Option 4 was the riskiest bet, so it was tested first, with a plain file and no crypto: attach, format NTFS, write,
reconnect, read back with matching hashes.

![Four ways to show a vault file as a folder on Windows and why loopback iSCSI was chosen.](architecture/02-mount-options.svg)

*Only loopback iSCSI gives a native NTFS folder without writing a decrypted copy to disk and without a third-party driver.*

The available iSCSI crates were young and tested only against Linux initiators, so the target in `src/iscsi/` is our
own, with no iSCSI library behind it: one connection per session, error recovery level 0, `InitialR2T=Yes`, no digests,
one LUN of 512-byte blocks.

## Components and trust boundaries

Mounting a disk needs administrator rights, and `on` should not prompt for UAC. So the work is split:

- **`vvault.exe` as a CLI**, running as the user. It reads the user's vault list, asks for the password and talks to
  the service.
- **`vvault-gui.exe`, the Vault window**, also running as the user. It does what the CLI does through the same
  library operations (`src/ops/`); see [The Vault window](#the-vault-window).
- **The vvault service**, `vvault.exe` run by the Service Control Manager as LocalSystem. It unlocks vaults,
  runs one iSCSI target per vault that is on, drives the initiator through WMI, formats and mounts the volume, and
  holds the keys.
- **The named pipe `\\.\pipe\vvault`** between them, one JSON line per request and one per reply.
- **Windows itself**: the Microsoft iSCSI initiator, the disk stack and NTFS.

![Components of Vault and the trust boundaries between the user, the SYSTEM service, the loopback link and NTFS.](architecture/03-components.svg)

*The CLI and the window run as the user, the service as SYSTEM; the pipe, the loopback port and the vault file are the
boundaries an attacker can reach.*

Three boundaries matter. **The pipe**: any local process can try to talk to it, or create a pipe of that name first
to collect passwords. **The loopback port**: 127.0.0.1 keeps the network out, but every local process can connect to
it; this is where the worst red-team finding lived. **The vault file**: reading it gives ciphertext, writing it can
damage it.

The service never trusts a path because the client named it. For `on` it impersonates the client, opens the vault file
and checks the mount folder with the client's own rights, then serves the open handle, not the path. The mount folder
and every folder above it are opened without following junctions and held without delete sharing until the mount is done.

## The Vault window

`vvault-gui.exe` is a second binary of the same crate, built with egui and eframe and drawn with wgpu. The MSI installs
it with a Start menu shortcut "Vault", which is also the window title; the zip holds the CLI only.

The window and the CLI are two front ends over one set of operations in `src/ops/` (status, create, on, off, delete),
which print and prompt for nothing. The window does not run the CLI, so no password crosses a pipe between two user
processes; it reaches the service over the same named pipe, after the same server check. Operations run on a worker
thread, and writing a new vault file on a thread of its own, so the window stays responsive. It will not close while a
vault is being created. Closing it otherwise leaves vaults on, because the service serves them, not the window.

A new vault takes three steps: name and size, folder or drive letter, then the password twice. The window has no
`--quick`, so it fills every vault it creates. It is drawn with its own square, flat egui components in `src/ui/`;
[ui.md](ui.md) describes them.

The password fields keep the typed text in one wiped-on-drop buffer and hand egui only bullets. What that does not
cover is listed in [SECURITY.md](../SECURITY.md#known-limitations). The released build has no console, so if the window
fails to start, nothing is shown.

In the sequences below, "the CLI" also stands for the window.

## The vault file

A vault is one preallocated file in three parts. The full layout is in [format.md](format.md).

![Byte layout of a vault file: a 1 MiB header, the encrypted data area, and a 1 MiB backup header.](architecture/04-vault-file.svg)

*The header owns the first 1 MiB, data starts at 1 MiB, and the last 1 MiB holds a byte-identical backup header.*

- **Header.** 177 bytes are used: the magic `RSVAULT2`, format version 2, three one-byte tags (unlock factor, guest
  filesystem, mount adapter), the Argon2id costs, a 32-byte salt, a 24-byte nonce, the data offset and size, and the
  80-byte wrapped master key (64 bytes of ciphertext, 16-byte tag).
- **Data area.** Sector `n` lives at file offset `1048576 + n * 512`.
- **Backup header.** The same 177 bytes. If the primary is damaged, unlock uses the backup and never rewrites the
  primary. `vvault on` then prints a warning (not with `--json`), and the Vault window shows it in red.

The factor byte is reserved for a keyfile or FIDO2 factor; today only 0, password only, is accepted. The filesystem
and adapter tags let a future macOS build refuse a Windows vault cleanly. `create` fills the data area with
encrypted zeros, so used and unused sectors look alike (`--quick` skips this), and writes both headers last, so an
interrupted fill never leaves a file that unlocks.

## Keys

![From the password through Argon2id and XChaCha20-Poly1305 to the AES-256-XTS sector keys.](architecture/05-key-chain.svg)

*The password only unwraps a random master key; the master key is split into the two AES-256-XTS keys.*

1. **Password to wrapping key.** Argon2id (RFC 9106, version 0x13) turns the password and the per-vault salt into a
   32-byte key. New vaults use 256 MiB of memory, 3 passes and 4 lanes. Unlock took a median of 340 ms on our test
   machine.
2. **Wrapping key to master key.** The 64-byte master key comes from the OS random generator once, when the vault is
   created. XChaCha20-Poly1305 wraps it. The associated data is every header byte before the wrapped key (bytes 0 to
   97), so changing any header field, or the wrapped key, makes the tag fail.
3. **Master key to sector keys.** Bytes 0 to 32 are the AES-256 data key and bytes 32 to 64 the tweak key for
   AES-256-XTS (IEEE 1619). The tweak is the data sector number. The implementation is checked against IEEE 1619
   test vector 10.

A wrong password and a tampered header give one error, because both mean the tag did not verify. Checks that need no
password (magic, version, tags) run first with their own errors. The Argon2id costs are read before the header can be
authenticated, so unlock first bounds them: at most 256 MiB, 3 passes and
4 lanes, which is what every release has written. The service runs one key derivation at a time.

The master key and the expanded AES schedules sit in page-aligned slots locked into RAM, so they are not paged out. Hibernation still writes all of memory to disk.
On drop they are zeroised in place, then unlocked. If locking fails, unlock fails.

XTS gives confidentiality, not integrity: someone who can write the vault file can corrupt or roll back a sector
undetected. Disk encryption tools make the same trade-off. Only the header is authenticated.

## One read, end to end

![A file read travelling from Explorer through NTFS and the iSCSI initiator to the service, where it is decrypted.](architecture/06-sector-read.svg)

*NTFS asks for sectors; the service reads ciphertext from the vault file and decrypts it with the sector number as
the tweak.*

1. NTFS turns Explorer's file read into block reads on the vault's disk.
2. The Microsoft initiator sends a SCSI `READ(10)` or `READ(16)` to 127.0.0.1 on the vault's port, a free one that
   Windows picked.
3. A connection thread in the service range-checks it and asks the vault device for the blocks.
4. The device maps LBA `n` to file offset `1048576 + n * 512`, reads the ciphertext through the open handle and
   decrypts it with AES-256-XTS, tweak `n`.
5. The plaintext returns as Data-In PDUs, each within the initiator's `MaxRecvDataSegmentLength`.

Writes run the same path in reverse, encrypting a copy of the sectors before they reach the file.

## Turning a vault on

![Sequence of vvault on from the CLI through the service, the iSCSI target, the initiator and NTFS.](architecture/07-turn-on.svg)

*`on` checks the caller, unlocks the vault, serves it with a fresh CHAP secret, then mounts and locks down the
volume.*

1. The CLI creates the empty mount folder as the user (none is needed for a drive letter) and asks for the password.
2. It sends nothing unless the pipe's server process is the vvault service, so a squatter gets no password.
3. The service impersonates the client and opens a marker file that the `vvault Users` group and the installing
   user can read: the access test.
4. It looks up the client's account by process id and lets Windows confirm it: the client's token must open a pipe
   made for that account alone. If the account has a vault of this name on, it stops here. As the client, it opens the
   vault file, which nobody else may then write, and checks and holds the mount folder.
5. It unlocks the vault without holding a lock that others need, binds a free loopback port, draws a target name and
   a CHAP secret at random and starts the target.
6. It starts the iSCSI service over WMI, turns volume auto-mount off in the registry for the duration, then adds the
   portal and connects over WMI with one-way CHAP, not persistent, so Windows does not store the secret.
7. It waits up to 10 seconds for the disk; on the first `on` it creates an MBR, one partition and NTFS,
   closes the root, reconnects the disk and removes whatever another account put there meanwhile.
8. It sets the volume root's access list to owner, SYSTEM and Administrators, reads it back, and only then adds the
   folder or drive letter.
9. The CLI, when run in a terminal, opens the folder in Explorer; so does the window.

If a mount step fails, the service detaches and stops the server, dropping the keys, before it replies.

## Turning a vault off

![Sequence of vvault off, including the failure path where the keys are dropped even though detach failed.](architecture/08-turn-off.svg)

*`off` unmounts first and then stops the server; if unmounting fails, the keys are still dropped.*

1. The service checks membership, then ownership: as the caller, it opens the vault's volume root, which only the
   owner and administrators can. Anyone else gets "<name> is not on" and nothing is detached.
2. It removes the folder or drive letter, takes the disk offline (flushing and dismounting NTFS), disconnects the
   session and removes the portal.
3. It stops the server: flushes the file, drops the device, which zeroises the keys, and closes the port.
4. The CLI removes the empty mount folder. In a terminal it first closes Explorer on the folder, as the window does.

Unmounting first means Windows never loses a disk it still has mounted. But a failed unmount must not keep the keys
alive, as an early version did, so the server stop runs regardless and the error says the folder may still be
attached. Stopping the service does the same for every vault that is on.

## Who can reach what

Access control is layered; most layers were added after a review showed the earlier ones were not enough.

![The five access layers: group pipe ACL, marker file, per-owner check, CHAP on the loopback link, and the volume ACL.](architecture/09-access-layers.svg)

*Five checks stand between a local account and another user's plaintext.*

1. **Pipe access list.** SYSTEM full control, the `vvault Users` group and the installing user may connect, read
   and write but not serve the pipe, nobody else. The MSI's elevated install step creates the group and adds the installing user to it.
2. **Marker file.** A file the service opens as the client, readable by the group and the installing user (besides
   SYSTEM and Administrators): the kernel rechecks access.
3. **Per-owner check.** `off` and `status` act only on vaults whose volume root the caller can open.
4. **CHAP on the loopback link.** A normal session cannot leave the security stage before CHAP succeeds. Discovery
   sessions need none, but cannot run SCSI commands.
5. **Volume access list.** The root grants the owner, SYSTEM and Administrators full control, inherited by every
   file, and nothing else.

Since v0.1.3 the MSI also grants the installing user directly in layers 1 and 2, because new group membership only
reaches a session at the next sign-in; where the diagrams say group members, that user is included. The same
installer adds the install folder to the system `PATH`, so a new terminal finds `vvault`. A repair drops the direct
grant, an install run as SYSTEM grants the group only, and upgrading from 0.1.2 or older recreates the group. v0.1.3
and older created the group with the launching user's token, so they fail with error 1603 unless installed from an admin
prompt.

### Why MD5 is in the code

CHAP is the authentication the Microsoft initiator offers for iSCSI, and the algorithm both sides support is MD5
(`CHAP_A=5`). With no MD5 in the dependency tree, `src/iscsi/chap.rs` has a hand-written one (RFC 1321), checked
against the RFC's test vectors.

For each `on` the service draws a 16-character secret from a 64-symbol alphabet (96 bits) and gives it only to its
own initiator connection. The target sends a random identifier and a 16-byte challenge; the initiator answers with
MD5(identifier, secret, challenge), compared in constant time. Any wrong or out-of-order step ends the login. MD5's
collision weakness does not apply: an attacker would need the response for a fresh challenge under an unknown secret.

CHAP protects the loopback login only. Vault encryption and password hashing are AES-256-XTS, XChaCha20-Poly1305 and
Argon2id. It is one-way, which is acceptable because the service holds the port while the vault is on.

## What the red team found

Before going public we ran an attacker-style review of our own code with three local attackers: an account outside
the group, a group member, and someone who can write a victim's vault file. Each finding got a test or elevated
script, a fix or a written acceptance, and a re-check. The record is in [redteam.md](redteam.md).

![RT-01 before and after: an outsider reads a vault over loopback iSCSI, then is refused at the CHAP login.](architecture/10-red-team.svg)

*Before the fix any local account could log in to the target and read plaintext; after it, the login fails without
the per-`on` secret.*

The defects that mattered:

- **RT-01, critical: the data plane had no authentication.** The target accepted `AuthMethod=None`. Any local
  process could connect to the vault's loopback port, log in with any initiator name, and issue `READ(10)`: the reply was
  the decrypted volume. An elevated run confirmed that an account outside the group read another user's vault. The
  fix is the CHAP layer above. A hidden debug command that served any file without encryption or authentication was
  removed with it.
- **RT-08, critical: the volume was readable by every local user.** The service formatted the volume as SYSTEM and
  never touched its root access list. A fresh NTFS volume lets `Users` read everything, and the volume GUID path is
  reachable by all local accounts. The fix is the owner-only root access list, set before the folder path exists and
  checked by reading it back.
- **RT-07, high: membership was treated as ownership.** The service kept one table of vaults that are on for all
  users and acted on `off` by name, so any member could turn off another member's vault, possibly mid-write. The
  fix is the per-owner check. The table is now kept per account, so two members can use one name.
- **RT-09, medium: the first `on` has a window.** Between formatting and setting the root access list, a local user
  who is watching for new volumes can create a folder with its own protected access list, and kept that access
  afterwards. The window is still there, but nothing from it survives: the disk is reconnected, which ends open
  handles, and the volume is emptied before the owner gets it. The partition table reaches the vault file only then.
- **RT-04, medium: the KDF cost is read before the header is authenticated.** A header edited to the maximum costs made
  the next unlock use up to 4 GiB and a lot of CPU, while other requests waited. The limits are now the costs in use,
  and unlocking no longer holds up `off` or `status`; another `on` waits its turn for the one key derivation.
- **Lower items** (a squattable fixed port range, helpers started by bare name, an owner SID taken from a process id,
  a pipe members could serve, an unbounded log that everyone could read) are fixed as well.

A second review of v0.3.0 found nothing critical or high. Its reviewer had not seen the first report, but had seen a
project planning page that said known gaps existed, without naming them. It reported five issues, three of them already
known. New were the names of vaults that are on, readable by any account (RT-14), and winget manifests tied to one old
release (RT-15). Everything open from both reviews was then fixed, or documented where there is no clean fix. An
elevated run reproduced four of these on v0.3.0 and showed them closed: the held ports (RT-02), the shared name (RT-07),
the first-`on` race (RT-09) and the vault names (RT-14). The rest of that round rests on code reading and tests. One of
the limits without a clean fix is worth knowing. A target makes room for a new connection by dropping the oldest one
that has not proved the secret (RT-12). That ends the lockout by idle connections, but the check of the fix showed that
a flood of new ones still pushes out our own login. A quicker login and a longer list make that harder, not impossible:
the target cannot tell who connects, so the flood is documented as a known limit.

## Lessons

- **Loopback is not a security boundary between local users.** "Bound to 127.0.0.1" was in our own notes as if it
  were access control. It keeps the network out; it does nothing about other accounts on the same machine. Every
  local listener needs its own authentication.
- **Defaults belong to someone else's threat model.** NTFS's default root permissions are reasonable for a USB stick
  and wrong for a vault. Anything SYSTEM creates on behalf of a user needs its permissions set explicitly and then
  read back.
- **Group membership answers "may use Vault", not "may touch this vault".** Authorization needs the object's owner
  in the check. Here the kernel does it: the owner-only access list doubles as the ownership test.
- **Permission changes do not revoke open handles.** A handle opened during the window before the access list is set
  keeps its rights. Fixing permissions after the fact is weaker than never exposing the object.
- **A security test must be able to fail.** In the first elevated run, the RT-01 script looked for NTFS bytes at
  LBA 0, but the vault disk starts with an MBR, so a successful attack was reported as SAFE. Another case matched
  `READ ` inside `DENIED-READ `. Running every case against the unfixed build too, where it must say VULNERABLE, is
  what gives a SAFE result its meaning.
- **Order matters.** Write the headers after the fill, drop the keys even when the
  unmount fails. The second came from a review finding; each costs a few lines.

## Performance

Numbers from one machine (Intel Core Ultra 7 265F, 32 GiB RAM, Windows 11), measured before CHAP and the volume
access list were added. CHAP runs once per login and the access list is set at `on`, so neither is on the per-sector
path, but the numbers have not been measured again. Details and method are in [bench.md](bench.md).

| 4 GiB sequential copy | Plain (MiB/s) | Encrypted (MiB/s) | Encrypted / plain |
|---|---|---|---|
| Write | 1719.6 | 218.2 | 13% |
| Read | 462.9 | 304.3 | 66% |

Unlock with the default Argon2id costs took a median of 340 ms. The target serves one command at a time per
connection; that is the obvious place to look if throughput needs to go up.

## A shared vault on Windows

A shared vault is exFAT, so that a Mac reads it too. exFAT has no access lists, and Windows lets every account at a new
volume from its first moment. So `on` differs from the NTFS path (`src/windows/shared_mount.rs`), and neither path takes a
vault of the other kind:

1. The partition's first sector reads as a random marker instead of an exFAT volume (`hidden_volume.rs`). By the marker the
   service finds its own volume, and there are no files to open yet.
2. The service marks the volume as portable and restarts its disk, twice. A portable volume gets its access list from a
   setting of the whole PC while it starts (`new_volume_list.rs`). The service sets mark and list only for this moment
   and keeps the old values in a file (`saved_settings.rs`), so they are also put back after a crash: Windows starts the
   service again, and that puts back each value on its own. A mark that stays would open the raw
   volume of the next NTFS vault, as Windows uses a volume's registry key again.
3. The first start has a list that keeps the service itself from deleting. It asks for that on a path and must be
   refused, as some Windows versions show the right list and do not check it for paths. The second start has the real list:
   the owner, SYSTEM and Administrators. The service reads it back (`closed_volume.rs`).
4. Only then the first sector shows, and Windows looks for the filesystem again. A vault that was never turned on is
   formatted now, inside the closed volume. The folder or drive letter comes last.

If a check fails, it starts again, five times in all, and then the vault stays off. Windows can lose the connection and
log in again, for example after sleep. Each login hides the first sector again. The service then checks the volume, closes it
again if it is a new one, and turns the vault off if it cannot.

## On a Mac

Mac vaults are exFAT, which Windows can read too. There is no service and nothing runs as root. `on` starts one process
per vault, the hidden command `vvault serve`, which gets the password through a pipe and holds the keys until the vault
is off. It serves the unlocked disk as one file, `disk.img`, to macOS's own NFS client through a private Unix socket.
macOS attaches that file as a disk and mounts its volume in the mount folder.

exFAT has no owners, and macOS mounts, unmounts and erases disks for whoever sits at the screen. So three things keep
other accounts out:

- **The way to the folder.** The folder above the mount folder has to be closed to others (0700). `create` and `on`
  refuse one that is not.
- **The mount guard**, `vvault-mount-guard`, a small C program next to `vvault`. macOS asks it before every mount and
  unmount, and it refuses all for the vault's disk but its own one.
- **The served disk.** Files read as zeros until the volume is known to be at its folder and nowhere else. After that the
  boot regions read as zeros, so nobody can mount it a second time. Before the volume is the owner's, and as soon as it is
  taken away, writes are refused. A write that a mounted volume never makes, such as the first one of an erase, ends all
  writing.

A new vault is formatted and a volume that was not closed properly is repaired in memory first; the result is checked and
then saved. Only a vault that was never written to is formatted. Anything else that is not one readable exFAT volume is an
error and stays as it is.

`off` unmounts the volume, and the process closes the vault when it sees that. It also does so when somebody takes the
volume away by force, and leaves a note then, which the next `off` or `on` says. If the vault file was replaced while the
vault was on, the process saves the open one in `~/vvault` under a new name, and `off` fails with that name. Each opening has
a folder in `~/Library/Application Support/vvault/on.noindex`, locked while its
process lives. By that lock `status` knows what is on, and `off` and the next `on` know what a crash left behind.

What is mounted where comes from the mount table, which the guard program prints as fields (`mount_listing.rs`). The text
of `mount` can be forged by the name of a folder. The programs next to `vvault` are run only if no other account but an
administrator can change them or a folder above them (`helper.rs`).

`scripts/mac/privacy.sh` attacks an open vault from a second account and, for comparison, an ordinary disk image.

## Limits

Vault does not protect against an administrator, SYSTEM, or malware running as the user while a vault is on. It
does not detect tampering with the data area. It does not hide that a file is a vault: the header starts with a
fixed magic, and the file size is the vault size. Anything Windows records outside the vault (recent files,
thumbnails, the search index, hibernation) can leak names and content. [SECURITY.md](../SECURITY.md) lists these and
every known limitation.

The source is at https://github.com/ngtongsheng/vvault. Security reports go through the repository's private
vulnerability reporting, as described in SECURITY.md.
