# Security

rsvault v0.2.0 is a beta. No outside human has reviewed it, and the vault format and the command line may change before 1.0. Do not rely on it for secrets whose loss would be serious.

## Supported versions

Only the latest 0.x release gets security fixes. There is no backport to older releases.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab at https://github.com/ngtongsheng/rsvault/security and choose **Report a vulnerability**. Do not open a public issue for a security problem. No email address is offered.

Include the version (`rsvault --version`), what you did, what you expected and what happened. Reports are handled on a best-effort basis by one maintainer, with no response-time promise. The known limitations below are already tracked and do not need a report. The `RT-nn` numbers refer to the attacker-style review in [docs/redteam.md](docs/redteam.md).

## Scope of these notes

A vault is one encrypted file; rsvault mounts it as a folder or drive only while you hold it on. These notes cover both
front ends, the `rsvault` command and the Vault window (`rsvault-gui.exe`).


## What rsvault protects against
- A stolen or copied vault file: the contents are encrypted with AES-256-XTS under a key derived from your password
  with Argon2id. Without the password the file is opaque, and a modified header is rejected.
- Other accounts on the same machine, while a vault is on: only the account that turned it on (plus SYSTEM and
  Administrators) can open the mounted volume. Other members of the `rsvault Users` group cannot read it, list it or
  turn it off. The decrypted data is served to Windows over a loopback iSCSI target that requires a one-time
  CHAP secret, generated for each `on` and known only to the service.
- Another program pretending to be the rsvault service: the command-line tool and the Vault window check that the
  named pipe belongs to the real service before they send your password.
- A password sent to the service is not logged, and a failed request does not echo your input.

## What it does not protect against
- An administrator or SYSTEM on the machine. They can read the mounted volume, the service's memory and the
  password you type. Treat an administrator as able to read an on vault.
- Malware running as you. While a vault is on it has your access to the plaintext.
- Anything beyond the access rules above while a vault is on. Turn it off when you are done: off leaves only the
  encrypted file.
- Tampering with the data area. XTS gives confidentiality, not integrity: someone who can write the vault file can
  corrupt or change sectors, and rsvault does not detect it. Only the header is authenticated. Keep backups.
- A weak password. Argon2id slows guessing but cannot save a guessable password.
- Traces outside the vault: file names in recent-file lists, thumbnails, search indexes and swap or hibernation
  files can reveal content that was opened from a mounted vault.
- A remote attacker: the data path is loopback only and rsvault opens no other network service.

## Known limitations
- The Vault window cannot wipe every copy of a password you enter. Its own password buffer never moves and is wiped
  when dropped, and egui's text field is given only bullets. Not wiped: the typed, pasted or IME-composed text that
  winit and egui hold as input events before it reaches that buffer, text set by accessibility tools, and the Windows
  clipboard, which keeps a pasted password until something replaces it. The buffer is not locked into RAM.
- Closing the Vault window leaves vaults on. Turn them off to lock them.
- From v0.1.3 the account that installs rsvault is granted directly on the service pipe and the `allowed-user`
  marker, besides the `rsvault Users` group, so it needs no sign-out. Removing that account from the group does not
  revoke its access: uninstall or reinstall rsvault. A repair drops the direct grant. An install run as SYSTEM grants
  the group only. Upgrading from 0.1.2 or older recreates the group, so members added by hand must be added again.
- A local user can occupy the ten loopback ports (3260-3269) rsvault uses and stop others from turning a vault on
  (RT-02). Vault names are also shared across accounts: a name already on blocks the same name for another user.
- A vault header is not authenticated before the password hashing runs, so a header edited by someone with write
  access to the vault file can make the next unlock use up to 4 GiB of memory and a lot of CPU (RT-04). Only open
  vault files you trust; while it runs, other members' on, off and status requests wait.
- A group member or the installing account can make the service pipe busy for others, and the service log
  (`service.log` in the install folder) has no size limit, so either can fill the system drive.
- v0.1.0 only, update if you have it: a group member can mount their own vault over an empty folder they have no rights to
  (RT-11, RT-13), and any local account can make the service use a lot of memory while a vault is on (RT-12). Later
  versions fix these.
- A local user can keep a vault's loopback connections busy and delay or block turning it on (RT-12).
- The first time a new vault is turned on, there is a short window between formatting and locking the volume.
  A local user who wins that race can keep a folder of their own inside the new vault (RT-09). Turn a new vault on
  when the machine is otherwise idle, and check the vault's root folder after the first `on`. Existing vaults
  turned on again have their root permissions rewritten to owner, SYSTEM and Administrators; files with their own
  explicit permissions keep them.
- The service launches `reg.exe` and `sc.exe` by name rather than by full path (RT-05). This is not reachable on a
  default install.
- In a rare case (the client process ends and its id is reused at the wrong moment) the access list of a vault
  volume could be set for the wrong account (RT-10). No attack is known.
- The iSCSI link uses one-way CHAP with MD5, which the Microsoft initiator accepts. It authenticates the
  initiator to the target, not the other way round; the service holds the port while the vault is on, so there is
  no other target to be fooled by.
- `src/iscsi/chap.rs` contains a hand-written MD5 (RFC 1321) because CHAP requires it. It is used only for the
  CHAP response over a fresh random challenge on the loopback link. It is not used for vault encryption or for
  password hashing, which are AES-256-XTS, XChaCha20-Poly1305 and Argon2id. Hand-written code like this has had no
  outside review.

## Review status
No outside human has reviewed rsvault. The findings above come from an attacker-style review done by the project's
own agents, with fixes checked by tests and, for the service-level fixes, an elevated run on one machine. Treat
rsvault as unreviewed software and do not rely on it for secrets whose loss would be serious.
