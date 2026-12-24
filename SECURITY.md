# Security

rsvault is a beta. No outside human has reviewed it, and the vault format and the command line may change before 1.0. Do not rely on it for secrets whose loss would be serious.

## Supported versions

Only the latest 0.x release gets security fixes. There is no backport to older releases.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab at https://github.com/ngtongsheng/rsvault/security and choose **Report a vulnerability**. Do not open a public issue for a security problem. No email address is offered.

Include the version (`rsvault --version`), what you did, what you expected and what happened. Reports are handled on a best-effort basis by one maintainer, with no response-time promise. The known limitations below are already tracked and do not need a report. The `RT-nn` numbers refer to the attacker-style reviews in [docs/redteam.md](docs/redteam.md).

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
- v0.3.0 and earlier, update if you have it: another local account can stop vaults from turning on (RT-02, RT-12),
  learn the names of vaults that are on (RT-14) or, by winning a race on the first `on` of a new vault, keep a folder
  of its own inside it (RT-09). Vault names are shared by all accounts, so a name that is on blocks everyone else's
  vault of that name (RT-07). A member of `rsvault Users` can stall everyone's requests with a crafted vault file (RT-04) or through the service pipe, and fill the
  system drive through the service log, which every account can read. Helper programs are started by name (RT-05),
  and in a rare case the volume's access list could be set for the wrong account (RT-10). Later versions fix these;
  what is left of them is listed below.
- v0.1.0 only, update if you have it: a group member can mount their own vault over an empty folder they have no rights to
  (RT-11, RT-13), and any local account can make the service use a lot of memory while a vault is on (RT-12). Later
  versions fix these.
- A program on the same PC, under any account, can still delay or block turning a vault on by flooding it with new
  loopback connections. Connections that merely stay open no longer do this; a fast enough flood does, more easily
  on a busy PC (RT-12).
- An account that keeps racing can make the first `on` of a new vault fail. It gets no access to the vault (RT-09).
- The name of a vault is also the label of its volume, so it is not a secret from other accounts on the PC (RT-14).
- A vault file on storage that stops responding can delay turning other vaults on and off (RT-04).
- The iSCSI link uses one-way CHAP with MD5, which the Microsoft initiator accepts. It authenticates the
  initiator to the target, not the other way round; the service holds the port while the vault is on, so there is
  no other target to be fooled by.
- `src/iscsi/chap.rs` contains a hand-written MD5 (RFC 1321) because CHAP requires it. It is used only for the
  CHAP response over a fresh random challenge on the loopback link. It is not used for vault encryption or for
  password hashing, which are AES-256-XTS, XChaCha20-Poly1305 and Argon2id. Hand-written code like this has had no
  outside review.

## Review status
No outside human has reviewed rsvault. The findings above come from two attacker-style reviews done by the project's
own agents. The second one's reviewer had not seen the first report, but had seen a project planning page that said
known gaps existed, without naming them. Fixes are checked by automated tests, and what needs a
real mount by an elevated run on one machine. The run for the second review reproduced RT-02, RT-07, RT-09 and RT-14 on
v0.3.0 and showed them closed by the fixes. Not every finding has a live case: the fixes for RT-04, RT-05, RT-10,
RT-12 and the service pipe and log were not attacked in that run. Treat rsvault as unreviewed software and do not rely on
it for secrets whose loss would be serious.
