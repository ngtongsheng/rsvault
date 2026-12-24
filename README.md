<div align="center">

<img src="docs/images/icon.png" width="96" alt="rsvault icon">

# rsvault

**Password-locked vault files for Windows: a normal folder or drive while on, only an opaque file while off.**

[![Latest release](https://img.shields.io/github/v/release/ngtongsheng/rsvault)](https://github.com/ngtongsheng/rsvault/releases/latest)
[![CI](https://github.com/ngtongsheng/rsvault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ngtongsheng/rsvault/actions/workflows/ci.yml)
[![Licence: MIT OR Apache-2.0](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue)](#licence)

[**Download for Windows 11 (x64)**](https://github.com/ngtongsheng/rsvault/releases/latest)

</div>

> **Beta.** No outside human has reviewed it, and the vault format and the command line may change before 1.0. There is no recovery key and no reset: **if you lose the password, the files are gone.** Keep backups and do not rely on it for secrets whose loss would be serious.

<p align="center">
<img src="docs/images/window-locked.png" width="378" alt="The Vault window listing three vaults">
</p>

## Install

1. Download `rsvault-<version>-x86_64.msi` from the [latest release](https://github.com/ngtongsheng/rsvault/releases/latest).
2. The MSI is not code-signed, so Windows SmartScreen warns: [check the file](docs/install.md#verify-the-download) first.
3. Run it and approve the administrator prompt.
4. Open "Vault" from the Start menu, or open a new terminal and run `rsvault`.

The [install guide](docs/install.md) covers requirements, update and uninstall, the zip, winget (not available yet), other accounts, building from source and problems.

## Quick start

Create a vault. The password was piped in here; without `--password-stdin`, rsvault asks for it.

```
> rsvault create documents --size 64M --password-stdin
filling 64 MiB with random-looking data ...
created documents: C:\Users\me\rsvault\documents.rsv (64 MiB), mount folder C:\Users\me\rsvault\documents
```

List your vaults (here there are three):

```
> rsvault status
NAME       STATE  FREE  FILE                               MOUNT
documents  off    -     C:\Users\me\rsvault\documents.rsv  C:\Users\me\rsvault\documents\
photos     off    -     C:\Users\me\rsvault\photos.rsv     C:\Users\me\rsvault\photos\
taxes      off    -     C:\Users\me\rsvault\taxes.rsv      C:\Users\me\rsvault\taxes\
```

Turn a vault on (it asks for the password, then opens in Explorer) and off again. This example uses another vault, `projects`, not one of the three above:

```
> rsvault on projects
projects is on at C:\Users\me\rsvault\projects\

> rsvault off projects
projects is off
```

All the everyday commands:

```
rsvault create          # name, size (min 8 MiB), folder, password
rsvault on <name>       # unlock and mount; opens Explorer
rsvault status          # name, state, free space, file, mount point
rsvault off <name>      # unmount; only the encrypted file stays
rsvault delete <name>   # asks for the password, then deletes file, folder and registry entry
```

Vault names are 1 to 32 characters of `a-z`, `0-9` and inner `-`. Pass `--drive R` to `create` to show the vault as a drive letter instead of a folder, `--path` and `--mount` to choose the file and the mount folder, and `--quick` to skip the random fill (faster, but unused space shows as zeros). Run `rsvault <command> --help` for the rest.

![Off: the vault file is opaque bytes, with no folder and no keys in memory. On: the rsvault service decrypts it into a normal folder or drive.](docs/architecture/01-off-and-on.svg)

## How it works

1. A vault is one file: a 1 MiB header, the encrypted data, and a backup header. The format is in [docs/format.md](docs/format.md).
2. Your password goes through Argon2id to a key that unwraps a random master key (XChaCha20-Poly1305). The data is encrypted with AES-256-XTS.
3. `rsvault on` asks the rsvault service (LocalSystem, installed by the MSI) to unlock the file and serve it as an iSCSI disk on 127.0.0.1, protected by a one-time CHAP secret.
4. Windows' built-in iSCSI initiator connects to it, formats it NTFS the first time, and attaches it as a folder or drive that only you (plus SYSTEM and Administrators) can open.
5. `rsvault off` detaches the volume, stops the server and drops the keys. More in [docs/architecture.md](docs/architecture.md).

## Security

- Protects: a stolen or copied vault file cannot be read without the password (a weak one can be guessed), and other non-administrator accounts cannot open a vault you turned on.
- Does not protect: against an administrator, SYSTEM or malware running as you, or against traces left outside the vault (recent files, thumbnails, swap).
- The data area has no tamper detection, and a few local denial-of-service issues are known.

[SECURITY.md](SECURITY.md) lists what is and is not protected, every known limitation and how to report a vulnerability.

## The Vault window

"Vault" in the Start menu does the everyday tasks without a terminal, on the same vault list as `rsvault`. It ships only in the MSI, from v0.2.0. Click "+ New vault" to make one. Click a locked box and enter its password to turn it on; click an on box to turn it off. The [user guide](docs/guide.md) walks through every task, in the window and on the command line.

**Closing the window leaves vaults on.** Turn them off first if you want them locked. What the window does not wipe from memory is listed in [SECURITY.md](SECURITY.md#known-limitations).

## Automation

Every command takes `--json`, reads the password from stdin with `--password-stdin`, and uses stable exit codes, so scripts and agents can drive rsvault without prompts. See [docs/agents.md](docs/agents.md).

## Licence

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The window embeds the Inter font, under the [SIL Open Font License](assets/fonts/OFL.txt).
