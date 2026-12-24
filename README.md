# rsvault

Password-locked vault files for Windows: one encrypted file that appears as a normal folder or drive while it is on, and is only an opaque file when it is off.

> **Beta.** v0.3.0 has had no outside human review, and the vault format and the command line may change before 1.0. Keep backups and do not rely on it for secrets whose loss would be serious. See [SECURITY.md](SECURITY.md) for what it does and does not protect against.

## What it looks like

Create a vault (interactive prompts if you leave out the name, size or password):

```
> rsvault create projects --size 64M --password-stdin
filling 64 MiB with random-looking data ...
created projects: C:\Users\me\rsvault\projects.rsv (64 MiB), mount folder C:\Users\me\rsvault\projects
```

Turn it on. It asks for the password, then opens in Explorer:

```
> rsvault on projects
projects is on at C:\Users\me\rsvault\projects\
```

Turn it off. Only the encrypted file stays:

```
> rsvault off projects
projects is off
```

List your vaults. This capture was taken without the service running, so STATE is `unknown`; with the service it reads `on` or `off`:

```
> rsvault status
NAME      STATE                                                                                 FREE  FILE                              MOUNT
projects  unknown (the rsvault service is not running; install rsvault with the MSI installer)  -     C:\Users\me\rsvault\projects.rsv  C:\Users\me\rsvault\projects\
```

## Install

Windows 11, x64. Tested on Windows 11 only. Locking and unlocking use the Microsoft iSCSI Initiator service that ships with Windows.

- **MSI (recommended).** Download `rsvault-<version>-x86_64.msi` from the [Releases page](https://github.com/ngtongsheng/rsvault/releases) once a release is published. It installs per machine (it asks for administrator approval), puts `rsvault.exe` and the [Vault window](#the-vault-window) (`rsvault-gui.exe`) in `C:\Program Files\rsvault`, adds a Start menu shortcut "Vault", and installs the service that does the mounting. From v0.1.3 it also adds that folder to the system `PATH`, adds you to the local group `rsvault Users` (the elevated install step creates it) and grants your account directly, so there is no sign-out: open a new terminal and run `rsvault`.
  - **v0.1.3 and older** fail with error 1603 unless installed from an admin prompt, so double-click and `winget install` from a normal session do not work. Use v0.1.4 or newer.
  - **Other local accounts** still need the group: an administrator adds each one (`net localgroup "rsvault Users" <account> /add`), and that account signs out and in.
  - **Revoking the installing account:** removing it from `rsvault Users` does not revoke its direct grant. Uninstall or reinstall rsvault.
  - **Repair** drops the direct grant. Access then comes from group membership, which reaches your session at your next sign-in.
  - **Installed as SYSTEM** (for example by a deployment tool): only the group is granted.
  - **Upgrading from 0.1.2 or older** recreates the group. Add any members you added by hand again.
- **Zip.** `rsvault-<version>-x86_64.zip` holds a portable `rsvault.exe` without the service and without the window: it is the command line only. `create` and `status` work, but `on` and `off` need the service from the MSI.
- **winget.** The manifest for `ngtongsheng.rsvault` is in [packaging/winget](packaging/winget). Once the package is accepted into winget, `winget install ngtongsheng.rsvault` installs the same MSI. If winget does not find it, use the MSI above.
- **From source.** See [Build from source](#build-from-source).

### Verify the download

The MSI is not code-signed, so Windows SmartScreen warns when you run it. Check the file before you choose to continue. Each release carries a `SHA256SUMS` file and a GitHub build attestation for the MSI and the zip.

```powershell
Get-FileHash .\rsvault-<version>-x86_64.msi -Algorithm SHA256   # compare with SHA256SUMS
gh attestation verify .\rsvault-<version>-x86_64.msi -R ngtongsheng/rsvault
```

## Quick start

```
rsvault create          # name, size (min 8 MiB), folder, password
rsvault on <name>       # unlock and mount; opens Explorer
rsvault status          # name, state, free space, file, mount point
rsvault off <name>      # unmount; only the encrypted file stays
rsvault delete <name>   # asks for the password, then deletes file, folder and registry entry
```

Vault names are 1 to 32 characters of `a-z`, `0-9` and inner `-`. Pass `--drive R` to `create` to show the vault as a drive letter instead of a folder, `--path` and `--mount` to choose the file and the mount folder, and `--quick` to skip the random fill (faster, but unused space shows as zeros). Run `rsvault <command> --help` for the rest.

## The Vault window

Open "Vault" from the Start menu to do the everyday tasks without a terminal. It works on the same vault list as `rsvault`, and ships only in the MSI, from v0.2.0.

- Each vault is a box. Click a locked box and enter its password to turn it on; click an on box to turn it off.
- **+ New vault** asks in three steps: a name and a size, then a folder or a drive letter, then a password. The size is a number with MB, GB or TB, at least 8 MB. The new file is always filled with random data.
- The `···` menu of a box deletes the vault (with its password) and, while it is on, opens its folder.
- **Closing the window leaves vaults on.** Turn them off first if you want them locked.

If the window does not appear at all, it failed to start: the released build shows no message for that. The `rsvault` command does not depend on the window. What the window does not wipe from memory is listed in [SECURITY.md](SECURITY.md#known-limitations).

## How it works

1. A vault is one file: a 1 MiB header, the encrypted data, and a backup header. The format is in [docs/format.md](docs/format.md).
2. Your password goes through Argon2id to a key that unwraps a random master key (XChaCha20-Poly1305). The data is encrypted with AES-256-XTS.
3. `rsvault on` asks the rsvault service (LocalSystem, installed by the MSI) to unlock the file and serve it as an iSCSI disk on 127.0.0.1, protected by a one-time CHAP secret.
4. Windows' built-in iSCSI initiator connects to it, formats it NTFS the first time, and attaches it as a folder or drive that only you (plus SYSTEM and Administrators) can open.
5. `rsvault off` detaches the volume, stops the server and drops the keys. More in [docs/architecture.md](docs/architecture.md).

## Security

The vault file is useless without the password, and other local accounts cannot read a vault you turned on. An administrator or SYSTEM can, and so can malware running as you. The data area has no tamper detection, and a few local denial-of-service and race issues are known. [SECURITY.md](SECURITY.md) lists what is and is not protected, every known limitation and how to report a vulnerability.

## Automation

Every command takes `--json`, reads the password from stdin with `--password-stdin`, and uses stable exit codes, so scripts and agents can drive rsvault without prompts. See [docs/agents.md](docs/agents.md).

## Build from source

Windows, Rust stable (pinned by `rust-toolchain.toml`; `mise install` fetches it).

```
cargo build --release     # target\release\rsvault.exe and rsvault-gui.exe
bash scripts/check.sh     # fmt, clippy -D warnings, tests
```

`on` and `off` need the service, which only the MSI installs. To build the MSI yourself, run `scripts\install-wix.ps1` once, then `scripts\build-msi.ps1`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The window embeds the Inter font, under the [SIL Open Font License](assets/fonts/OFL.txt).
