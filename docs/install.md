# Installing rsvault

The short version is in the [README](../README.md#install). This page has the details.

## Requirements

Windows 11, x64. Tested on Windows 11 only. Locking and unlocking use the Microsoft iSCSI Initiator service that ships with Windows. Installing needs administrator approval.

## Install with the MSI

The MSI is the recommended way: it is the only one with the service that turns vaults on and off.

1. Download `rsvault-<version>-x86_64.msi` from the [Releases page](https://github.com/ngtongsheng/rsvault/releases).
2. [Verify the download](#verify-the-download).
3. Run it. The MSI is not code-signed, so Windows SmartScreen warns. If you have checked the file and want to continue, choose "More info", then "Run anyway".
4. Approve the administrator prompt. There is no setup wizard: only a progress window.
5. Open a new terminal and run `rsvault`, or open "Vault" from the Start menu. There is no sign-out.

It installs per machine and:

- puts `rsvault.exe` and the Vault window (`rsvault-gui.exe`) in `C:\Program Files\rsvault`
- adds the Start menu shortcut "Vault" and installs the service that does the mounting
- from v0.1.3, adds that folder to the system `PATH`, creates the local group `rsvault Users`, adds you to it and also grants your account directly

## Verify the download

Each release carries a `SHA256SUMS` file and a GitHub build attestation for the MSI and the zip. Run either check, or both, in the folder with the download:

```powershell
Get-FileHash .\rsvault-<version>-x86_64.msi -Algorithm SHA256   # compare with SHA256SUMS, ignoring letter case
gh attestation verify .\rsvault-<version>-x86_64.msi -R ngtongsheng/rsvault   # needs the GitHub CLI
```

## Update and uninstall

Turn every vault off and close the Vault window first: update and uninstall stop the rsvault service, which serves the vaults that are on.

**Update:** run the newer MSI and approve the administrator prompt. It removes the old version first, and it refuses to replace a newer version with an older one. The `rsvault Users` group is kept (but see [upgrades from 0.1.2 or older](#accounts-and-access)). The direct grant goes to the account that runs the update; an account that installed earlier then has access only through the group.

**Uninstall:** remove "rsvault" in Settings > Apps > Installed apps, or run `msiexec /x .\rsvault-<version>-x86_64.msi` with the MSI you installed. It removes the service and its log, the program files, the `PATH` entry, the Start menu shortcut and the `rsvault Users` group.

Neither one has a step that touches your vault files or your vault list. To open a vault after uninstalling, install rsvault again, and add any other accounts to the group again.

## Zip

`rsvault-<version>-x86_64.zip` holds a portable `rsvault.exe` without the service and without the window: it is the command line only. `create` and `status` work, but `on` and `off` need the service from the MSI. It does not change `PATH`, so run it as `.\rsvault.exe` from its folder.

## winget

**Not available yet.** The package `ngtongsheng.rsvault` is waiting for review in [winget-pkgs pull request 513996](https://github.com/microsoft/winget-pkgs/pull/513996). The manifest templates are in [packaging/winget](../packaging/winget). Use the MSI.

## Accounts and access

- **Other local accounts** need the group: an administrator adds each one (`net localgroup "rsvault Users" <account> /add`), and that account signs out and in.
- **Revoking the installing account:** removing it from `rsvault Users` does not revoke its direct grant. Uninstall or reinstall rsvault.
- **Repair** drops the direct grant. Access then comes from group membership, which reaches your session at your next sign-in.
- **Installed as SYSTEM** (for example by a deployment tool): only the group is granted.
- **Upgrading from 0.1.2 or older** recreates the group. Add any members you added by hand again.

## From source

Windows, Rust stable (pinned by `rust-toolchain.toml`; `mise install` fetches it).

```
cargo build --release     # target\release\rsvault.exe and rsvault-gui.exe
```

`on` and `off` need the service, which only the MSI installs. To build the MSI yourself, run `scripts\install-wix.ps1` once, then `scripts\build-msi.ps1`. The checks to run before a pull request are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## When something goes wrong

**The install fails with error 1603.** v0.1.3 and older fail this way unless installed from an admin prompt, so double-click and `winget install` from a normal session do not work: use v0.1.4 or newer. With a newer version, write a log and search it for `Return value 3`; the reason is above that line.

```powershell
msiexec /i .\rsvault-<version>-x86_64.msi /l*v install.log
```

**`rsvault` is not recognised as a command.** Open a new terminal. If that does not help, run `& "C:\Program Files\rsvault\rsvault.exe"`.

**"the rsvault service is not running".** With the zip or a source build, install the MSI. With the MSI, check `Get-Service rsvault`, and start it with `Start-Service rsvault` in an administrator PowerShell. The service log is in `C:\Program Files\rsvault\service\`, which only administrators and SYSTEM can open.

**"only members of rsvault Users and the user who installed rsvault may use it".** See [Accounts and access](#accounts-and-access).

**The Vault window does not appear.** It failed to start: the released build shows no message for that. The `rsvault` command does not depend on the window.
