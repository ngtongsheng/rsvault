# Installing Vault

The short version is in the [README](../README.md#install). This page has the details.

This tool was called rsvault up to v0.3.1. The new installer replaces it and your vault files open as before; to keep your vault list, copy `%APPDATA%\rsvault\vaults.toml` to `%APPDATA%\vvault\` (create the folder if it is not there).

## Requirements

Windows 11, x64. Tested on Windows 11 only. Locking and unlocking use the Microsoft iSCSI Initiator service that ships with Windows. Installing needs administrator approval.

## Install with the MSI

The MSI is the recommended way: it is the only one with the service that turns vaults on and off.

1. Download `vvault-<version>-x86_64.msi` from the [Releases page](https://github.com/ngtongsheng/vvault/releases).
2. [Verify the download](#verify-the-download).
3. Run it. The MSI is not code-signed, so Windows SmartScreen warns. If you have checked the file and want to continue, choose "More info", then "Run anyway".
4. Approve the administrator prompt. There is no setup wizard, only a progress window.
5. Open a new terminal and run `vvault`, or open "Vault" from the Start menu. You do not need to sign out.

It installs per machine and:

- puts `vvault.exe` and the Vault window (`vvault-gui.exe`) in `C:\Program Files\vvault`
- adds the Start menu shortcut "Vault" and installs the service that does the mounting
- adds that folder to the system `PATH`, creates the local group `vvault Users`, adds you to it and also grants your account directly

## Verify the download

Each release carries a `SHA256SUMS` file and a GitHub build attestation for the MSI and the zip. Run either check, or both, in the folder with the download:

```powershell
Get-FileHash .\vvault-<version>-x86_64.msi -Algorithm SHA256   # compare with SHA256SUMS, ignoring letter case
gh attestation verify .\vvault-<version>-x86_64.msi -R ngtongsheng/vvault   # needs the GitHub CLI
```

## Update and uninstall

Turn every vault off and close the Vault window first: update and uninstall stop the vvault service, which serves the vaults that are on.

**Update:** run the newer MSI and approve the administrator prompt. It removes the old version first, and it refuses to replace a newer version with an older one. The `vvault Users` group is kept (coming from rsvault, see [Accounts and access](#accounts-and-access)). The direct grant goes to the account that runs the update; an account that installed earlier then has access only through the group.

**Uninstall:** remove "vvault" in Settings > Apps > Installed apps, or run `msiexec /x .\vvault-<version>-x86_64.msi` with the MSI you installed. It removes the service and its log, the program files, the `PATH` entry, the Start menu shortcut and the `vvault Users` group.

Neither one has a step that touches your vault files or your vault list. To open a vault after uninstalling, install Vault again, and add any other accounts to the group again.

## Zip

`vvault-<version>-x86_64.zip` holds a portable `vvault.exe` without the service and without the window: it is the command line only. `create`, `status` and `delete` work, but `on` and `off` need the service from the MSI. It does not change `PATH`, so run it as `.\vvault.exe` from its folder.

## winget

**Not available yet.** The package `ngtongsheng.vvault` is waiting for review in [winget-pkgs pull request 513996](https://github.com/microsoft/winget-pkgs/pull/513996). The manifest templates are in [packaging/winget](../packaging/winget). Use the MSI.

## Accounts and access

- **Other local accounts** need the group: an administrator adds each one (`net localgroup "vvault Users" <account> /add`), and that account signs out and in.
- **Revoking the installing account:** removing it from `vvault Users` does not revoke its direct grant. Uninstall or reinstall Vault.
- **Repair** drops the direct grant. Access then comes from group membership, which reaches your session at your next sign-in.
- **Installed as SYSTEM** (for example by a deployment tool): only the group is granted.
- **Coming from rsvault:** the group is new, so add other accounts to `vvault Users` again.

## From source

Windows, Rust stable (pinned by `rust-toolchain.toml`; `mise install` fetches it).

```
cargo build --release     # target\release\vvault.exe and vvault-gui.exe
```

`on` and `off` need the service, which only the MSI installs. To build the MSI yourself, run `scripts\install-wix.ps1` once, then `scripts\build-msi.ps1`. The checks to run before a pull request are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## When something goes wrong

**The install fails with error 1603.** v0.1.3 and older fail this way unless installed from an admin prompt, so double-clicking them does not work: use v0.1.4 or newer. With a newer version, write a log and search it for `Return value 3`; the reason is above that line.

```powershell
msiexec /i .\vvault-<version>-x86_64.msi /l*v install.log
```

**`vvault` is not recognised as a command.** Open a new terminal. If that does not help, run `& "C:\Program Files\vvault\vvault.exe"`.

**"the vvault service is not running".** With the zip or a source build, install the MSI. With the MSI, check `Get-Service vvault`, and start it with `Start-Service vvault` in an administrator PowerShell. The service log is in `C:\Program Files\vvault\service\`, which only administrators and SYSTEM can open.

**"only members of vvault Users and the user who installed vvault may use it".** See [Accounts and access](#accounts-and-access).

**The Vault window does not appear.** It failed to start: the released build shows no message for that. The `vvault` command does not depend on the window.
