# MSI install test (maintainer run)

Runs the built rsvault MSI end to end from normal PowerShell: install, service/group/ACL checks, an 8 MiB dummy vault
create/on/status/off/delete in an isolated temp environment, second local account denied before `rsvault Users`
membership and allowed after, then uninstall.

Since v0.1.3 the installing user is also granted directly and can run `rsvault` without signing out. This script still
checks the group path, so it keeps the sign-in between its two phases; `scripts\sandbox-install-test.ps1` is the test
of the no-sign-out path.

The install step creates `rsvault Users`. This script installs with an elevated `msiexec`, so it does not cover a
launch from a normal session (v0.1.3 and older fail there with error 1603, unless installed from an admin prompt);
`scripts\sandbox-install-test.ps1` does.

## Before you start

- Use a normal PowerShell window, **not** "Run as administrator".
- Safety: dummy passwords only (the script pipes `dummy` as the vault password; never use a real password); the test
  vault is 8 MiB under `%TEMP%` with isolated `APPDATA`/`USERPROFILE`; the script never touches real user vaults or
  the real registry.
- Build the MSI if needed: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-msi.ps1` (expects
  `target\wix\rsvault-0.3.1-x86_64.msi`).
- **Service from an earlier development build:** if `sc.exe qc rsvault` shows `--app-dir`, remove the old
  service first from normal PowerShell and accept its UAC prompt:

  ```powershell
  & "C:\Program Files\rsvault\rsvault.exe" uninstall
  ```

  The script detects a legacy/foreign `rsvault` service and stops with this instruction instead of installing over it.
- **Second local account:** create one if you have not already: Settings > Accounts > Other users > Add account >
  "I don't have this person's sign-in info" > "Add a user without a Microsoft account". Use any local name (for
  example `rsvault-probe`), a dummy password, and do **not** add it to Administrators. Keep the local name and dummy
  password ready.
- Run from the repository root (a relative `-Msi` resolves against the repo).

## Run

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\msi-install-test.ps1 -Msi target\wix\rsvault-0.3.1-x86_64.msi
```

UAC prompts: MSI install, adding the second account to `rsvault Users` (and removing it first if it was already a
member), MSI uninstall. Accept them. The script prompts once with `Get-Credential` for the second local account: enter
its local name (for example `.\rsvault-probe`) and its dummy password. The password is used only in memory for Win32
`LogonUser` and impersonation; it is never stored or logged.

**Two phases:** Windows only adds the new `rsvault Users` membership to your logon token at the next sign-in, so the
first run installs the MSI, checks the service/files/group and stops with a `phase 1 complete` / `RERUN AFTER SIGN-IN`
line, leaving the MSI installed. Sign out of Windows and sign back in, then run the same command again in a normal
PowerShell window: it resumes (no reinstall) with the marker ACL check, dummy vault smoke, second-account gate and
uninstall. If a later run fails, the script uninstalls the MSI (UAC prompt) for cleanup.

## Log and expected RESULT lines

Log: `%TEMP%\rsvault-msi-install-test.log` (appended across the two runs; delete it before a fresh full test; msiexec
logs: `%TEMP%\rsvault-msi-install.log` and `%TEMP%\rsvault-msi-uninstall.log`). A good two-run test contains these
RESULT lines across the log (SIDs, ACL rights and status JSON vary) and ends with `done`:

```
RESULT MSI install: exit 0
RESULT service rsvault: Running, StartMode Auto, account LocalSystem, binPath has service --group-sid S-1-...
RESULT files: rsvault.exe and allowed-user present in C:\Program Files\rsvault
RESULT group rsvault Users: exists (SID S-1-...), contains installing user
RESULT marker allowed-user ACL: rsvault Users (SID S-1-...) granted Read...
RESULT dummy vault create: smoke ok, 8 MiB quick
RESULT dummy vault on: smoke on in status
RESULT dummy vault mount: folder and marker file visible while on
RESULT dummy vault off: smoke off in status
RESULT dummy vault delete: smoke ok
RESULT second account denied before group add: pipe access denied
RESULT second account added to rsvault Users
RESULT second account status reply allowed after group add: {"status":[]}
RESULT MSI uninstall: exit 0
RESULT service rsvault gone after uninstall
RESULT folder Program Files\rsvault gone after uninstall
RESULT group rsvault Users gone after uninstall
done
```

## Interactive sign-in fallback

If the script logs that `LogonUser` is unavailable and asks you to probe interactively, Windows is blocking
programmatic logon for that account. Sign in as the second account in another session and run the probe shown on
screen (normal PowerShell):

```powershell
$pipe = New-Object IO.Pipes.NamedPipeClientStream('.', 'rsvault', [IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$w = New-Object IO.StreamWriter($pipe); $w.AutoFlush = $true
$w.WriteLine('{"op":"status"}')
$r = New-Object IO.StreamReader($pipe)
$r.ReadLine()
```

Before the group add, expect access denied (or a reply saying only members of rsvault Users and the user who installed rsvault may use it). After the
group add, sign out and back in as the second account (a fresh logon token is needed) and expect `{"status":[]}`. Answer
the script's `y`/`n` prompts. Dummy account only.

## Then

Read `%TEMP%\rsvault-msi-install-test.log`. A failed run has a `FAILED:` line;
the script attempts elevated MSI uninstall cleanup if the MSI is still installed. If the MSI remains installed, remove
it from normal PowerShell and accept UAC:

```powershell
msiexec.exe /x target\wix\rsvault-0.3.1-x86_64.msi /qn
```

The script deletes its isolated temp root automatically; it only creates and removes paths under `%TEMP%`.
