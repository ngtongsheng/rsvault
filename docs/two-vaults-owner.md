# Two vaults on at once

`scripts/two-vaults.ps1` proves that two vaults can be on together on the real iSCSI initiator: each serves its own
file, turning one off leaves the other readable, a second `off` answers "not on", and no 127.0.0.1 portal is left once
both are off.

## Needs

- The MSI installed and the `vvault` service running (`docs/msi-install-owner.md`). Your account must be in the
  `vvault Users` group and signed in again since it was added. The script uses `C:\Program Files\vvault\vvault.exe`.
- A normal PowerShell window, not elevated.
- No vault on (the script stops if one is).
- One UAC prompt at the end: `Get-IscsiTargetPortal` needs admin, so the portal check runs in an elevated helper.

## Run

From the repo root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\two-vaults.ps1
```

The script creates two 32 MiB vaults, `two-a` and `two-b`, in `%TEMP%\vvault-two` (mounted at
`%TEMP%\vvault-two-a-mnt` and `%TEMP%\vvault-two-b-mnt`), with the dummy password `dummy` piped through
`--password-stdin`. Steps:

1. Turn both on and write an 8 MiB random file into each. `status` must show both on.
2. `off two-b`, then re-hash the file in `two-a`. A second `off two-b` must answer "not on" and `two-a` must still match.
3. `off two-a`, `on two-a`, hash again, `off two-a`. Then check that no 127.0.0.1 portal is left.
4. Delete the vaults and test files. `%APPDATA%\vvault\vaults.toml` is backed up first and restored afterwards.

A good run ends with these lines, then `done`. The log is `%TEMP%\vvault-two-vaults-owner.log`.

```
RESULT both vaults on: mounting worked with the folder handle held
RESULT hash both on : two-a matches
RESULT hash both on : two-b matches
RESULT status: both vaults on
RESULT hash after off two-b : two-a matches
RESULT second off two-b: not on
RESULT hash after second off two-b : two-a matches
RESULT hash after on again : two-a matches
RESULT portals left: 0
```

A failed run has a `FAILED:` line.

## Cleanup

Only if the script said nothing was deleted, or a later run says `exists from an earlier run`. Stop at the first
line that fails: the files must not be deleted while a vault is mounted.

1. `& "C:\Program Files\vvault\vvault.exe" off two-a`, then the same with `two-b`
2. `Copy-Item "$env:TEMP\vvault-two\vaults.toml.before" "$env:APPDATA\vvault\vaults.toml"` (if that backup does
   not exist, there was no registry before the run: delete `vaults.toml` instead)
3. `[IO.Directory]::Delete("$env:TEMP\vvault-two-a-mnt")` and the same for `vvault-two-b-mnt` (removes a folder only
   if it is empty)
4. `Remove-Item -Recurse "$env:TEMP\vvault-two"`
