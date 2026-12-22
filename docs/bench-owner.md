# Benchmark: encrypted vault throughput

`scripts/bench.ps1` times a 4 GiB random file copied (flushed to disk) into and out of a 10 GiB vault, against the same
copy in a plain temp folder, and compares the SHA-256 of the file read back. Results go in `docs/bench.md`.

## Needs

- The MSI installed and the `rsvault` service running (`docs/msi-install-owner.md`). Your account must be in the
  `rsvault Users` group and signed in again since it was added. The script uses `C:\Program Files\rsvault\rsvault.exe`,
  so the numbers are for the installed build, not the working tree.
- A normal PowerShell window, not elevated.
- Port 3260 free (the script stops if it is in use; turn off any vault that is on), 30 GiB free on the temp drive.
- Heavy disk users (downloads, games, sync) closed, so runs compare.

## Run

From the repo root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench.ps1
```

The script creates vault `bench02` in `%TEMP%\rsvault-bench` (mounted at `%TEMP%\rsvault-bench-mnt`) with the
dummy password `dummy` piped through `--password-stdin`, runs the four timings, turns the vault off and deletes it.
It backs up `%APPDATA%\rsvault\vaults.toml` first and restores it afterwards. A good run ends with four
`RESULT ... MiB/s` lines, `RESULT integrity: sha256 matches` and `done`. The log is `%TEMP%\rsvault-bench-owner.log`.

## Cleanup

Only if the script said nothing was deleted, or a later run says `exists from an earlier run`. Stop at the first
line that fails: the files must not be deleted while the vault is mounted.

1. `& "C:\Program Files\rsvault\rsvault.exe" off bench02`
2. `Copy-Item "$env:TEMP\rsvault-bench\vaults.toml.before" "$env:APPDATA\rsvault\vaults.toml"` (if that backup does
   not exist, there was no registry before the run: delete `vaults.toml` instead)
3. `[IO.Directory]::Delete("$env:TEMP\rsvault-bench-mnt")` (removes the folder only if it is empty)
4. `Remove-Item -Recurse "$env:TEMP\rsvault-bench"`
