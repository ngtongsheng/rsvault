# Vault for agents

Drive `vvault` without a human. Non-interactive commands use `--json` for machine output and stable exit codes;
`--password-stdin` supplies passwords, and `--yes` confirms deletion.

## Which command

| Command | Use | Notes |
|---|---|---|
| `vvault status --json` | List registered vaults and whether they are on | Safe to run anytime; no input needed. |
| `vvault create <name> --size 8M --password-stdin --json` | Create and register a vault | Non-interactive needs `<name>`, `--size` and `--password-stdin`. Optional: `--quick`, `--path`, `--mount`, `--drive`. |
| `vvault add <file> --json` | Register a vault file that is already there, such as one made on another computer | No password. Optional: `--name`. |
| `vvault on <name> --password-stdin --json` | Unlock a vault and mount it | Needs the running vvault service. Does not open Explorer with `--json` or no TTY. |
| `vvault off <name> --json` | Unmount a vault and stop serving it | Needs the running vvault service. |
| `vvault delete <name> --yes --password-stdin --json` | Verify password, turn off if on, remove folder, file and registry entry | Destructive. Only when the owner asked. |

All commands accept the global `--json` flag before or after the subcommand.

## Kinds of vault and systems

A `shared` vault opens on Windows and on a Mac; an `ntfs` vault only on Windows.

- `create --shared` makes a shared vault, of at least `32M`. Without it Windows makes an NTFS vault. On a Mac every
  new vault is shared, so the option changes nothing there.
- On a Mac there is no service and there are no drive letters: `create --drive` fails with `other` (exit `1`), the
  default folder is `~/vvault`, the list is in `~/Library/Application Support/vvault`, and `on` and `off` need no
  install. The `vvault-mount-guard` program must sit next to `vvault`.
- On a Mac, `add`, `on` and `delete` refuse an NTFS vault with `other` (exit `1`), before reading a password.
- `add` reads only the file's header. The vault appears in `<default folder>/<name>`. The name is the file's name
  without its extension, or `--name`. A file that is not a whole vault fails with `other`, a missing one with
  `not_found` (exit `3`), and a name or file that is listed already with `conflict` (exit `6`). Without a TTY or with
  `--json` a missing `<file>` fails with `input_needed`.

## Install

Vault has no self-install commands. On Windows the service, the local group `vvault Users` and the marker file
ACL come from the per-machine MSI installer. Installing or uninstalling the MSI is an owner action (it needs UAC);
agents do not run it. The release zip is a portable `vvault.exe` without the service: `create`, `status` and `delete` work,
`on` and `off` need the service installed by the MSI. Only members of `vvault Users`
and, from v0.1.3, the account that installed the MSI can use the service.

## Non-interactive rules

- Interactive only when stdin is a TTY and `--json` is not set.
- With `--json` or a non-TTY stdin, Vault never prompts. Missing input fails with exit `7` and code
  `input_needed`; the message names the missing argument or flag (`<name>`, `--size`, `--password-stdin`, `--yes`).
- `--json` produces one JSON document on stdout for success, or one JSON error document on stderr; stdout is empty
  on error. Without `--json` output and errors are human text.
- `--json` and non-TTY runs skip opening and closing Explorer.
- `create` defaults the vault folder to `%USERPROFILE%\vvault` when neither `--path` nor `--mount` is given.
  Non-interactive `create` requires `--size`; there is no default size.
- `create` with `--password-stdin` reads one password line and skips the repeat prompt. `--password-stdin` also works
  on a TTY.
- `delete` without a TTY requires `<name>` and `--yes`, plus `--password-stdin` when the vault file exists.

## `--password-stdin`

The password is one line on stdin; trailing CR/LF is stripped and an empty password is rejected with
`input_needed` (exit `7`). Read it from the owner's secret store and pipe it directly; never pass a password as an
argument or environment variable. `create` takes at most 8192 bytes and fails over that with `other` (exit `1`).

PowerShell:

```powershell
# secret-store is a placeholder for the owner's secret-store CLI.
& secret-store read vvault/t1 |
  vvault create t1 --size 8M --quick --password-stdin --json
```

bash:

```bash
# secret-store is a placeholder for the owner's secret-store CLI.
secret-store read vvault/t1 |
  vvault create t1 --size 8M --quick --password-stdin --json
```

## JSON success shapes

Every success is one object on stdout with `"ok":true` and `"command"` set to the subcommand name.

```json
{"ok":true,"command":"create","name":"t1","file":"C:\\Users\\me\\vvault\\t1.rsv","mount":"C:\\Users\\me\\vvault\\t1","drive":null,"size_bytes":8388608}
{"ok":true,"command":"add","name":"t1","file":"D:\\t1.rsv","mount":"C:\\Users\\me\\vvault\\t1","kind":"shared","size_bytes":33554432}
{"ok":true,"command":"on","name":"t1","path":"C:\\Users\\me\\vvault\\t1\\"}
{"ok":true,"command":"off","name":"t1"}
{"ok":true,"command":"delete","name":"t1"}
{"ok":true,"command":"status","vaults":[]}
{"ok":true,"command":"status","vaults":[{"name":"t1","state":"off","free_bytes":null,"file":"C:\\Users\\me\\vvault\\t1.rsv","file_missing":false,"mount":"C:\\Users\\me\\vvault\\t1\\","kind":"ntfs"}]}
```

Field details:

- `create`: `name`, `file`, `mount` are strings, `drive` is `null` or one uppercase letter, `size_bytes` is the
  usable size in bytes.
- `on`: `path` is the mount access path; a drive letter ends like `R:\`, a folder path ends with `\`.
- `status`: each vault has `name`, `state` (`on`, `off` or `unknown`), `free_bytes` (integer or `null`), `file`,
  `file_missing` (boolean) and `mount` (access path, like `on`).
- `status`: each vault also has `kind`: `"ntfs"`, `"shared"`, or `null` when the file is missing or its header cannot
  be read. The human table has it in the last column, `KIND`.
- `add`: `name`, `file`, `mount` are strings, `kind` is `"ntfs"` or `"shared"`, `size_bytes` is the usable size in
  bytes.

## JSON error shape

On error with `--json`, stderr gets exactly:

```json
{"ok":false,"error":{"code":"not_found","message":"vault registry: no vault named \"nosuch\""}}
```

`code` is one of the error codes below. stdout is empty.

## Exit codes

| Exit | `code` | Meaning |
|---|---|---|
| 0 | — | Success. |
| 1 | `other` | Other error (I/O, invalid value, unexpected failure). |
| 2 | `usage` | Command-line usage error from argument parsing; clap prints its own text, not JSON. |
| 3 | `not_found` | Unknown vault name or missing vault/file. |
| 4 | `wrong_password` | Password did not unlock the vault (or the header was tampered with). |
| 5 | `service_unavailable` | vvault service is not running or its pipe cannot be reached. |
| 6 | `conflict` | Vault already exists, is already on, mount folder is not empty, or duplicate registry entry. |
| 7 | `input_needed` | Required input/flag missing in non-interactive mode, or empty `--password-stdin` input. |

## Safety for agents

- Never run `delete` unless the owner explicitly asked; `--yes` is the destructive confirmation.
- Tests use dummy passwords, vaults under 64 MiB, unique temp `APPDATA` and `USERPROFILE` directories, and never
  touch real user vaults.
- Installing or uninstalling the MSI triggers UAC; leave it to the owner.
- Do not expect Explorer windows or prompts in `--json`/non-TTY mode.

## What needs the service

- `on` and `off` need the vvault service installed by the MSI and running; otherwise expect
  `service_unavailable` (exit `5`).
- `status` works without the service but reports each vault's `state` as `unknown` and `free_bytes` as `null`.
- `delete` verifies the password locally, then asks the service to turn off a vault that is on, and locally deletes
  the mount folder, file and registry entry. A mount folder with files in it fails with `conflict` (exit `6`) and
  nothing is deleted.
- `create` is local (registry and vault file only) and does not need the service.
