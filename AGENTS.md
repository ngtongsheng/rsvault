# Vault

Rust tool that creates a password-locked vault file and toggles it on (a normal Windows folder or
drive) or off (only an opaque file left). Works on Windows; on a Mac the command line works, the window does not yet. One crate: library plus the `vvault` and `vvault-gui`
binaries. Dual licensed MIT OR Apache-2.0. Repository: https://github.com/ngtongsheng/vvault.

## Layout
| Path | Holds |
|---|---|
| `src/main.rs`, `src/cli.rs`, `src/output.rs`, `src/console.rs` | the CLI: clap commands, JSON and human output, exit codes, prompts |
| `src/bin/vvault-gui/` | the Vault window (`vvault-gui.exe`, egui): view state, screens, dialogs, the vault box, the worker |
| `src/ui/` | `vvault::ui`: the components the window is built from, with their tokens and the password field; nothing about vaults |
| `examples/gallery/` | every component in every state (`cargo run --example gallery`); never shipped |
| `src/ops/` | status, create, on, off and delete, shared by the CLI and the window; prints and prompts nothing |
| `src/vault/` | vault file format, Argon2id key derivation, AES-256-XTS sectors, page-locked keys |
| `src/iscsi/` | the loopback iSCSI target, including one-way CHAP (`chap.rs`); used on Windows, plain TCP, so its tests run on both |
| `src/windows/platform.rs`, `src/mac/platform.rs` | the same functions for each system: home and app folder, on, off, what is on, the file manager. `ops` calls only these, as `crate::platform` |
| `src/windows/`: `service.rs`, `ipc.rs`, `server.rs` | the LocalSystem service, the named-pipe protocol, one target per vault that is on |
| `src/windows/`: `mount.rs`, `storage.rs`, `volume_acl.rs`, `automount.rs`, `saved_settings.rs` | attach and detach through the Windows initiator (WMI), the volume access list, settings that are put back |
| `src/mac/`: `server_client.rs`, `server.rs`, `opening.rs`, `run_folder.rs`, `served_file.rs`, `closing_note.rs` | on and off, the process that serves one vault, the order of opening, what a running vault leaves on disk, what the owner is told later |
| `src/mac/`: `guarded_disk.rs`, `mount_guard.rs`, `mount-guard.c`, `private_folder.rs` | what keeps other accounts out of an open vault; run `scripts/mac/privacy.sh` after a change to these |
| `src/registry.rs` | the per-user list of vaults, `%APPDATA%\vvault\vaults.toml` or `~/Library/Application Support/vvault/vaults.toml` |
| `tests/` | `vault.rs`, `loopback.rs`, `cli.rs`, `redteam.rs` (red-team proofs of concept), `mac_mount.rs` (real mounts on a Mac: `cargo test --test mac_mount -- --ignored`) |
| `scripts/` | `check.sh`, MSI build and install test, benchmark, two-vault run, red-team runner; `mac/` attacks an open vault from a second account |
| `wix/`, `packaging/winget/` | MSI definition and its install-time script, winget manifest |

## Checks
- `bash scripts/check.sh` before every commit: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test`. On Windows run it in Git Bash, not WSL. Rust comes from `rust-toolchain.toml`; `mise install` fetches it, and
  `mise exec -- bash scripts/check.sh` works when cargo is not on PATH.
- `cfg` for a system goes on modules and items where the two meet, not inside functions. A test that needs one system is
  gated with its module. On a Mac, `cargo clippy --all-targets --target x86_64-pc-windows-msvc` finds most Windows
  errors; CI runs the Windows tests and type-checks the Mac code.
- `unsafe` is forbidden crate-wide. Fix lint causes; never silence lints to pass.
- Read the resolved version's docs before using a version-sensitive crate.
- Test crypto, format parsing and transforms. Skip glue.
- Open an issue before adding a dependency or changing the vault format or the CLI contract.

## Safety
- Passwords in tests and scripts are dummy values. Never use a real password or a real vault.
- Test vaults are small (64 MiB or less), live under the temp directory, and mount at temp folders.
- Tests that run the CLI redirect `APPDATA`, `USERPROFILE` and `HOME` to a temp directory so the real vault registry is never read or written.
- Elevated steps (MSI install and uninstall, the service, mounting, `scripts/redteam/run-elevated.ps1`) are for a
  human on a disposable machine. An agent shell cannot elevate and must not try to.

## Docs map
- `README.md`: install and use. `SECURITY.md`: what is and is not protected, known limitations, how to report.
- `docs/install.md`: install, update, uninstall and install problems. `docs/guide.md`: everyday tasks, messages and limits.
- `docs/architecture.md`: how it works. `docs/format.md`: the vault file layout.
- `docs/agents.md`: driving Vault without a human (`--json`, exit codes).
- `docs/ui.md`: the components and how to add one; pictures of the gallery in `docs/images/`.
- `docs/decisions.md`: behaviour decisions. `docs/debt.md`: known shortcuts. `docs/redteam.md`: the attacker-style review.
- `docs/bench.md`, `docs/bench-owner.md`, `docs/two-vaults-owner.md`, `docs/msi-install-owner.md`: measurements and the
  maintainer-run scripts that need an installed build.
