# rsvault

Windows-only Rust tool that creates a password-locked vault file and toggles it on (a normal Windows folder or
drive) or off (only an opaque file left). One crate: library plus the `rsvault` and `rsvault-gui`
binaries. Dual licensed MIT OR Apache-2.0. Repository: https://github.com/ngtongsheng/rsvault.

## Layout
| Path | Holds |
|---|---|
| `src/main.rs`, `src/cli.rs`, `src/output.rs`, `src/console.rs` | the CLI: clap commands, JSON and human output, exit codes, prompts |
| `src/bin/rsvault-gui/` | the Vault window (`rsvault-gui.exe`, egui): view state, screens, dialogs, the vault box, the worker |
| `src/ui/` | `rsvault::ui`: the components the window is built from, with their tokens and the password field; nothing about vaults |
| `examples/gallery/` | every component in every state (`cargo run --example gallery`); never shipped |
| `src/ops/` | status, create, on, off and delete, shared by the CLI and the window; prints and prompts nothing |
| `src/vault/` | vault file format, Argon2id key derivation, AES-256-XTS sectors, page-locked keys |
| `src/iscsi/` | the loopback iSCSI target, including one-way CHAP (`chap.rs`) |
| `src/service.rs`, `src/ipc.rs`, `src/server.rs` | the LocalSystem service, the named-pipe protocol, one target per vault that is on |
| `src/mount.rs`, `src/storage.rs`, `src/volume_acl.rs`, `src/automount.rs` | attach and detach through the Windows initiator (WMI), the volume access list |
| `src/registry.rs` | the per-user list of vaults, `%APPDATA%\rsvault\vaults.toml` |
| `tests/` | `vault.rs`, `loopback.rs`, `cli.rs`, `redteam.rs` (red-team proofs of concept) |
| `scripts/` | `check.sh`, MSI build and install test, benchmark, two-vault run, red-team runner |
| `wix/`, `packaging/winget/` | MSI definition and its install-time script, winget manifest |

## Checks
- `bash scripts/check.sh` before every commit: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test`. Run it in Git Bash, not WSL. Rust comes from `rust-toolchain.toml`; `mise install` fetches it, and
  `mise exec -- bash scripts/check.sh` works when cargo is not on PATH.
- `unsafe` is forbidden crate-wide. Fix lint causes; never silence lints to pass.
- Read the resolved version's docs before using a version-sensitive crate.
- Test crypto, format parsing and transforms. Skip glue.
- Open an issue before adding a dependency or changing the vault format or the CLI contract.

## Safety
- Passwords in tests and scripts are dummy values. Never use a real password or a real vault.
- Test vaults are small (64 MiB or less), live under the temp directory, and mount at temp folders.
- Tests that run the CLI redirect `APPDATA` and `USERPROFILE` to a temp directory so the real vault registry is never read or written.
- Elevated steps (MSI install and uninstall, the service, mounting, `scripts/redteam/run-elevated.ps1`) are for a
  human on a disposable machine. An agent shell cannot elevate and must not try to.

## Docs map
- `README.md`: install and use. `SECURITY.md`: what is and is not protected, known limitations, how to report.
- `docs/install.md`: install, update, uninstall and install problems. `docs/guide.md`: everyday tasks, messages and limits.
- `docs/architecture.md`: how it works. `docs/format.md`: the vault file layout.
- `docs/agents.md`: driving rsvault without a human (`--json`, exit codes).
- `docs/ui.md`: the components and how to add one; pictures of the gallery in `docs/images/`.
- `docs/decisions.md`: behaviour decisions. `docs/debt.md`: known shortcuts. `docs/redteam.md`: the attacker-style review.
- `docs/bench.md`, `docs/bench-owner.md`, `docs/two-vaults-owner.md`, `docs/msi-install-owner.md`: measurements and the
  maintainer-run scripts that need an installed build.
