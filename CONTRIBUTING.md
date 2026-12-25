# Contributing to Vault

Vault runs on Windows. Build and test on Windows with Rust stable (pinned by `rust-toolchain.toml`; `mise install` gets it).

## Before a pull request

Run the full check in Git Bash, not WSL:

```
bash scripts/check.sh
```

It runs `cargo fmt --check`, `cargo clippy -D warnings` and `cargo test`. If cargo is not on your PATH, prefix with `mise exec --`.

## Rules

- `unsafe` is forbidden crate-wide. Fix the cause of a lint; do not silence lints to pass checks.
- Open an issue before adding a dependency.
- Open an issue before changing the vault format or the CLI contract.

## Which tests run where

- `cargo test` runs everywhere.
- `scripts/msi-install-test.ps1` starts from a normal PowerShell window and asks for UAC approval to install and uninstall the MSI. `scripts/redteam/run-elevated.ps1` needs an elevated Windows PowerShell 5.1 window, a `vvault` MSI at `target\redteam\baseline.msi` (an rsvault release does not work as a baseline) and the MSI of this version from `scripts/build-msi.ps1`. Both scripts change the machine (service, local group, local accounts): prefer a disposable test machine. The red-team runner removes an installed Vault only when every vault is off and installs the baseline MSI at the end; after an interrupted run, start it again with `-Cleanup`.
- `scripts/bench.ps1` and `scripts/two-vaults.ps1` need the MSI installed and run from a normal window; see `docs/bench-owner.md` and `docs/two-vaults-owner.md`.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md#reporting-a-vulnerability) says, not in a public issue.

## Licence

Vault is dual licensed under MIT OR Apache-2.0. Under Apache-2.0 section 5, any contribution you intentionally submit is licensed under the same terms, without additional terms or conditions, unless you state otherwise.
