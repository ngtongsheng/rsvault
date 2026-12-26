# Releasing

The tag starts `.github/workflows/release.yml`, which builds the Windows files and makes the GitHub release. The Mac
file is built by hand from the same tag, on a Mac with Apple silicon and macOS 27, and added to that release. No hosted
Mac and no Apple account is used.

## Mac file

After the release of the tag exists:

```bash
git fetch origin --tags
git switch --detach v<version>
bash scripts/build-mac.sh
gh release upload v<version> target/mac/vvault-<version>-aarch64-macos.zip target/mac/SHA256SUMS-macos
```

The script makes `Vault.app` with the window, the command and the mount helper, signs it ad hoc and zips it. It stops if
a program needs more than macOS or holds a path of the computer that built it.

## Mac checks

Before the upload, with the app unpacked from the zip:

1. It opens past macOS's warning and shows its icon and the new version.
2. A new vault turns on, shows in Finder, takes a file and turns off.
3. The same vault turns on again and the file is there.
4. `vvault`, through the link below, turns it on and off.
5. A vault that is on still works after sleep and wake.

## Command on a Mac

With `Vault.app` in Applications, this puts `vvault` in `~/.local/bin`, which has to be in `PATH`:

```bash
mkdir -p ~/.local/bin && ln -sf /Applications/Vault.app/Contents/MacOS/vvault ~/.local/bin/vvault
```

`on` runs the programs inside the app only if they belong to the account that asks, or to root, and no other account
can change them. So on a Mac with several accounts, each needs a copy of the app of its own.
