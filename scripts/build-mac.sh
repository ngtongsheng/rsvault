#!/usr/bin/env bash
# Makes Vault.app and its zip for a Mac with Apple silicon, signed ad hoc, in target/mac. See docs/release.md.
set -euo pipefail
cd "$(dirname "$0")/.."
# A shell under Rosetta would build for Intel.
if [[ "$(uname -m)" != arm64 ]]; then
    exec arch -arm64 /bin/bash scripts/build-mac.sh
fi
# The programs are only run if nobody but their owner can change them.
umask 022

target=aarch64-apple-darwin
root=$(pwd -P)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
[[ -n "$version" ]] || { echo 'no version in Cargo.toml' >&2; exit 1; }

# Panic messages name source files: without the folders, which hold the user's name.
export CARGO_TARGET_DIR="$root/target"
export CARGO_PROFILE_RELEASE_STRIP=symbols
flags=("--remap-path-prefix=$HOME=home" "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
    "--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=rustup" "--remap-path-prefix=$root=vvault")
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; echo "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS
cargo build --release --locked --target "$target" --bins

built="target/$target/release"
out=target/mac
app="$out/Vault.app"
programs="$app/Contents/MacOS"
resources="$app/Contents/Resources"
zip="vvault-$version-aarch64-macos.zip"
rm -rf "$out"
mkdir -p "$programs" "$resources" "$out/vault.iconset"

for name in vvault-gui vvault vvault-mount-guard; do
    install -m 755 "$built/$name" "$programs/$name"
done
# The C compiler's symbols name the folder it put its object file in.
strip "$programs/vvault-mount-guard"

sed "s/@VERSION@/$version/g" packaging/macos/Info.plist >"$app/Contents/Info.plist"
plutil -lint -s "$app/Contents/Info.plist"
install -m 644 LICENSE-MIT LICENSE-APACHE "$resources/"
install -m 644 assets/fonts/OFL.txt "$resources/OFL-Inter.txt"
for size in 16 32 128 256; do
    sips -z "$size" "$size" docs/images/icon.png --out "$out/vault.iconset/icon_${size}x$size.png" >/dev/null
done
cp "$out/vault.iconset/icon_32x32.png" "$out/vault.iconset/icon_16x16@2x.png"
cp "$out/vault.iconset/icon_256x256.png" "$out/vault.iconset/icon_128x128@2x.png"
iconutil -c icns -o "$resources/vault.icns" "$out/vault.iconset"
rm -rf "$out/vault.iconset"

# What is inside first, then the app, whose signature covers it.
for name in vvault vvault-mount-guard; do
    codesign --force --sign - --identifier "io.github.ngtongsheng.$name" "$programs/$name"
done
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"

for program in "$programs"/*; do
    foreign=$(otool -L "$program" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/usr/lib/|/System/Library/)' || true)
    [[ -z "$foreign" ]] || { echo "$program needs more than macOS: $foreign" >&2; exit 1; }
    [[ "$(lipo -archs "$program")" == arm64 ]] || { echo "$program is not for arm64 alone" >&2; exit 1; }
done
if grep -raF -e "$HOME" -e "$root" -e /Users/ -e /var/folders/ "$app" >/dev/null; then
    echo 'the app holds a path of this computer' >&2
    exit 1
fi

ditto -c -k --norsrc --noextattr --noqtn --keepParent "$app" "$out/$zip"
(cd "$out" && shasum -a 256 "$zip" >SHA256SUMS-macos)
echo "$out/$zip"
