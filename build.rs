//! For Windows, puts the icon into `vvault-gui.exe`: writes a Windows resource file, which the MSVC linker takes as input.
//! Done here so that no resource compiler or extra crate is needed.
//!
//! For macOS, builds the mount guard with the system's own compiler and puts it next to the programs.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

const ICON: &str = "assets/vault.ico";
const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
/// Size of an image's entry in the `.ico` directory; the resource's entry ends in a 2-byte id instead of an offset.
const ICO_ENTRY: usize = 16;

const GUARD_SOURCE: &str = "src/mac/mount-guard.c";
const GUARD: &str = "vvault-mount-guard";

fn main() {
    // Of the target, not of the machine that builds.
    match env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("windows") => add_icon(),
        Ok("macos") => build_guard(),
        _ => {}
    }
}

fn build_guard() {
    println!("cargo::rerun-if-changed={GUARD_SOURCE}");
    // Checking the Mac code also works on Windows, where there is no such compiler.
    if !cfg!(target_os = "macos") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let programs = out
        .ancestors()
        .find(|folder| folder.ends_with("build"))
        .and_then(Path::parent)
        .expect("OUT_DIR is in the build folder of the profile");
    let guard = programs.join(GUARD);
    let architecture = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    // A new file each time: macOS remembers the signature of a program by its file.
    let new = out.join(GUARD);
    let status = Command::new("/usr/bin/clang")
        .args(["-arch", architecture, "-O2", "-Wall", "-Wextra", "-Werror"])
        .args([
            "-framework",
            "DiskArbitration",
            "-framework",
            "CoreFoundation",
        ])
        .args(["-framework", "IOKit", GUARD_SOURCE, "-o"])
        .arg(&new)
        .status()
        .expect("clang runs; install it with: xcode-select --install");
    assert!(status.success(), "{GUARD_SOURCE} does not build");
    fs::rename(&new, &guard).expect("put the mount guard next to the programs");
}

fn add_icon() {
    println!("cargo::rerun-if-changed={ICON}");
    let ico = fs::read(ICON).expect("read the icon");
    let images = usize::from(u16::from_le_bytes([ico[4], ico[5]]));

    let mut res = Vec::new();
    // Every 32-bit resource file opens with an empty resource.
    push_resource(&mut res, 0, 0, &[]);
    let mut group = ico[..6].to_vec();
    for (id, entry) in (1u16..).zip(ico[6..].as_chunks::<ICO_ENTRY>().0.iter().take(images)) {
        let length = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        push_resource(&mut res, RT_ICON, id, &ico[offset..offset + length]);
        group.extend_from_slice(&entry[..12]);
        group.extend_from_slice(&id.to_le_bytes());
    }
    push_resource(&mut res, RT_GROUP_ICON, 1, &group);

    let path = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("vault.res");
    fs::write(&path, res).expect("write the resource file");
    println!("cargo::rustc-link-arg-bin=vvault-gui={}", path.display());
}

/// Appends one resource with a numeric type and name, padded to the next 4-byte boundary.
fn push_resource(res: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    let length = u32::try_from(data.len()).expect("an icon image is small");
    res.extend_from_slice(&length.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes()); // header size
    for ordinal in [kind, id] {
        res.extend_from_slice(&0xFFFFu16.to_le_bytes());
        res.extend_from_slice(&ordinal.to_le_bytes());
    }
    res.extend_from_slice(&[0; 16]); // versions, flags, language
    res.extend_from_slice(data);
    res.resize(res.len().next_multiple_of(4), 0);
}
