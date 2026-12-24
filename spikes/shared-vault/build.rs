//! Builds `mac/mount-guard.c`, which needs calls that this crate, without `unsafe`, cannot make.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=mac/mount-guard.c");
    let for_macos = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "macos");
    if !for_macos {
        return;
    }
    let guard = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("mount-guard");
    println!("cargo:rustc-env=MOUNT_GUARD={}", guard.display());
    // `cargo check` for macOS also runs on Windows, where there is no such compiler.
    if cfg!(target_os = "macos") {
        let status = Command::new("clang")
            .args(["-O2", "-Wall", "-Werror", "-framework", "DiskArbitration"])
            .args(["-framework", "CoreFoundation", "-framework", "IOKit"])
            .args(["mac/mount-guard.c", "-o"])
            .arg(&guard)
            .status()
            .expect("clang runs");
        assert!(status.success(), "mount-guard.c does not build");
    }
}
