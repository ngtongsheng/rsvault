//! Spike: turns a raw disk image into a vault and back. See `../README.md`.

#[path = "../../../src/block.rs"]
mod block;
#[cfg(any(target_os = "macos", test))]
mod disk_file;
#[cfg(any(target_os = "macos", test))]
mod exfat_metadata;
#[cfg(any(target_os = "macos", test))]
mod guarded_disk;
mod image;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(any(target_os = "macos", test))]
mod mount_listing;
// The whole vault core is borrowed; the spike calls only part of it.
#[allow(dead_code, reason = "shared with the main crate, unchanged")]
#[path = "../../../src/vault/mod.rs"]
mod vault;

use std::error::Error;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use vault::{Fill, KdfParams};
use zeroize::Zeroizing;

const USAGE: &str = "usage: shared-vault import [--dense] <image> <vault>
       shared-vault export <vault> <image>
       shared-vault info <vault>
       shared-vault on [--watcher] [--plain | --diskutil] <vault> <folder>   (macOS, serves until off)
       shared-vault off <folder>   (macOS, no password; also cleans up after a killed server)
on needs a folder inside one that only you can enter, and keeps other accounts out. --plain and --diskutil do not.
The password is the first line of stdin.";

fn password() -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    let password = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty password on stdin",
        ));
    }
    Ok(password)
}

fn import(from: &str, to: &str, fill: Fill) -> Result<(), Box<dyn Error>> {
    image::import(
        Path::new(from),
        Path::new(to),
        password()?.as_bytes(),
        KdfParams::default(),
        fill,
    )
}

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["import", from, to] => import(from, to, Fill::Sparse),
        ["import", "--dense", from, to] => import(from, to, Fill::Random),
        ["export", from, to] => {
            image::export(Path::new(from), Path::new(to), password()?.as_bytes())
        }
        ["info", vault] => {
            let layout = image::layout(Path::new(vault), password()?.as_bytes())?;
            println!("sectors: {}", layout.sectors);
            println!("partition type: {}", layout.partition_type);
            println!("partition start: {}", layout.partition_start);
            println!("filesystem: {}", layout.filesystem);
            Ok(())
        }
        #[cfg(target_os = "macos")]
        ["on", flags @ .., vault, folder] => {
            let mut options = mac::Options::default();
            for flag in flags {
                match *flag {
                    "--watcher" => options.watcher = true,
                    "--plain" => options.attach = mac::Attach::PlainHdiutil,
                    "--diskutil" => options.attach = mac::Attach::PlainDiskutil,
                    _ => return Err(USAGE.into()),
                }
            }
            mac::on(Path::new(vault), Path::new(folder), options, password)
        }
        #[cfg(target_os = "macos")]
        ["off", folder] => mac::off(Path::new(folder)),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
