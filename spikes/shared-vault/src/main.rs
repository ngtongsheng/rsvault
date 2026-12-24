//! Spike: turns a raw disk image into a vault and back. See `../README.md`.

#[path = "../../../src/block.rs"]
mod block;
mod image;
// The whole vault core is borrowed; the spike calls only part of it.
#[allow(dead_code, reason = "shared with the main crate, unchanged")]
#[path = "../../../src/vault/mod.rs"]
mod vault;

use std::error::Error;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use vault::KdfParams;
use zeroize::Zeroizing;

const USAGE: &str = "usage: shared-vault import <image> <vault>
       shared-vault export <vault> <image>
       shared-vault info <vault>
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

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["import", from, to] => image::import(
            Path::new(from),
            Path::new(to),
            password()?.as_bytes(),
            KdfParams::default(),
        ),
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
