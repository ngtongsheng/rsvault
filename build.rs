//! Puts the icon into `vvault-gui.exe`: writes a Windows resource file, which the MSVC linker takes as input.
//! Done here so that no resource compiler or extra crate is needed.

use std::{env, fs, path::PathBuf};

const ICON: &str = "assets/vault.ico";
const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
/// Size of an image's entry in the `.ico` directory; the resource's entry ends in a 2-byte id instead of an offset.
const ICO_ENTRY: usize = 16;

fn main() {
    // Of the target, not of the machine that builds.
    if env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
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
