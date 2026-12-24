// Embed Dodo Plus `AppIcon.ico` and `asInvoker` UAC manifest into Windows
// installer binaries without requiring a Windows SDK on cross-compile hosts.

use std::{env, fs, io, path::PathBuf, process::Command};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_MANIFEST: u16 = 24;

const AS_INVOKER_MANIFEST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#;

fn record(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for word in [
        0xffff,
        kind,
        0xffff,
        id,
        0,
        0,
        if kind == 0 { 0 } else { 0x1030 },
        0,
        0,
        0,
        0,
        0,
    ] {
        out.extend(word.to_le_bytes());
    }
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn encode(ico: &[u8], include_manifest: bool) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid AppIcon.ico");
    let header = ico.get(..6).ok_or_else(invalid)?;
    let count = u16::from_le_bytes([header[4], header[5]]);
    if header[..4] != [0, 0, 1, 0] || count == 0 {
        return Err(invalid());
    }
    let end = 6 + usize::from(count) * 16;
    let directory = ico.get(6..end).ok_or_else(invalid)?;
    let mut group = header.to_vec();
    let mut res = Vec::new();
    record(&mut res, 0, 0, &[]);
    for (id, entry) in (1..=count).zip(directory.chunks_exact(16)) {
        let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..].try_into().unwrap()) as usize;
        if len == 0 || offset < end {
            return Err(invalid());
        }
        let image = ico
            .get(offset..)
            .and_then(|b| b.get(..len))
            .ok_or_else(invalid)?;
        record(&mut res, RT_ICON, id, image);
        group.extend(&entry[..12]);
        group.extend(id.to_le_bytes());
    }
    record(&mut res, RT_GROUP_ICON, 1, &group);
    if include_manifest {
        record(&mut res, RT_MANIFEST, 1, AS_INVOKER_MANIFEST);
    }
    Ok(res)
}

pub fn embed_installer_resources() -> io::Result<()> {
    println!("cargo:rerun-if-changed=../res_embed.rs");
    println!("cargo:rerun-if-changed=../../AppIcon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let is_msvc = target_env == "msvc";
    if is_msvc {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='asInvoker' uiAccess='false'");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let res = encode(&fs::read("../../AppIcon.ico")?, !is_msvc)?;
    let path = out.join("dodo_installer_res.res");
    fs::write(&path, res)?;
    let link = if target_env == "gnu" {
        let obj = out.join("dodo_installer_res.o");
        let target = env::var("TARGET").expect("Cargo TARGET");
        let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("Cargo target arch");
        let mut converted = false;
        for tool in [
            format!("{arch}-w64-mingw32-windres"),
            format!("{target}-windres"),
            "windres".into(),
        ] {
            match Command::new(&tool)
                .args(["-J", "res", "-O", "coff"])
                .arg(&path)
                .arg(&obj)
                .status()
            {
                Ok(status) if status.success() => {
                    converted = true;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                result => println!("cargo:warning={tool} failed: {result:?}"),
            }
        }
        if !converted {
            return Err(io::Error::other(
                "cannot convert installer resources with windres",
            ));
        }
        obj
    } else {
        path
    };
    println!("cargo:rustc-link-arg-bins={}", link.display());
    Ok(())
}
