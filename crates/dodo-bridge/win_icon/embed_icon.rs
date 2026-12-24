//! Shared build helper for the GUI and console executables. No Windows SDK required.
use std::io;
#[cfg(not(test))]
use std::{env, fs, path::PathBuf, process::Command};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;

fn record(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    // Numeric type/name, DataVersion, MemoryFlags, neutral language, Version, Characteristics.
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

fn encode(ico: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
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
        // Replace the file offset with the resource ordinal (GRPICONDIRENTRY).
        group.extend(&entry[..12]);
        group.extend(id.to_le_bytes());
    }
    record(&mut res, RT_GROUP_ICON, 1, &group);
    Ok((res, group))
}

#[cfg(not(test))]
pub fn embed() -> io::Result<()> {
    println!("cargo:rerun-if-changed=../dodo-bridge/win_icon/embed_icon.rs");
    println!("cargo:rerun-if-changed=../dodo-bridge/win_icon/AppIcon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let (res, group) = encode(&fs::read("../dodo-bridge/win_icon/AppIcon.ico")?)?;
    let path = out.join("dodo_app_icon.res");
    fs::write(&path, res)?;
    // LookupIconIdFromDirectoryEx expects a group, not the original ICO directory.
    fs::write(out.join("dodo_app_icon.grp"), group)?;
    let link = if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        let obj = out.join("dodo_app_icon.o");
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
                "cannot convert icon resources with windres",
            ));
        }
        obj
    } else {
        path
    };
    println!("cargo:rustc-link-arg-bins={}", link.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ICO: &[u8] = include_bytes!("AppIcon.ico");

    #[test]
    fn win32_res_preserves_every_icon_and_group_ordinal() {
        let (res, group) = encode(ICO).unwrap();
        let word = |i| u16::from_le_bytes([res[i], res[i + 1]]);
        let count = u16::from_le_bytes([ICO[4], ICO[5]]);
        assert_eq!(&group[..6], &ICO[..6]);
        assert_eq!(group.len(), 6 + 14 * count as usize);
        let mut pos = 0;
        for i in 0..=count as usize + 1 {
            let len = u32::from_le_bytes(res[pos..pos + 4].try_into().unwrap()) as usize;
            assert_eq!(
                (word(pos + 4), word(pos + 8), word(pos + 12)),
                (32, 0xffff, 0xffff)
            );
            let data = &res[pos + 32..pos + 32 + len];
            let expected = if i == 0 {
                assert!(data.is_empty());
                (0, 0)
            } else if i > count as usize {
                assert_eq!(data, group);
                (14, 1)
            } else {
                let file = 6 + (i - 1) * 16;
                let grp = 6 + (i - 1) * 14;
                assert_eq!(&group[grp..grp + 12], &ICO[file..file + 12]);
                assert_eq!(&group[grp + 12..grp + 14], &(i as u16).to_le_bytes());
                let offset =
                    u32::from_le_bytes(ICO[file + 12..file + 16].try_into().unwrap()) as usize;
                assert_eq!(data, &ICO[offset..offset + len]);
                (3, i as u16)
            };
            assert_eq!((word(pos + 10), word(pos + 14)), expected);
            pos += 32 + len.next_multiple_of(4);
        }
        assert_eq!(pos, res.len());
    }

    #[test]
    fn rejects_truncated_icon() {
        for size in [0, 5, 20, ICO.len() - 1] {
            assert!(encode(&ICO[..size]).is_err());
        }
    }
}
