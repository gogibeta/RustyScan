#![allow(dead_code)]
use super::*;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};

pub fn roots() -> [PathBuf; 2] {
    ["Downloads", "Desktop"].map(|n| home("USERPROFILE").join(n))
}
pub fn eligible(p: &Path) -> bool {
    roots().iter().any(|d| Some(d.as_path()) == p.parent()) && !file(p).ends_with(".lshold")
}
pub fn change(p: &Path, expected: &str, restore: bool) -> io::Result<()> {
    let dir = p.parent().ok_or(io::Error::other("Missing folder"))?;
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(io::Error::other("Invalid name"))?;
    if !normal(&fs::symlink_metadata(dir)?)
        || name.contains(':')
        || expected.len() != 64
        || !expected.bytes().all(|v| v.is_ascii_hexdigit())
    {
        return Err(io::Error::other("Invalid location or fingerprint"));
    }
    let held = dir.join(format!("{name}.{expected}.lshold"));
    let (from, to) = if restore {
        (held.as_path(), p)
    } else {
        (p, held.as_path())
    };
    let mut f = fs::OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(from)?;
    let m = f.metadata()?;
    if !normal(&m) || !m.is_file() || m.len() > 16 * MB {
        return Err(io::Error::other(
            "Only ordinary files up to 16 MiB can be held",
        ));
    }
    let mut sha = Sha256::new();
    io::copy(&mut f, &mut sha)?;
    if hex::encode(sha.finalize()) != expected {
        return Err(io::Error::other("File changed. Scan it again."));
    }
    let w = wide(to.as_os_str());
    let size = std::mem::size_of::<FILE_RENAME_INFO>() + 2 * w.len();
    let mut buf = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
    // Aligned variable-length Win32 record. ReplaceIfExists remains zero.
    unsafe {
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info).FileNameLength = ((w.len() - 1) * 2) as u32;
        std::ptr::copy_nonoverlapping(
            w.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            w.len(),
        );
        if SetFileInformationByHandle(f.as_raw_handle(), FileRenameInfo, info.cast(), size as u32)
            == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
#[test]
fn reversible() {
    let d = env::temp_dir().join(format!("local-hold-test-{}", std::process::id()));
    fs::create_dir(&d).unwrap();
    let p = d.join("fixture.txt");
    let key = hash(b"sample");
    fs::write(&p, b"sample").unwrap();
    assert!(change(&p, &hash(b"wrong"), false).is_err());
    change(&p, &key, false).unwrap();
    assert!(!p.exists());
    fs::write(&p, b"existing").unwrap();
    assert!(change(&p, &key, true).is_err());
    assert_eq!(fs::read(&p).unwrap(), b"existing");
    fs::remove_file(&p).unwrap();
    change(&p, &key, true).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"sample");
    fs::remove_file(&p).unwrap();
    fs::remove_dir(&d).unwrap();
}
