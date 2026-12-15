use super::*;
use crate::desktop::*;
use std::{
    process::Command,
    ptr::{null, null_mut},
};
use windows_sys::Win32::System::Registry::*;
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustyScan";
fn app() -> PathBuf {
    home("LOCALAPPDATA").join("Programs/RustyScan/RustyScan.exe")
}
fn link() -> PathBuf {
    home("APPDATA").join("Microsoft/Windows/Start Menu/Programs/RustyScan.lnk")
}
fn reg(path: &str, k: &str, val: Option<&str>) -> io::Result<()> {
    unsafe {
        let mut key = null_mut();
        let r = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(path.as_ref()).as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut key,
            null_mut(),
        );
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        let name = wide(k.as_ref());
        let code = if let Some(v) = val {
            let w = wide(v.as_ref());
            RegSetValueExW(
                key,
                name.as_ptr(),
                0,
                REG_SZ,
                w.as_ptr().cast(),
                (w.len() * 2) as u32,
            )
        } else {
            RegDeleteValueW(key, name.as_ptr())
        };
        RegCloseKey(key);
        if code != 0 && code != 2 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }
}
pub fn enabled() -> bool {
    unsafe {
        let mut buf = [0u16; 1024];
        let mut sz = 2048;
        let r = RegGetValueW(
            HKEY_CURRENT_USER,
            wide(RUN.as_ref()).as_ptr(),
            wide("RustyScan".as_ref()).as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        );
        r == 0
            && String::from_utf16_lossy(&buf).trim_end_matches('\0')
                == format!("\"{}\" --startup", app().display())
    }
}
pub fn installed() -> bool {
    app() == exe()
}
pub fn startup(on: bool) -> io::Result<()> {
    if on && !app().is_file() {
        return Err(io::Error::other("Install RustyScan first"));
    }
    reg(
        RUN,
        "RustyScan",
        if on {
            Some(format!("\"{}\" --startup", app().display()))
        } else {
            None
        }
        .as_deref(),
    )
}
fn shortcut(target: &Path, dst: &Path) -> win::core::Result<()> {
    use win::{
        core::{Interface, PCWSTR},
        Win32::{System::Com::*, UI::Shell::*},
    };
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let res = (|| {
            let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            shell.SetPath(PCWSTR(wide(target.as_os_str()).as_ptr()))?;
            let file: IPersistFile = shell.cast()?;
            file.Save(PCWSTR(wide(dst.as_os_str()).as_ptr()), true)
        })();
        CoUninitialize();
        res
    }
}
pub fn setup(on: bool) -> io::Result<()> {
    let p = app();
    let parent = p.parent().unwrap();
    fs::create_dir_all(parent)?;
    if !normal(&fs::symlink_metadata(parent)?) {
        return Err(io::Error::other("Install folder is a link"));
    }
    if installed() {
        return Err(io::Error::other("Already installed"));
    }
    if live() || lock("Local\\RustyScanWindowV1").is_none() {
        return Err(io::Error::other(
            "Close the dashboard and stop its monitor before updating.",
        ));
    }
    let tmp = parent.join(format!("install-{}.tmp", std::process::id()));
    let mut dest = fs::File::create_new(&tmp)?;
    let mut src = fs::File::open(exe())?;
    io::copy(&mut src, &mut dest)?;
    dest.sync_all()?;
    drop(dest);
    fs::rename(tmp, &p)?;
    let cmd = format!("\"{}\" --uninstall", p.display());
    for (k, v) in [
        ("DisplayName", "RustyScan"),
        ("DisplayVersion", "2.0.0"),
        ("UninstallString", &cmd),
        ("DisplayIcon", p.to_str().unwrap_or("")),
    ] {
        reg(UNINSTALL, k, Some(v))?
    }
    let t = p.clone();
    fs::create_dir_all(link().parent().unwrap())?;
    std::thread::spawn(move || shortcut(&t, &link()).map_err(|e| io::Error::other(e.to_string())))
        .join()
        .map_err(|_| io::Error::other("Shortcut failed"))??;
    startup(on)?;
    if on {
        put("monitor.json", &json!(true))?;
        Command::new(&p).arg("--watch").spawn()?;
    }
    Command::new(p).spawn()?;
    Ok(())
}
pub fn uninstall() -> io::Result<()> {
    if !installed()||!note("Remove RustyScan?","Stop monitoring and remove the app and shortcut? Local scan reports and preferences will be kept."){return Ok(())}
    let Some(_l) = lock("Local\\RustyScanWindowV1") else {
        return Err(io::Error::other("Close RustyScan first."));
    };
    monitor(false)?;
    for _ in 0..40 {
        if lock("Local\\RustyScanWatchV1").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    startup(false)?;
    if link().exists() {
        fs::remove_file(link())?
    }
    let old = home("LOCALAPPDATA").join("Temp").join(format!(
        "RustyScan-removed-{}-{}.tmp",
        stamp(),
        std::process::id()
    ));
    if old.exists() {
        return Err(io::Error::other("Please retry"));
    }
    fs::rename(app(), &old)?;
    let _ = fs::remove_file(old);
    let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(UNINSTALL.as_ref()).as_ptr()) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn create_and_read_shortcut() {
        let tmp = env::temp_dir().join(format!("RustyScanTest-{}.lnk", std::process::id()));
        assert!(!tmp.exists());
        shortcut(&exe(), &tmp).unwrap();
        assert!(fs::metadata(&tmp).unwrap().len() > 32);
        fs::remove_file(tmp).unwrap();
    }
    #[test]
    fn registration_roundtrip() {
        let path = format!("Software\\RustyScanTest-{}", std::process::id());
        reg(&path, "Example", Some("sample")).unwrap();
        let mut s = [0u16; 100];
        let mut bytes = 200;
        let result = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wide(path.as_ref()).as_ptr(),
                wide("Example".as_ref()).as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                s.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(String::from_utf16_lossy(&s[..6]), "sample");
        reg(&path, "Example", None).unwrap();
        assert_eq!(
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(path.as_ref()).as_ptr()) },
            0
        );
    }
}
