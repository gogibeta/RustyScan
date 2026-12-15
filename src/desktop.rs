use super::*;
use std::{os::windows::process::CommandExt, process::Command};
pub fn data() -> PathBuf {
    home("LOCALAPPDATA").join("RustyScan")
}
pub fn exe() -> PathBuf {
    env::current_exe().expect("application path")
}
pub fn command() -> Command {
    let mut c = Command::new(exe());
    c.creation_flags(0x08000000);
    c
}
pub fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn get(name: &str) -> Value {
    readjson(&data().join(name), 12 * MB).unwrap_or(Value::Null)
}
pub fn put(name: &str, j: &Value) -> io::Result<()> {
    let dir = data();
    fs::create_dir_all(&dir)?;
    if !normal(&fs::symlink_metadata(&dir)?) {
        return Err(io::Error::other("Invalid data folder"));
    }
    let tmp = dir.join(format!(".{}-{name}.tmp", std::process::id()));
    use io::Write;
    let mut f = fs::File::create_new(&tmp)?;
    f.write_all(&serde_json::to_vec(j)?)?;
    drop(f);
    fs::rename(tmp, dir.join(name))
}
pub fn live() -> bool {
    let v = get("status.json");
    v["active"] == true && stamp().saturating_sub(v["time"].as_u64().unwrap_or_default()) <= 20
}
pub fn monitor(enable: bool) -> io::Result<()> {
    if enable {
        put("monitor.json", &json!(true))?;
        command().arg("--watch").spawn()?;
    } else {
        put("monitor.json", &json!(false))?;
    }
    Ok(())
}
pub fn id(row: &Value) -> String {
    hash(row.to_string().as_bytes())
}
pub fn ignored(key: &str) -> bool {
    get("dismissed.json").get(key).is_some()
}
pub fn note(title: &str, msg: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(msg.as_ref()).as_ptr(),
            wide(title.as_ref()).as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
        ) == IDYES
    }
}
pub fn error(msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(msg.as_ref()).as_ptr(),
            wide("RustyScan".as_ref()).as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
pub fn lock(n: &str) -> Option<Mutex> {
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, wide(n.as_ref()).as_ptr());
        if h.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            None
        } else {
            Some(Mutex(h))
        }
    }
}
pub struct Mutex(HANDLE);
impl Drop for Mutex {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub fn entry() -> io::Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let a = args.first().and_then(|s| s.to_str()).unwrap_or("");
    match a {
        "--watch" | "--startup" => {
            if a == "--startup" {
                if !install::installed() || !install::enabled() {
                    return Ok(());
                }
                put("monitor.json", &json!(true))?;
            }
            let Some(_l) = lock("Local\\RustyScanWatchV1") else {
                return Ok(());
            };
            watch::run()
        }
        "--uninstall" => install::uninstall(),
        "--quick" | "--full" | "--registry" | "--folder" => {
            let Some(_l) = lock("Local\\RustyScanScanV1") else {
                std::process::exit(4)
            };
            cli();
            Ok(())
        }
        _ => {
            let setup = a == "--install" || file(&exe()).to_ascii_lowercase().contains("setup");
            let Some(_l) = lock(if setup {
                "Local\\RustyScanSetupV1"
            } else {
                "Local\\RustyScanWindowV1"
            }) else {
                use windows_sys::Win32::UI::WindowsAndMessaging::*;
                unsafe {
                    let h = FindWindowW(std::ptr::null(), wide("RustyScan".as_ref()).as_ptr());
                    if !h.is_null() {
                        ShowWindow(h, SW_RESTORE);
                        SetForegroundWindow(h);
                    }
                }
                return Ok(());
            };
            ui::show(setup)
        }
    }
}
