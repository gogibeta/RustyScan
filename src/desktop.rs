use super::*;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    os::windows::process::CommandExt,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn data() -> PathBuf {
    match RustyScan::data_root::resolve_data_dir() {
        Ok(dir) => dir,
        Err(err) => {
            if env::var("RUSTYSCAN_TEST_MODE")
                .is_ok_and(|v| !v.trim().is_empty() && v.trim() != "0")
            {
                panic!(
                    "RUSTYSCAN_TEST_MODE fail-closed: refusing to fall back to live LOCALAPPDATA ({err})"
                );
            }
            home("LOCALAPPDATA").join("RustyScan")
        }
    }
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
    readjson(&data().join(name), 16 * MB).unwrap_or(Value::Null)
}

pub fn get_typed<T: DeserializeOwned>(name: &str) -> Option<T> {
    let bytes = bounded(&data().join(name), 16 * MB)?;
    serde_json::from_slice(&bytes).ok()
}

pub fn put_typed<T: Serialize>(name: &str, value: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(value)?;
    put_bytes(name, &payload)
}

/// Atomic Windows-safe file write with unique temp filenames and transient sharing-violation retries.
pub fn put(name: &str, j: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(j)?;
    put_bytes(name, &payload)
}

pub fn put_bytes(name: &str, payload: &[u8]) -> io::Result<()> {
    let dir = data();
    fs::create_dir_all(&dir)?;
    if !normal(&fs::symlink_metadata(&dir)?) {
        return Err(io::Error::other("Invalid data folder"));
    }
    let target = dir.join(name);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe_name = name.replace(['/', '\\'], "_");
    let tmp = dir.join(format!(
        ".{}-{}-{}-{safe_name}.tmp",
        std::process::id(),
        stamp(),
        seq
    ));
    {
        use io::Write;
        let mut f = fs::File::create_new(&tmp)?;
        f.write_all(payload)?;
        f.flush()?;
    }
    let mut last_err = None;
    for attempt in 0..6 {
        match fs::rename(&tmp, &target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(12 * (attempt + 1)));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| io::Error::other("Atomic write failed")))
}

pub fn live() -> bool {
    let dir = data();
    let st = RustyScan::monitor_core::monitor_status(&dir);
    if st.actual_state == "running" {
        return true;
    }
    let v = get("status.json");
    v["active"] == true && stamp().saturating_sub(v["time"].as_u64().unwrap_or_default()) <= 20
}

pub fn monitor(enable: bool) -> io::Result<()> {
    if enable {
        put("monitor.json", &json!(true))?;
        command().arg("--watch").spawn()?;
    } else {
        put("monitor.json", &json!(false))?;
        let _ = RustyScan::monitor_core::stop_monitor_worker(&data());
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

pub fn current_rss_bytes() -> u64 {
    unsafe {
        let h = GetCurrentProcess();
        let mut pm: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        if K32GetProcessMemoryInfo(h, &mut pm, std::mem::size_of_val(&pm) as u32) != 0 {
            pm.WorkingSetSize as u64
        } else {
            0
        }
    }
}

pub fn entry() -> io::Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let a = args.first().and_then(|s| s.to_str()).unwrap_or("");
    let is_ui_test = args
        .iter()
        .any(|s| s.to_str().is_some_and(|v| v == "--ui-test"));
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
        "--help" | "-h" => {
            cli();
            Ok(())
        }
        _ => {
            let setup = a == "--install" || file(&exe()).to_ascii_lowercase().contains("setup");
            let open_memory = a == "--memory";
            let _l = if is_ui_test {
                None
            } else {
                match lock(if setup {
                    "Local\\RustyScanSetupV1"
                } else {
                    "Local\\RustyScanWindowV1"
                }) {
                    Some(m) => Some(m),
                    None => {
                        if open_memory {
                            let _ = put("open_page.json", &json!("memory"));
                        }
                        use windows_sys::Win32::UI::WindowsAndMessaging::*;
                        unsafe {
                            let h =
                                FindWindowW(std::ptr::null(), wide("RustyScan".as_ref()).as_ptr());
                            if !h.is_null() {
                                ShowWindow(h, SW_RESTORE);
                                SetForegroundWindow(h);
                            }
                        }
                        return Ok(());
                    }
                }
            };
            ui::show(setup)
        }
    }
}
