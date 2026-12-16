use super::*;
use std::ptr::null;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::{
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        RestartManager::*,
        Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
        },
    },
};

pub use RustyScan::canary_core::{CanaryItem, HoneypotState};

pub fn load_state() -> HoneypotState {
    RustyScan::canary_core::load_state_in(&desktop::data())
}

#[allow(dead_code)]
pub fn save_state(state: &HoneypotState) -> io::Result<()> {
    RustyScan::canary_core::save_state_in(&desktop::data(), state)
}

/// Deploy realistic, harmless decoy credential/wallet files in isolated canary folders
/// using the shared `canary_core` implementation (never overwrites or touches real user files).
pub fn arm() -> io::Result<HoneypotState> {
    RustyScan::canary_core::arm_in(&desktop::data())
}

/// Safely disarm canaries via `canary_core::disarm_in` (NEVER calls `fs::remove_dir_all`;
/// removes only validated app-managed decoy files and prunes empty directories).
pub fn disarm() -> io::Result<HoneypotState> {
    RustyScan::canary_core::disarm_in(&desktop::data()).map(|r| r.state)
}

#[allow(dead_code)]
pub fn canary_paths() -> Vec<PathBuf> {
    let state = load_state();
    if !state.enabled {
        return vec![];
    }
    state
        .canaries
        .into_iter()
        .filter(|c| c.armed)
        .map(|c| PathBuf::from(c.path))
        .collect()
}

pub fn is_canary_path(p: &Path) -> Option<CanaryItem> {
    RustyScan::canary_core::is_canary_path_in(&desktop::data(), p)
}

/// Use Windows Restart Manager to identify processes currently holding handles to a canary file.
pub fn find_accessing_processes(path: &Path) -> Vec<(u32, String)> {
    let mut out = vec![];
    unsafe {
        let mut session: u32 = 0;
        let mut key = [0u16; 64];
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return out;
        }
        let wpath = wide(path.as_os_str());
        let files = [wpath.as_ptr()];
        if RmRegisterResources(session, 1, files.as_ptr(), 0, null(), 0, null()) == 0 {
            let mut needed = 0u32;
            let mut count = 16u32;
            let mut reason = 0u32;
            let mut infos = vec![std::mem::zeroed::<RM_PROCESS_INFO>(); count as usize];
            let rc = RmGetList(
                session,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reason,
            );
            if rc == 0 {
                for info in infos.into_iter().take(count as usize) {
                    let pid = info.Process.dwProcessId;
                    let exe_path = process_path_for_pid(pid).unwrap_or_else(|| {
                        String::from_utf16_lossy(&info.strAppName)
                            .trim_end_matches('\0')
                            .to_string()
                    });
                    out.push((pid, exe_path));
                }
            }
        }
        RmEndSession(session);
    }
    out
}

pub fn process_path_for_pid(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Freeze a suspicious process via NtSuspendProcess (inspired by A Better Antivirus).
pub fn suspend_process(pid: u32) -> io::Result<()> {
    type NtSuspendFn = unsafe extern "system" fn(HANDLE) -> i32;
    unsafe {
        let ntdll = GetModuleHandleW(wide("ntdll.dll".as_ref()).as_ptr());
        if ntdll.is_null() {
            return Err(io::Error::other("ntdll.dll handle unavailable"));
        }
        let proc = GetProcAddress(ntdll, b"NtSuspendProcess\0".as_ptr())
            .ok_or_else(|| io::Error::other("NtSuspendProcess unavailable"))?;
        let f: NtSuspendFn = std::mem::transmute(proc);
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let status = f(h);
        CloseHandle(h);
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "NtSuspendProcess failed (0x{status:08X})"
            )))
        }
    }
}

pub fn terminate_process(pid: u32) -> io::Result<()> {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        if ok {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}
