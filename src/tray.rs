use super::*;
use std::{ptr::null_mut, sync::mpsc::Receiver, time::Duration};
use windows_sys::Win32::{
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};
fn fill(buf: &mut [u16], s: &str) {
    buf.fill(0);
    let n = buf.len() - 1;
    for (i, u) in s.encode_utf16().take(n).enumerate() {
        buf[i] = u
    }
}
unsafe extern "system" fn proc(h: HWND, m: u32, w: usize, l: isize) -> isize {
    if m == WM_APP + 10 {
        if l as u32 == WM_LBUTTONUP || l as u32 == NIN_BALLOONUSERCLICK {
            let _ = desktop::command().spawn();
        }
        if l as u32 == WM_RBUTTONUP {
            let menu = CreatePopupMenu();
            let mut pt: POINT = std::mem::zeroed();
            GetCursorPos(&mut pt);
            AppendMenuW(menu, MF_STRING, 1, wide("Open RustyScan".as_ref()).as_ptr());
            AppendMenuW(menu, MF_STRING, 2, wide("Stop monitor".as_ref()).as_ptr());
            SetForegroundWindow(h);
            let c = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                h,
                null_mut(),
            );
            DestroyMenu(menu);
            if c == 1 {
                let _ = desktop::command().spawn();
            } else if c == 2 {
                let _ = desktop::monitor(false);
            }
        }
        return 0;
    }
    DefWindowProcW(h, m, w, l)
}
pub fn serve(rx: Receiver<String>) {
    unsafe {
        let inst = GetModuleHandleW(null_mut());
        let class = wide("RustyScanTrayV1".as_ref());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: inst,
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        RegisterClassW(&wc);
        let h = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            inst,
            null_mut(),
        );
        if h.is_null() {
            return;
        }
        let mut d: NOTIFYICONDATAW = std::mem::zeroed();
        d.cbSize = std::mem::size_of_val(&d) as u32;
        d.hWnd = h;
        d.uID = 21;
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        d.hIcon = LoadIconW(inst, 1usize as *const u16);
        if d.hIcon.is_null() {
            d.hIcon = LoadIconW(null_mut(), IDI_INFORMATION)
        }
        d.uCallbackMessage = WM_APP + 10;
        fill(
            &mut d.szTip,
            "RustyScan • Watching downloads and extensions",
        );
        Shell_NotifyIconW(NIM_ADD, &d);
        let restart = RegisterWindowMessageW(wide("TaskbarCreated".as_ref()).as_ptr());
        let mut m: MSG = std::mem::zeroed();
        loop {
            while PeekMessageW(&mut m, null_mut(), 0, 0, PM_REMOVE) != 0 {
                if m.message == restart {
                    d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    Shell_NotifyIconW(NIM_ADD, &d);
                }
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(msg) => {
                    d.uFlags = NIF_INFO;
                    d.dwInfoFlags = NIIF_WARNING;
                    fill(&mut d.szInfoTitle, "RustyScan • Review needed");
                    fill(&mut d.szInfo, &msg);
                    Shell_NotifyIconW(NIM_MODIFY, &d);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                _ => {}
            }
        }
        Shell_NotifyIconW(NIM_DELETE, &d);
        DestroyWindow(h);
    }
}
