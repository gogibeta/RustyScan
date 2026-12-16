//! Windows startup persistence inspector & safe user-level toggle manager.
//!
//! Defaults protect only general OS security health and RustyScan itself;
//! users can add or remove custom protected entries in `allowlist.json`.

use super::*;
use serde::{Deserialize, Serialize};
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Registry::*;

const HKCU_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const HKLM_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const HKCU_DISABLED: &str = r"Software\RustyScan\DisabledRun";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String,
    pub scope: String, // "User" or "Machine"
    pub enabled: bool,
    pub protected: bool,
    pub suspicious: bool,
    pub can_toggle: bool,
}

/// General Windows defaults (no workstation-specific or personal app names).
pub fn default_allowlist() -> Vec<String> {
    vec!["SecurityHealth".into(), "RustyScan".into()]
}

pub fn load_allowlist() -> Vec<String> {
    desktop::get_typed::<Vec<String>>("allowlist.json").unwrap_or_else(default_allowlist)
}

pub fn save_allowlist(list: &[String]) -> io::Result<()> {
    desktop::put_typed("allowlist.json", &list)
}

pub fn is_protected(name: &str, cmd: &str, allowlist: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();
    allowlist.iter().any(|a| {
        let al = a.to_ascii_lowercase();
        !al.is_empty() && (n.contains(&al) || c.contains(&al))
    })
}

pub fn is_suspicious_command(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    [
        "\\temp\\",
        "\\downloads\\",
        "http://",
        "https://",
        "powershell",
        "-enc",
        "-w hidden",
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "rundll32",
        "certutil",
        "bitsadmin",
    ]
    .iter()
    .any(|tok| low.contains(tok))
}

fn read_run_key(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    unsafe {
        let mut h = null_mut();
        if RegOpenKeyExW(
            root,
            wide(subkey.as_ref()).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
            &mut h,
        ) != 0
        {
            return out;
        }
        let mut name_buf = vec![0u16; 1024];
        let mut data_buf = vec![0u8; 8192];
        for i in 0..512u32 {
            let mut nlen = name_buf.len() as u32;
            let mut dlen = data_buf.len() as u32;
            let mut ty = 0u32;
            let rc = RegEnumValueW(
                h,
                i,
                name_buf.as_mut_ptr(),
                &mut nlen,
                null(),
                &mut ty,
                data_buf.as_mut_ptr(),
                &mut dlen,
            );
            if rc == 259 {
                break;
            }
            if rc != 0 {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..nlen as usize]);
            let val = if ty == REG_SZ || ty == REG_EXPAND_SZ {
                let u16s: Vec<u16> = data_buf[..dlen as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
                    .trim_end_matches('\0')
                    .to_string()
            } else {
                format!("(binary {} bytes)", dlen)
            };
            out.push((name, val));
        }
        RegCloseKey(h);
    }
    out
}

fn set_hkcu_value(subkey: &str, name: &str, val: Option<&str>) -> io::Result<()> {
    unsafe {
        let mut h = null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey.as_ref()).as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut h,
            null_mut(),
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let wname = wide(name.as_ref());
        let code = if let Some(v) = val {
            let wval = wide(v.as_ref());
            RegSetValueExW(
                h,
                wname.as_ptr(),
                0,
                REG_SZ,
                wval.as_ptr().cast(),
                (wval.len() * 2) as u32,
            )
        } else {
            RegDeleteValueW(h, wname.as_ptr())
        };
        RegCloseKey(h);
        if code != 0 && code != 2 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }
}

pub fn list_entries() -> Vec<StartupEntry> {
    let allow = load_allowlist();
    let mut rows = Vec::new();

    for (name, cmd) in read_run_key(HKEY_CURRENT_USER, HKCU_RUN) {
        let protected = is_protected(&name, &cmd, &allow);
        rows.push(StartupEntry {
            suspicious: is_suspicious_command(&cmd),
            protected,
            can_toggle: !protected,
            name,
            command: cmd,
            location: "HKCU\\Run".into(),
            scope: "User".into(),
            enabled: true,
        });
    }

    for (name, cmd) in read_run_key(HKEY_CURRENT_USER, HKCU_DISABLED) {
        let protected = is_protected(&name, &cmd, &allow);
        rows.push(StartupEntry {
            suspicious: is_suspicious_command(&cmd),
            protected,
            can_toggle: true,
            name,
            command: cmd,
            location: "HKCU\\Run (Disabled by RustyScan)".into(),
            scope: "User".into(),
            enabled: false,
        });
    }

    for (name, cmd) in read_run_key(HKEY_LOCAL_MACHINE, HKLM_RUN) {
        let protected = is_protected(&name, &cmd, &allow);
        rows.push(StartupEntry {
            suspicious: is_suspicious_command(&cmd),
            protected,
            can_toggle: false,
            name,
            command: cmd,
            location: "HKLM\\Run".into(),
            scope: "Machine".into(),
            enabled: true,
        });
    }

    rows.sort_by_key(|r| (!r.suspicious, !r.enabled, r.name.to_ascii_lowercase()));
    let _ = desktop::put_typed("startup_snapshot.json", &rows);
    rows
}

/// Safely toggle a user-level HKCU startup entry (moves between HKCU\Run and HKCU\Software\RustyScan\DisabledRun).
pub fn toggle_user_entry(entry: &StartupEntry) -> io::Result<String> {
    if entry.scope != "User" {
        return Err(io::Error::other(
            "Machine-wide HKLM startup entries require elevated administrator permissions.",
        ));
    }
    let allow = load_allowlist();
    if entry.enabled && is_protected(&entry.name, &entry.command, &allow) {
        return Err(io::Error::other(format!(
            "'{}' is on your Protected Allowlist and cannot be disabled.",
            entry.name
        )));
    }
    if entry.enabled {
        set_hkcu_value(HKCU_DISABLED, &entry.name, Some(&entry.command))?;
        set_hkcu_value(HKCU_RUN, &entry.name, None)?;
        Ok(format!(
            "Disabled startup item '{}'. You can re-enable it anytime here.",
            entry.name
        ))
    } else {
        set_hkcu_value(HKCU_RUN, &entry.name, Some(&entry.command))?;
        set_hkcu_value(HKCU_DISABLED, &entry.name, None)?;
        Ok(format!("Re-enabled startup item '{}'.", entry.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_heuristics() {
        let allow = default_allowlist();
        assert!(is_protected(
            "SecurityHealth",
            "SecurityHealthSystray.exe",
            &allow
        ));
        assert!(is_protected("RustyScan", "RustyScan.exe --startup", &allow));
        assert!(!is_protected(
            "RandomUpdater",
            r"C:\Users\me\AppData\Local\Temp\upd.exe",
            &allow
        ));
        let custom = vec!["SecurityHealth".into(), "CustomAudio".into()];
        assert!(is_protected(
            "CustomAudio",
            "CustomAudioService.exe",
            &custom
        ));
        assert!(is_suspicious_command("powershell -w hidden -enc AAAA"));
        assert!(!is_suspicious_command(r"C:\Program Files\App\app.exe"));
    }
}
