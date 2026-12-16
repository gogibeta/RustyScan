//! Per-user Windows installer/updater built on `RustyScan::install_core`.
//!
//! - Derives `DisplayVersion` and all metadata from `APP_VERSION` (`Cargo.toml`).
//! - Performs atomic multi-binary staging, version verification, backup & rollback
//!   for BOTH `RustyScan.exe` and `rustyscanctl.exe`.
//! - Preserves existing user sign-in preference and local data on updates.
//! - Never modifies Windows Defender or OS security settings.

use super::*;
use crate::desktop::*;
use std::ptr::{null, null_mut};
use win::{
    core::{Interface, BSTR, PCWSTR},
    Win32::{
        System::{Com::*, TaskScheduler::*, Variant::VARIANT},
        UI::Shell::*,
    },
};
use windows_sys::Win32::System::Registry::*;
use RustyScan::install_core::{
    execute_bundle_install_transaction, execute_bundle_uninstall_transaction, InstallBackend,
    InstallOutcome, UninstallRegistration, COMPANION_CLI_BINARY, PRIMARY_GUI_BINARY,
};

const TASK: &str = "RustyScan Guard";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustyScan";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "RustyScanGuard";

pub fn dir() -> PathBuf {
    home("LOCALAPPDATA").join("Programs/RustyScan")
}

pub fn app() -> PathBuf {
    dir().join(PRIMARY_GUI_BINARY)
}

#[allow(dead_code)]
pub fn cli_app() -> PathBuf {
    dir().join(COMPANION_CLI_BINARY)
}

pub fn installed() -> bool {
    app().is_file()
}

fn reg_set(path: &str, name: &str, value: &str) -> io::Result<()> {
    unsafe {
        let mut h = null_mut();
        let code = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(path.as_ref()).as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut h,
            null_mut(),
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let v = wide(value.as_ref());
        let rc = RegSetValueExW(
            h,
            wide(name.as_ref()).as_ptr(),
            0,
            REG_SZ,
            v.as_ptr().cast(),
            (v.len() * 2) as u32,
        );
        RegCloseKey(h);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }
}

fn reg_get(path: &str, name: &str) -> Option<String> {
    unsafe {
        let mut h = null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(path.as_ref()).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut h,
        ) != 0
        {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        let mut ty = 0u32;
        let rc = RegQueryValueExW(
            h,
            wide(name.as_ref()).as_ptr(),
            null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(h);
        if rc != 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
            return None;
        }
        let len = (bytes as usize) / 2;
        Some(
            String::from_utf16_lossy(&buf[..len])
                .trim_end_matches('\0')
                .to_string(),
        )
    }
}

fn reg_del_value(path: &str, name: &str) {
    unsafe {
        let mut h = null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(path.as_ref()).as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut h,
        ) == 0
        {
            RegDeleteValueW(h, wide(name.as_ref()).as_ptr());
            RegCloseKey(h);
        }
    }
}

fn reg_del_tree(path: &str) {
    unsafe {
        RegDeleteTreeW(HKEY_CURRENT_USER, wide(path.as_ref()).as_ptr());
    }
}

fn run_key_present() -> bool {
    reg_get(RUN_KEY, RUN_VALUE).is_some()
}

fn shortcut(link: &Path, target: &Path, args: &str) -> io::Result<()> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| io::Error::other(e.to_string()))?;
        shell
            .SetPath(PCWSTR(wide(target.as_os_str()).as_ptr()))
            .map_err(|e| io::Error::other(e.to_string()))?;
        if !args.is_empty() {
            shell
                .SetArguments(PCWSTR(wide(args.as_ref()).as_ptr()))
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        shell
            .SetIconLocation(PCWSTR(wide(target.as_os_str()).as_ptr()), 0)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let file: IPersistFile = shell.cast().map_err(|e| io::Error::other(e.to_string()))?;
        if let Some(p) = link.parent() {
            fs::create_dir_all(p)?;
        }
        file.Save(PCWSTR(wide(link.as_os_str()).as_ptr()), true)
            .map_err(|e| io::Error::other(e.to_string()))?;
        CoUninitialize();
        Ok(())
    }
}

fn service() -> io::Result<ITaskFolder> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| io::Error::other(e.to_string()))?;
        s.Connect(
            &VARIANT::default(),
            &VARIANT::default(),
            &VARIANT::default(),
            &VARIANT::default(),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        s.GetFolder(&BSTR::from("\\"))
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

pub fn enabled() -> bool {
    let task_on = service()
        .and_then(|f| {
            unsafe { f.GetTask(&BSTR::from(TASK)) }.map_err(|e| io::Error::other(e.to_string()))
        })
        .and_then(|t| unsafe { t.Enabled() }.map_err(|e| io::Error::other(e.to_string())))
        .is_ok_and(|b| b.as_bool());
    task_on || run_key_present()
}

pub fn set_startup(on: bool) -> io::Result<()> {
    set_startup_for_exe(&app(), on)
}

fn set_startup_for_exe(exe_path: &Path, on: bool) -> io::Result<()> {
    let f = service();
    if let Ok(folder) = f {
        unsafe {
            let _ = folder.DeleteTask(&BSTR::from(TASK), 0);
        }
        if !on {
            reg_del_value(RUN_KEY, RUN_VALUE);
            return Ok(());
        }
        let res: Result<(), String> = (|| unsafe {
            let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
            s.Connect(
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )
            .map_err(|e| e.to_string())?;
            let def = s.NewTask(0).map_err(|e| e.to_string())?;
            let triggers = def.Triggers().map_err(|e| e.to_string())?;
            let trigger: ILogonTrigger = triggers
                .Create(TASK_TRIGGER_LOGON)
                .map_err(|e| e.to_string())?
                .cast()
                .map_err(|e| e.to_string())?;
            trigger
                .SetDelay(&BSTR::from("PT15S"))
                .map_err(|e| e.to_string())?;
            let actions = def.Actions().map_err(|e| e.to_string())?;
            let exec: IExecAction = actions
                .Create(TASK_ACTION_EXEC)
                .map_err(|e| e.to_string())?
                .cast()
                .map_err(|e| e.to_string())?;
            exec.SetPath(&BSTR::from(exe_path.to_string_lossy().as_ref()))
                .map_err(|e| e.to_string())?;
            exec.SetArguments(&BSTR::from("--startup"))
                .map_err(|e| e.to_string())?;
            let set = def.Settings().map_err(|e| e.to_string())?;
            let _ = set.SetDisallowStartIfOnBatteries(win::Win32::Foundation::VARIANT_FALSE);
            let _ = set.SetStopIfGoingOnBatteries(win::Win32::Foundation::VARIANT_FALSE);
            let _ = set.SetExecutionTimeLimit(&BSTR::from("PT0S"));
            folder
                .RegisterTaskDefinition(
                    &BSTR::from(TASK),
                    &def,
                    TASK_CREATE_OR_UPDATE.0,
                    &VARIANT::default(),
                    &VARIANT::default(),
                    TASK_LOGON_INTERACTIVE_TOKEN,
                    &VARIANT::default(),
                )
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if res.is_ok() {
            reg_del_value(RUN_KEY, RUN_VALUE);
            return Ok(());
        }
    }
    if on {
        reg_set(
            RUN_KEY,
            RUN_VALUE,
            &format!("\"{}\" --startup", exe_path.display()),
        )
    } else {
        reg_del_value(RUN_KEY, RUN_VALUE);
        Ok(())
    }
}

struct WinInstallBackend;

impl InstallBackend for WinInstallBackend {
    fn existing_signin_preference(&self) -> Option<bool> {
        if installed() {
            Some(enabled())
        } else {
            None
        }
    }

    fn stop_running_instances(&mut self) -> io::Result<()> {
        let _ = monitor(false);
        let _ = RustyScan::monitor_core::stop_monitor_worker(&data());
        std::thread::sleep(std::time::Duration::from_millis(600));
        Ok(())
    }

    fn register_uninstall(&mut self, reg: &UninstallRegistration) -> io::Result<()> {
        let bins = reg.installed_binaries.join(",");
        for (k, v) in [
            ("DisplayName", reg.display_name.as_str()),
            ("DisplayVersion", reg.display_version.as_str()),
            ("Publisher", reg.publisher.as_str()),
            ("InstallLocation", reg.install_location.as_str()),
            ("DisplayIcon", reg.display_icon.as_str()),
            ("UninstallString", reg.uninstall_string.as_str()),
            ("InstalledBinaries", bins.as_str()),
        ] {
            reg_set(UNINSTALL_KEY, k, v)?;
        }
        Ok(())
    }

    fn create_shortcuts(&mut self, exe_path: &Path) -> io::Result<()> {
        let start = home("APPDATA").join("Microsoft/Windows/Start Menu/Programs/RustyScan");
        shortcut(&start.join("RustyScan.lnk"), exe_path, "")?;
        shortcut(
            &start.join("Uninstall RustyScan.lnk"),
            exe_path,
            "--uninstall",
        )?;
        let desktop_lnk = home("USERPROFILE").join("Desktop/RustyScan.lnk");
        let _ = shortcut(&desktop_lnk, exe_path, "");
        Ok(())
    }

    fn remove_shortcuts(&mut self) -> io::Result<()> {
        let _ = fs::remove_dir_all(
            home("APPDATA").join("Microsoft/Windows/Start Menu/Programs/RustyScan"),
        );
        let _ = fs::remove_file(home("USERPROFILE").join("Desktop/RustyScan.lnk"));
        Ok(())
    }

    fn set_signin_preference(&mut self, exe_path: &Path, on: bool) -> io::Result<()> {
        set_startup_for_exe(exe_path, on)
    }

    fn start_monitor(&mut self, exe_path: &Path) -> io::Result<()> {
        put("monitor.json", &json!(true))?;
        let cli_path = exe_path
            .parent()
            .map(|p| p.join(COMPANION_CLI_BINARY))
            .filter(|p| p.is_file());
        if let Some(cli) = cli_path {
            let _ = RustyScan::monitor_core::start_monitor_worker(&data(), &cli);
            return Ok(());
        }
        let mut c = std::process::Command::new(exe_path);
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000).arg("--watch").spawn()?;
        Ok(())
    }

    fn restore_uninstall_if_backup(
        &mut self,
        prev: Option<&UninstallRegistration>,
    ) -> io::Result<()> {
        if let Some(reg) = prev {
            self.register_uninstall(reg)
        } else {
            reg_del_tree(UNINSTALL_KEY);
            Ok(())
        }
    }

    fn current_uninstall_registration(&self) -> Option<UninstallRegistration> {
        let ver = reg_get(UNINSTALL_KEY, "DisplayVersion")?;
        let bins = reg_get(UNINSTALL_KEY, "InstalledBinaries")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_else(|| vec![PRIMARY_GUI_BINARY.to_string()]);
        Some(UninstallRegistration {
            display_name: reg_get(UNINSTALL_KEY, "DisplayName")
                .unwrap_or_else(|| "RustyScan".into()),
            display_version: ver,
            publisher: reg_get(UNINSTALL_KEY, "Publisher").unwrap_or_else(|| "RustyScan".into()),
            install_location: reg_get(UNINSTALL_KEY, "InstallLocation").unwrap_or_default(),
            display_icon: reg_get(UNINSTALL_KEY, "DisplayIcon").unwrap_or_default(),
            uninstall_string: reg_get(UNINSTALL_KEY, "UninstallString").unwrap_or_default(),
            installed_binaries: bins,
        })
    }

    fn verify_staged_binary(
        &self,
        filename: &str,
        staged_path: &Path,
        expected_version: &str,
    ) -> io::Result<()> {
        let meta = fs::metadata(staged_path)?;
        if meta.len() < 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Staged {filename} is unexpectedly small ({} bytes)",
                    meta.len()
                ),
            ));
        }
        if filename.eq_ignore_ascii_case(COMPANION_CLI_BINARY) {
            use std::os::windows::process::CommandExt;
            let out = std::process::Command::new(staged_path)
                .creation_flags(0x08000000)
                .arg("version")
                .arg("--json")
                .output()?;
            if !out.status.success() {
                return Err(io::Error::other(format!(
                    "Staged {filename} failed version self-check"
                )));
            }
            let txt = String::from_utf8_lossy(&out.stdout);
            if !txt.contains(expected_version) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Staged {filename} version mismatch (expected {expected_version})"),
                ));
            }
        }
        Ok(())
    }
}

pub fn setup(autostart: Option<bool>) -> io::Result<InstallOutcome> {
    let mut backend = WinInstallBackend;
    let source_gui = exe();
    let sibling_cli = source_gui
        .parent()
        .map(|p| p.join(COMPANION_CLI_BINARY))
        .filter(|p| p.is_file());
    execute_bundle_install_transaction(
        &source_gui,
        sibling_cli.as_deref(),
        false,
        &dir(),
        autostart,
        &mut backend,
    )
    .map_err(io::Error::other)
}

pub fn uninstall() -> io::Result<()> {
    if !note(
        "Uninstall RustyScan",
        "Remove RustyScan, rustyscanctl, shortcuts, and sign-in monitor? Reports, settings, and Quarantine Vault items in LocalAppData are kept unless you delete them.",
    ) {
        return Ok(());
    }
    let mut backend = WinInstallBackend;
    execute_bundle_uninstall_transaction(&dir(), &mut backend)
        .map(|_| ())
        .map_err(io::Error::other)
}
