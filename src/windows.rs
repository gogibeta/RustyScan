use super::*;
use std::ptr::{null, null_mut as nil};
use windows_sys::Win32::System::{Diagnostics::ToolHelp::*, Registry::*};

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn key(parent: HKEY, name: &str) -> Result<Key, u32> {
    let mut k = nil();
    let s = wide(std::ffi::OsStr::new(name));
    let e = unsafe {
        RegOpenKeyExW(
            parent,
            s.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
            &mut k,
        )
    };
    if e == 0 {
        Ok(Key(k))
    } else {
        Err(e)
    }
}

fn children(k: HKEY, mut f: impl FnMut(String)) -> bool {
    for i in 0..150000u32 {
        let mut name = [0u16; 300];
        let mut n = name.len() as u32;
        let r =
            unsafe { RegEnumKeyExW(k, i, name.as_mut_ptr(), &mut n, null(), nil(), nil(), nil()) };
        if r == 259 {
            return true;
        }
        if r != 0 {
            return false;
        }
        f(String::from_utf16_lossy(&name[..n as usize]));
    }
    false
}

fn decode(raw: &[u8]) -> String {
    String::from_utf16_lossy(
        &raw.chunks_exact(2)
            .map(|a| u16::from_le_bytes([a[0], a[1]]))
            .collect::<Vec<_>>(),
    )
    .trim_end_matches('\0')
    .to_lowercase()
}

impl Audit {
    fn census(&mut self, k: HKEY, d: u32) {
        if d >= 80 || self.reg >= 3_000_000 {
            self.denied += 1;
            return;
        }
        let (mut vals, mut sub) = (0, 0);
        if unsafe {
            RegQueryInfoKeyW(
                k,
                nil(),
                nil(),
                null(),
                &mut sub,
                nil(),
                nil(),
                &mut vals,
                nil(),
                nil(),
                nil(),
                nil(),
            )
        } != 0
        {
            self.denied += 1;
            return;
        }
        self.reg += 1;
        self.vals += vals as u64;
        if sub > 0
            && !children(k, |name| {
                if matches!(
                    name.to_ascii_lowercase().as_str(),
                    "security"
                        | "sam"
                        | "credentials"
                        | "protected storage system provider"
                        | "secrets"
                        | "vault"
                ) {
                    self.sensitive += 1;
                    return;
                }
                if let Ok(child) = key(k, &name) {
                    self.census(child.0, d + 1)
                } else {
                    self.denied += 1
                }
            })
        {
            self.denied += 1
        }
    }

    fn values(&mut self, root: HKEY, path: &str, label: &str, filter: &[&str]) {
        let k = match key(root, path) {
            Ok(k) => k,
            Err(2) => return,
            _ => {
                self.denied += 1;
                return;
            }
        };
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u8; 32768];
        for i in 0..8192 {
            let (mut n, mut len, mut ty) = (name.len() as u32, data.len() as u32, 0);
            let r = unsafe {
                RegEnumValueW(
                    k.0,
                    i,
                    name.as_mut_ptr(),
                    &mut n,
                    null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut len,
                )
            };
            if r == 259 {
                return;
            }
            if r != 0 {
                self.denied += 1;
                if r == 234 {
                    continue;
                }
                return;
            }
            let name = String::from_utf16_lossy(&name[..n as usize]);
            if !filter.is_empty() && !filter.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                continue;
            }
            let val = &data[..len as usize];
            let id = format!("{label} · {name}");
            self.stamp(id.clone(), val);
            if label.contains("Run") && !label.contains("Approved") {
                let cmd = decode(val);
                let flag = startup::is_suspicious_command(&cmd);
                self.note(
                    if flag { "Review" } else { "Info" },
                    "Logon",
                    &id,
                    if flag {
                        "Launch command uses a living-off-the-land binary, temp/download path, or web URL."
                    } else {
                        "Registered launch entry. Manage it in the Startup tab."
                    },
                );
            }
            if ty == 4 && val.len() == 4 && label.starts_with("Privacy") {
                let x = u32::from_le_bytes(val.try_into().unwrap());
                self.note(
                    "Info",
                    "Privacy",
                    &id,
                    &format!("Configured DWORD {x}. Other policies can override this setting."),
                );
            }
            if name == "ProxyEnable" && val.first() == Some(&1)
                || name == "AutoConfigURL" && val.len() > 2
            {
                self.note(
                    "Review",
                    "Network",
                    &id,
                    "A proxy or automatic network configuration is enabled. Verify it is intentional.",
                )
            }
            if name == "Shell" && label == "Windows sign-in" && decode(val) != "explorer.exe" {
                self.note(
                    "Review",
                    "Logon",
                    &id,
                    "A custom Windows shell is configured.",
                )
            }
            if name == "Start" && val.first() == Some(&2) && label.starts_with("Service") {
                self.note(
                    "Info",
                    "Service",
                    label,
                    "Configured for automatic start. Its startup configuration is fingerprinted.",
                )
            }
        }
        self.denied += 1;
    }

    pub fn windows(&mut self) {
        if self.deep {
            for (root, label) in [
                (HKEY_LOCAL_MACHINE, "Machine"),
                (HKEY_USERS, "Loaded users"),
            ] {
                if !children(root, |name| {
                    if matches!(name.to_ascii_lowercase().as_str(), "sam" | "security") {
                        self.sensitive += 1;
                        return;
                    }
                    let Ok(h) = key(root, &name) else {
                        self.denied += 1;
                        return;
                    };
                    let (a, b, g) = (self.reg, self.vals, self.denied);
                    self.census(h.0, 1);
                    let group = if label == "Machine" {
                        format!("{label} / {name}")
                    } else {
                        format!("{label} / {}", &hash(name.as_bytes())[..8])
                    };
                    self.note(
                        "Info",
                        "Registry",
                        &group,
                        &format!(
                            "{} keys · {} values · {} gaps",
                            self.reg - a,
                            self.vals - b,
                            self.denied - g
                        ),
                    );
                    if self.mode == "registry" {
                        self.stamp(
                            group,
                            format!("{}-{}", self.reg - a, self.vals - b).as_bytes(),
                        )
                    }
                }) {
                    self.denied += 1
                }
            }
        }
        for (r, prefix) in [(HKEY_CURRENT_USER, "User"), (HKEY_LOCAL_MACHINE, "Machine")] {
            for branch in [
                r"Software\Microsoft\Windows\CurrentVersion",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion",
            ] {
                for suffix in [
                    "Run",
                    "RunOnce",
                    r"Policies\Explorer\Run",
                    r"Explorer\StartupApproved\Run",
                    r"Explorer\StartupApproved\StartupFolder",
                ] {
                    let label = format!(
                        "{prefix} {} {suffix}",
                        if branch.contains("WOW") { "32" } else { "64" }
                    );
                    self.values(r, &format!(r"{branch}\{suffix}"), &label, &[]);
                }
            }
            for browser in [
                r"Google\Chrome",
                r"BraveSoftware\Brave",
                r"Microsoft\Edge",
                r"Mozilla\Firefox",
            ] {
                let path = format!(r"Software\Policies\{browser}");
                self.values(
                    r,
                    &path,
                    &format!("{prefix} {browser}"),
                    &[
                        "ExtensionSettings",
                        "ProxyMode",
                        "ProxyServer",
                        "HomepageLocation",
                        "ClearBrowsingDataOnExitList",
                        "SavingBrowserHistoryDisabled",
                        "SyncDisabled",
                    ],
                );
                self.values(
                    r,
                    &format!(r"{path}\ExtensionInstallForcelist"),
                    &format!("{prefix} {browser} managed extension"),
                    &[],
                );
            }
        }
        self.values(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "Internet settings",
            &["ProxyEnable", "ProxyServer", "AutoConfigURL"],
        );
        self.values(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Windows sign-in",
            &["Userinit", "Shell"],
        );
        for (r, p, l, k) in [
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                "Advertising ID",
                "Enabled",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Privacy",
                "Personalization",
                "TailoredExperiencesWithDiagnosticDataEnabled",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "Diagnostics policy",
                "AllowTelemetry",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
                "Diagnostics local",
                "AllowTelemetry",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Restart apps",
                "RestartApps",
            ),
        ] {
            self.values(r, p, &format!("Privacy · {l}"), &[k]);
        }
        if let Ok(h) = key(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") {
            if !children(h.0, |n| {
                self.values(
                    h.0,
                    &n,
                    &format!("Service {n}"),
                    &["Start", "ImagePath", "ObjectName", "ServiceDll"],
                )
            }) {
                self.denied += 1;
            }
        } else {
            self.denied += 1;
        }
        if self.scheduler().is_err() {
            self.errors += 1;
            self.note(
                "Info",
                "Coverage",
                "Task Scheduler",
                "Windows could not return the full task inventory.",
            );
        }
        let sys = home("SystemRoot").join("System32");
        let hosts = sys.join("drivers/etc/hosts");
        if let Some(data) = bounded(&hosts, MB) {
            self.stamp("Network · hosts file".into(), &data);
            let mut unusual = 0;
            for l in String::from_utf8_lossy(&data).lines() {
                let t = l
                    .trim_start_matches('\u{feff}')
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim();
                if let Some(ip) = t.split_whitespace().next() {
                    if !matches!(ip, "0.0.0.0" | "127.0.0.1" | "::1" | "::") {
                        unusual += 1
                    }
                }
            }
            if unusual != 0 {
                self.note(
                    "Review",
                    "Network",
                    "Hosts file",
                    &format!("{unusual} non-loopback mappings found. Check whether intentional."),
                )
            }
        } else {
            self.errors += 1
        }
        for (root, label) in [(home("ProgramData"), "Shared"), (home("APPDATA"), "User")] {
            for p in names(&root.join("Microsoft/Windows/Start Menu/Programs/Startup")) {
                if file(&p).eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                if let Some(data) = bounded(&p, MB) {
                    let id = format!("{label} startup · {}", file(&p));
                    self.stamp(id.clone(), &data);
                    self.note("Info", "Logon", &id, "Item in a Windows Startup folder.")
                }
            }
        }
        self.processes();
    }

    fn scheduler(&mut self) -> win::core::Result<()> {
        use win::Win32::System::{Com::*, TaskScheduler::*, Variant::VARIANT};
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            struct Com;
            impl Drop for Com {
                fn drop(&mut self) {
                    unsafe { CoUninitialize() }
                }
            }
            let _guard = Com;
            let task: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            let v = VARIANT::default();
            task.Connect(
                &v,
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )?;
            let root = task.GetFolder(&win::core::BSTR::from("\\"))?;
            let result = self.task_folder(&root, 0);
            drop(root);
            drop(task);
            result
        }
    }

    fn task_folder(
        &mut self,
        folder: &win::Win32::System::TaskScheduler::ITaskFolder,
        d: usize,
    ) -> win::core::Result<()> {
        use win::Win32::System::Variant::VARIANT;
        if d > 48 {
            self.errors += 1;
            return Ok(());
        }
        unsafe {
            let list = folder.GetTasks(1)?;
            for i in 1..=list.Count()? {
                let Ok(t) = list.get_Item(&VARIANT::from(i)) else {
                    self.errors += 1;
                    continue;
                };
                let Ok(name) = t.Path() else {
                    self.errors += 1;
                    continue;
                };
                let n = name.to_string();
                let id = format!("Task {n}");
                let state = match t.State() {
                    Ok(s) if s == win::Win32::System::TaskScheduler::TASK_STATE_RUNNING => {
                        RustyScan::task_core::TaskState::Running
                    }
                    _ => match t.Enabled() {
                        Ok(v) if v.as_bool() => RustyScan::task_core::TaskState::Enabled,
                        Ok(_) => RustyScan::task_core::TaskState::Disabled,
                        Err(_) => RustyScan::task_core::TaskState::Unavailable,
                    },
                };
                match t.Xml() {
                    Ok(x) => {
                        let xml = x.to_string();
                        // Full XML continues to be hashed for change tracking.
                        self.stamp(id, xml.as_bytes());
                        if !n.starts_with("\\Microsoft\\") {
                            let assessment = RustyScan::task_core::parse_and_assess_task_xml(
                                &n,
                                state,
                                Some(&xml),
                            );
                            self.note(assessment.severity.label(), "Task", &n, &assessment.summary);
                        }
                    }
                    Err(_) => {
                        self.errors += 1;
                        self.stamp(id, state.label().as_bytes());
                        if !n.starts_with("\\Microsoft\\") {
                            let assessment =
                                RustyScan::task_core::parse_and_assess_task_xml(&n, state, None);
                            self.note("Info", "Task", &n, &assessment.summary);
                        }
                    }
                }
            }
            let sub = folder.GetFolders(0)?;
            for i in 1..=sub.Count()? {
                if sub
                    .get_Item(&VARIANT::from(i))
                    .and_then(|x| self.task_folder(&x, d + 1))
                    .is_err()
                {
                    self.errors += 1
                }
            }
        }
        Ok(())
    }

    fn processes(&mut self) {
        unsafe {
            let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if h == INVALID_HANDLE_VALUE {
                self.errors += 1;
                return;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of_val(&e) as u32;
            let mut more = Process32FirstW(h, &mut e);
            while more != 0 {
                let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !p.is_null() {
                    let mut buf = [0u16; 2048];
                    let mut n = buf.len() as u32;
                    if QueryFullProcessImageNameW(p, 0, buf.as_mut_ptr(), &mut n) != 0 {
                        self.processes += 1;
                        let name = String::from_utf16_lossy(&buf[..n as usize]);
                        let low = name.to_lowercase();
                        if low.contains("\\temp\\")
                            || low.contains("\\$recycle.bin\\")
                            || low.contains("\\downloads\\")
                        {
                            let sig = watch::trust(Path::new(&name));
                            self.note(
                                "Review",
                                "Process",
                                &name,
                                &format!("Running from temporary/download storage. {sig}"),
                            )
                        }
                    }
                    CloseHandle(p);
                }
                more = Process32NextW(h, &mut e);
            }
            CloseHandle(h);
        }
    }
}
