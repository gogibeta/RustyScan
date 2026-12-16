//! Shared native OS collectors for Memory, Startup, Network, and Browsers.
//!
//! Used directly by `rustyscanctl` (headless CLI & MCP with zero GUI dependency)
//! AND by the Windows desktop app (`RustyScan.exe`).
//!
//! Truthfulness guarantees:
//! - Every collector returns a `CollectorMeta` envelope (`fresh`, `collecting`,
//!   `partial`, `denied`, `stale`, `unavailable`, `unknown`) with `source`,
//!   `sample_time`, `age_secs`, `coverage`, and `last_error`.
//! - A missing snapshot file NEVER masquerades as 0 processes, 0 connections,
//!   or 0 startup items.
//! - Protected Windows processes are reported safely (`access_denied: true`)
//!   without requiring administrator privileges.
//! - Under `RUSTYSCAN_TEST_MODE=1`, personal browser profile stores are NEVER inspected.

use crate::{
    data_root::{now_iso_utc, now_unix_ms, read_typed_in, write_typed_in, IsolationAuditCounters},
    memory_core::{
        accounting::MemoryAccountingEngine,
        browser_procs::{
            detect_browser_family_from_exe, execute_verified_tab_action, inspect_tab_integration,
            SanitizedBrowserFlags, VerifiedBrowserCatalog,
        },
        cleanup::{execute_force_end_process, CloseContext, ProcessForceEndExecutor},
        model::*,
        policy::{MemoryPolicyEngine, PolicyConfig},
        recommendations::evaluate_force_end_eligibility,
        spikes::SpikeRingBuffer,
        tree::{enrich_rows_and_groups, ProcessTreeEngine},
    },
};
use serde::{Deserialize, Serialize};
#[cfg(any(not(windows), test))]
use std::fs;
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageInfo {
    pub accessible: usize,
    pub inaccessible: usize,
    pub skipped: usize,
    pub total_observed: usize,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CollectorMeta {
    /// `"fresh" | "collecting" | "partial" | "denied" | "stale" | "unavailable" | "unknown"`
    pub status: String,
    pub source: String,
    pub sample_time: String,
    pub sample_unix_ms: u64,
    pub age_secs: u64,
    pub coverage: CoverageInfo,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedMemoryRecord {
    pub meta: CollectorMeta,
    pub snapshot: MemorySnapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryQueryOptions {
    pub refresh: bool,
    pub max_age_secs: Option<u64>,
    pub samples: usize,
    pub interval_ms: u64,
}

impl Default for MemoryQueryOptions {
    fn default() -> Self {
        Self {
            refresh: false,
            max_age_secs: Some(15),
            samples: 1,
            interval_ms: 250,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub location: String,
    pub scope: String,
    pub enabled: bool,
    pub protected: bool,
    pub suspicious: bool,
    pub can_toggle: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartupInventory {
    pub meta: CollectorMeta,
    pub items: Option<Vec<StartupItem>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkRow {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub suspicious: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkInventory {
    pub meta: CollectorMeta,
    pub connections: Option<Vec<NetworkRow>>,
}

pub use crate::browser_core::{
    BrowserAuditResult, BrowserCacheClassStat, BrowserExtensionRow, BrowserProfileRow,
    BrowserRootSummary,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserInventory {
    pub meta: CollectorMeta,
    pub profiles_checked: Option<usize>,
    pub profiles: Option<Vec<BrowserProfileRow>>,
    pub extensions: Option<Vec<BrowserExtensionRow>>,
    pub shared_cache_classes: Vec<BrowserCacheClassStat>,
    pub roots: Vec<BrowserRootSummary>,
    pub total_inventory_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_protected_bytes: u64,
    pub locked_or_unreadable_files: u64,
    pub coverage_status: String,
    pub retry_hint: Option<String>,
}

// ============================================================================
// Windows native Win32 collectors & safe-close executor
// ============================================================================

#[cfg(windows)]
pub mod win_native {
    use super::*;
    use crate::data_root::read_bounded;
    use crate::memory_core::browser_procs::parse_sanitized_browser_flags_from_cmdline;
    use crate::memory_core::cleanup::ProcessCloseExecutor;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::net::Ipv4Addr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    use windows_sys::core::BOOL;
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::{
        Foundation::*,
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        },
        Networking::WinSock::AF_INET,
        Security::{
            Cryptography::*, GetTokenInformation, TokenElevation, TokenUser, WinTrust::*,
            TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
        },
        System::{
            Diagnostics::ToolHelp::*,
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Performance::*,
            ProcessStatus::*,
            Registry::*,
            SystemInformation::{
                GetPhysicallyInstalledSystemMemory, GetSystemInfo, GetTickCount64,
                GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
            },
            Threading::*,
        },
        UI::WindowsAndMessaging::*,
    };

    pub fn wide_str(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    pub struct SafeHandle(HANDLE);

    impl SafeHandle {
        pub fn new(h: HANDLE) -> Option<Self> {
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(h))
            }
        }
        pub fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for SafeHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub struct PdhSampler {
        query: PDH_HQUERY,
        standby_normal: Option<PDH_HCOUNTER>,
        standby_core: Option<PDH_HCOUNTER>,
        standby_reserve: Option<PDH_HCOUNTER>,
        free_zero: Option<PDH_HCOUNTER>,
        modified: Option<PDH_HCOUNTER>,
        paged_resident: Option<PDH_HCOUNTER>,
        page_reads: Option<PDH_HCOUNTER>,
        page_writes: Option<PDH_HCOUNTER>,
        pages_sec: Option<PDH_HCOUNTER>,
        gpu_engine_util: Option<PDH_HCOUNTER>,
        gpu_proc_mem: Option<PDH_HCOUNTER>,
        primed: bool,
        init_error: Option<String>,
    }

    unsafe impl Send for PdhSampler {}

    fn parse_pid_from_pdh_gpu_instance(inst: &str) -> Option<u32> {
        let low = inst.to_ascii_lowercase();
        let after = low.strip_prefix("pid_")?;
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    }

    impl PdhSampler {
        pub fn new() -> Self {
            unsafe {
                let mut query: PDH_HQUERY = null_mut();
                let st = PdhOpenQueryW(null(), 0, &mut query);
                if st != 0 || query.is_null() {
                    return Self {
                        query: null_mut(),
                        standby_normal: None,
                        standby_core: None,
                        standby_reserve: None,
                        free_zero: None,
                        modified: None,
                        paged_resident: None,
                        page_reads: None,
                        page_writes: None,
                        pages_sec: None,
                        gpu_engine_util: None,
                        gpu_proc_mem: None,
                        primed: false,
                        init_error: Some(format!("PdhOpenQueryW failed (0x{st:08X})")),
                    };
                }
                let add = |path: &str| -> Option<PDH_HCOUNTER> {
                    let mut counter: PDH_HCOUNTER = null_mut();
                    let w = wide_str(path.as_ref());
                    if PdhAddEnglishCounterW(query, w.as_ptr(), 0, &mut counter) == 0
                        && !counter.is_null()
                    {
                        Some(counter)
                    } else {
                        None
                    }
                };
                let mut s = Self {
                    query,
                    standby_normal: add(r"\Memory\Standby Cache Normal Priority Bytes"),
                    standby_core: add(r"\Memory\Standby Cache Core Bytes"),
                    standby_reserve: add(r"\Memory\Standby Cache Reserve Bytes"),
                    free_zero: add(r"\Memory\Free & Zero Page List Bytes"),
                    modified: add(r"\Memory\Modified Page List Bytes"),
                    paged_resident: add(r"\Memory\Pool Paged Resident Bytes"),
                    page_reads: add(r"\Memory\Page Reads/sec"),
                    page_writes: add(r"\Memory\Page Writes/sec"),
                    pages_sec: add(r"\Memory\Pages/sec"),
                    gpu_engine_util: add(r"\GPU Engine(*)\Utilization Percentage"),
                    gpu_proc_mem: add(r"\GPU Process Memory(*)\Dedicated Usage"),
                    primed: false,
                    init_error: None,
                };
                if PdhCollectQueryData(s.query) == 0 {
                    s.primed = true;
                }
                s
            }
        }

        /// Best-effort per-PID GPU utilization % and dedicated GPU memory from Windows PDH.
        /// Returns empty maps when PDH GPU counters are unavailable (never fabricates GPU stats).
        pub fn sample_gpu_by_pid(&self) -> (HashMap<u32, f64>, HashMap<u32, u64>) {
            let mut util_map: HashMap<u32, f64> = HashMap::new();
            let mut mem_map: HashMap<u32, u64> = HashMap::new();
            if self.query.is_null() || !self.primed {
                return (util_map, mem_map);
            }
            unsafe {
                if let Some(h) = self.gpu_engine_util {
                    let mut buf_size = 0u32;
                    let mut item_count = 0u32;
                    let _ = PdhGetFormattedCounterArrayW(
                        h,
                        PDH_FMT_DOUBLE,
                        &mut buf_size,
                        &mut item_count,
                        null_mut(),
                    );
                    if buf_size > 0 && item_count > 0 && buf_size <= 16 * 1024 * 1024 {
                        let mut raw = vec![0u8; buf_size as usize];
                        let ptr = raw.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
                        if PdhGetFormattedCounterArrayW(
                            h,
                            PDH_FMT_DOUBLE,
                            &mut buf_size,
                            &mut item_count,
                            ptr,
                        ) == 0
                        {
                            let slice = std::slice::from_raw_parts(ptr, item_count as usize);
                            for it in slice {
                                if it.FmtValue.CStatus != 0 || it.szName.is_null() {
                                    continue;
                                }
                                let mut len = 0usize;
                                while *it.szName.add(len) != 0 && len < 260 {
                                    len += 1;
                                }
                                let inst = String::from_utf16_lossy(std::slice::from_raw_parts(
                                    it.szName, len,
                                ));
                                if let Some(pid) = parse_pid_from_pdh_gpu_instance(&inst) {
                                    let v = it.FmtValue.Anonymous.doubleValue;
                                    if v.is_finite() && v >= 0.0 {
                                        *util_map.entry(pid).or_insert(0.0) += v;
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(h) = self.gpu_proc_mem {
                    let mut buf_size = 0u32;
                    let mut item_count = 0u32;
                    let _ = PdhGetFormattedCounterArrayW(
                        h,
                        PDH_FMT_LARGE,
                        &mut buf_size,
                        &mut item_count,
                        null_mut(),
                    );
                    if buf_size > 0 && item_count > 0 && buf_size <= 16 * 1024 * 1024 {
                        let mut raw = vec![0u8; buf_size as usize];
                        let ptr = raw.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
                        if PdhGetFormattedCounterArrayW(
                            h,
                            PDH_FMT_LARGE,
                            &mut buf_size,
                            &mut item_count,
                            ptr,
                        ) == 0
                        {
                            let slice = std::slice::from_raw_parts(ptr, item_count as usize);
                            for it in slice {
                                if it.FmtValue.CStatus != 0 || it.szName.is_null() {
                                    continue;
                                }
                                let mut len = 0usize;
                                while *it.szName.add(len) != 0 && len < 260 {
                                    len += 1;
                                }
                                let inst = String::from_utf16_lossy(std::slice::from_raw_parts(
                                    it.szName, len,
                                ));
                                if let Some(pid) = parse_pid_from_pdh_gpu_instance(&inst) {
                                    let v = it.FmtValue.Anonymous.largeValue;
                                    if v >= 0 {
                                        let entry = mem_map.entry(pid).or_insert(0);
                                        *entry = entry.saturating_add(v as u64);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for v in util_map.values_mut() {
                *v = v.clamp(0.0, 100.0);
            }
            (util_map, mem_map)
        }

        pub fn sample(&mut self) -> PerfCountersRaw {
            if self.query.is_null() {
                return PerfCountersRaw {
                    pdh_available: false,
                    pdh_error: self.init_error.clone(),
                    ..Default::default()
                };
            }
            unsafe {
                let st = PdhCollectQueryData(self.query);
                if st != 0 {
                    return PerfCountersRaw {
                        pdh_available: false,
                        pdh_error: Some(format!("PdhCollectQueryData failed (0x{st:08X})")),
                        ..Default::default()
                    };
                }
                let read_u64 = |c: Option<PDH_HCOUNTER>| -> Option<u64> {
                    let h = c?;
                    let mut val: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
                    if PdhGetFormattedCounterValue(h, PDH_FMT_LARGE, null_mut(), &mut val) == 0
                        && val.CStatus == 0
                    {
                        let v = val.Anonymous.largeValue;
                        (v >= 0).then_some(v as u64)
                    } else {
                        None
                    }
                };
                let read_f64 = |c: Option<PDH_HCOUNTER>, primed: bool| -> Option<f64> {
                    if !primed {
                        return None;
                    }
                    let h = c?;
                    let mut val: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
                    if PdhGetFormattedCounterValue(h, PDH_FMT_DOUBLE, null_mut(), &mut val) == 0
                        && val.CStatus == 0
                    {
                        let v = val.Anonymous.doubleValue;
                        (v.is_finite() && v >= 0.0).then_some(v)
                    } else {
                        None
                    }
                };

                let standby = match (
                    read_u64(self.standby_normal),
                    read_u64(self.standby_core),
                    read_u64(self.standby_reserve),
                ) {
                    (Some(a), Some(b), Some(c)) => Some(a.saturating_add(b).saturating_add(c)),
                    (Some(a), Some(b), None) => Some(a.saturating_add(b)),
                    (Some(a), None, None) => Some(a),
                    _ => None,
                };
                let was_primed = self.primed;
                self.primed = true;

                PerfCountersRaw {
                    standby_bytes: standby,
                    free_and_zeroed_bytes: read_u64(self.free_zero),
                    modified_bytes: read_u64(self.modified),
                    resident_paged_pool_bytes: read_u64(self.paged_resident),
                    compressed_memory_bytes: None,
                    page_reads_per_sec: read_f64(self.page_reads, was_primed),
                    page_writes_per_sec: read_f64(self.page_writes, was_primed),
                    pages_per_sec: read_f64(self.pages_sec, was_primed),
                    cumulative_page_reads: None,
                    pdh_available: true,
                    pdh_error: None,
                }
            }
        }
    }

    impl Drop for PdhSampler {
        fn drop(&mut self) {
            if !self.query.is_null() {
                unsafe {
                    PdhCloseQuery(self.query);
                }
            }
        }
    }

    pub fn logical_cpu_count() -> u32 {
        unsafe {
            let mut info: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut info);
            info.dwNumberOfProcessors.max(1)
        }
    }

    fn is_handle_elevated(h_proc: HANDLE) -> Option<bool> {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(h_proc, TOKEN_QUERY, &mut tok) == 0 {
                return None;
            }
            let _tok_guard = SafeHandle::new(tok)?;
            let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
            let mut ret_len = 0u32;
            if GetTokenInformation(
                tok,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            ) != 0
            {
                Some(elev.TokenIsElevated != 0)
            } else {
                None
            }
        }
    }

    pub fn current_session_and_elevation() -> (u32, bool) {
        unsafe {
            let pid = GetCurrentProcessId();
            let mut sid = 0u32;
            ProcessIdToSessionId(pid, &mut sid);
            let elev = is_handle_elevated(GetCurrentProcess()).unwrap_or(false);
            (sid, elev)
        }
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    pub fn visible_windows_by_pid() -> HashMap<u32, String> {
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
            if style & WS_EX_TOOLWINDOW != 0 {
                return 1;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return 1;
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return 1;
            }
            let mut buf = vec![0u16; (len as usize).min(256) + 1];
            let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if got > 0 {
                let title = String::from_utf16_lossy(&buf[..got as usize])
                    .trim()
                    .to_string();
                if !title.is_empty() {
                    let map = &mut *(lparam as *mut HashMap<u32, String>);
                    map.entry(pid).or_insert(title);
                }
            }
            1
        }
        let mut map: HashMap<u32, String> = HashMap::new();
        unsafe {
            EnumWindows(
                Some(enum_cb),
                (&mut map as *mut HashMap<u32, String>) as LPARAM,
            );
        }
        map
    }

    pub fn collect_system_memory(pdh: &mut PdhSampler) -> Result<SystemMemoryRaw, String> {
        unsafe {
            let mut mem: MEMORYSTATUSEX = std::mem::zeroed();
            mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut mem) == 0 {
                return Err("GlobalMemoryStatusEx failed".into());
            }

            let mut installed_kb = 0u64;
            let installed_bytes =
                if GetPhysicallyInstalledSystemMemory(&mut installed_kb) != 0 && installed_kb > 0 {
                    Some(installed_kb.saturating_mul(1024))
                } else {
                    None
                };

            let mut pi: PERFORMANCE_INFORMATION = std::mem::zeroed();
            pi.cb = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
            let has_pi = K32GetPerformanceInfo(&mut pi, pi.cb) != 0;
            let page = if has_pi && pi.PageSize > 0 {
                pi.PageSize as u64
            } else {
                4096
            };

            let perf = pdh.sample();

            Ok(SystemMemoryRaw {
                timestamp_unix_ms: now_unix_ms(),
                monotonic_ms: GetTickCount64(),
                installed_physical_bytes: installed_bytes,
                usable_physical_bytes: mem.ullTotalPhys,
                available_physical_bytes: mem.ullAvailPhys,
                commit_current_bytes: has_pi.then(|| (pi.CommitTotal as u64).saturating_mul(page)),
                commit_limit_bytes: has_pi
                    .then(|| (pi.CommitLimit as u64).saturating_mul(page))
                    .or(Some(mem.ullTotalPageFile)),
                commit_peak_bytes: has_pi.then(|| (pi.CommitPeak as u64).saturating_mul(page)),
                system_cache_bytes: has_pi.then(|| (pi.SystemCache as u64).saturating_mul(page)),
                total_paged_pool_bytes: has_pi
                    .then(|| (pi.KernelPaged as u64).saturating_mul(page)),
                nonpaged_pool_bytes: has_pi
                    .then(|| (pi.KernelNonpaged as u64).saturating_mul(page)),
                perf,
            })
        }
    }

    fn format_sid_bytes(sid_ptr: *const u8) -> Option<String> {
        if sid_ptr.is_null() {
            return None;
        }
        unsafe {
            let rev = *sid_ptr;
            let sub_count = *sid_ptr.add(1) as usize;
            if rev != 1 || sub_count > 15 {
                return None;
            }
            let mut auth = 0u64;
            for i in 0..6 {
                auth = (auth << 8) | (*sid_ptr.add(2 + i) as u64);
            }
            let mut out = format!("S-{rev}-{auth}");
            for i in 0..sub_count {
                let off = 8 + i * 4;
                let sub = u32::from_le_bytes([
                    *sid_ptr.add(off),
                    *sid_ptr.add(off + 1),
                    *sid_ptr.add(off + 2),
                    *sid_ptr.add(off + 3),
                ]);
                out.push('-');
                out.push_str(&sub.to_string());
            }
            Some(out)
        }
    }

    fn query_token_user_sid(h_proc: HANDLE) -> Option<String> {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(h_proc, TOKEN_QUERY, &mut tok) == 0 {
                return None;
            }
            let _tok_guard = SafeHandle::new(tok)?;
            let mut needed = 0u32;
            let _ = GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut needed);
            if needed == 0 || needed > 4096 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed)
                == 0
            {
                return None;
            }
            let tu = &*(buf.as_ptr() as *const TOKEN_USER);
            format_sid_bytes(tu.User.Sid.cast())
        }
    }

    fn current_user_sid() -> Option<&'static str> {
        static CUR_SID: OnceLock<Option<String>> = OnceLock::new();
        CUR_SID
            .get_or_init(|| unsafe { query_token_user_sid(GetCurrentProcess()) })
            .as_deref()
    }

    fn query_process_io(h_proc: HANDLE) -> (Option<u64>, Option<u64>, Option<u64>) {
        unsafe {
            let mut io_c: IO_COUNTERS = std::mem::zeroed();
            if GetProcessIoCounters(h_proc, &mut io_c) != 0 {
                (
                    Some(io_c.ReadTransferCount),
                    Some(io_c.WriteTransferCount),
                    Some(io_c.OtherTransferCount),
                )
            } else {
                (None, None, None)
            }
        }
    }

    fn query_image_path_from_handle(h_proc: HANDLE) -> Option<String> {
        unsafe {
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h_proc, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            } else {
                None
            }
        }
    }

    /// Cached local Authenticode verification + signer subject name (never blocks on network:
    /// uses `WTD_CACHE_ONLY_URL_RETRIEVAL`; bounded cache keyed by path + size + mtime).
    fn query_verified_publisher_cached(image_path: &str) -> (Option<String>, bool) {
        static PUB_CACHE: OnceLock<Mutex<HashMap<(String, u64, u64), (Option<String>, bool)>>> =
            OnceLock::new();
        let meta = match std::fs::metadata(image_path) {
            Ok(m) => m,
            Err(_) => return (None, false),
        };
        let len = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = (image_path.to_ascii_lowercase(), len, mtime);
        let cache = PUB_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock() {
            if let Some(hit) = guard.get(&key) {
                return hit.clone();
            }
        }

        let res = verify_authenticode_publisher_uncached(image_path);
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= 512 {
                guard.clear();
            }
            guard.insert(key, res.clone());
        }
        res
    }

    fn verify_authenticode_publisher_uncached(image_path: &str) -> (Option<String>, bool) {
        let wpath = wide_str(std::ffi::OsStr::new(image_path));
        let mut input = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wpath.as_ptr(),
            ..Default::default()
        };
        let mut v = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut input },
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let mut guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let code = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut guid,
                (&mut v as *mut WINTRUST_DATA).cast(),
            )
        };
        v.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut guid,
                (&mut v as *mut WINTRUST_DATA).cast(),
            );
        }
        if code != 0 {
            return (None, false);
        }

        // Extract signer certificate display name from the embedded PKCS7 signature.
        let mut store: HCERTSTORE = null_mut();
        let mut hmsg: *mut core::ffi::c_void = null_mut();
        let mut enc_type = 0u32;
        let mut content_type = 0u32;
        let mut format_type = 0u32;
        let ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wpath.as_ptr().cast(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut enc_type,
                &mut content_type,
                &mut format_type,
                &mut store,
                &mut hmsg,
                null_mut(),
            )
        };
        if ok == 0 || store.is_null() {
            return (Some("Verified publisher".into()), true);
        }
        let mut publisher: Option<String> = None;
        unsafe {
            let mut cert = CertEnumCertificatesInStore(store, null());
            while !cert.is_null() {
                let mut name_buf = vec![0u16; 256];
                let got = CertGetNameStringW(
                    cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    null(),
                    name_buf.as_mut_ptr(),
                    name_buf.len() as u32,
                );
                if got > 1 {
                    let s = String::from_utf16_lossy(&name_buf[..(got as usize).saturating_sub(1)])
                        .trim()
                        .to_string();
                    let low = s.to_ascii_lowercase();
                    // Prefer leaf signer certificate over root/intermediate CAs or timestampers.
                    let looks_like_ca = low.contains("root")
                        || low.contains("authority")
                        || low.contains("timestamp")
                        || low.contains("pca")
                        || low.contains("ca ");
                    if !s.is_empty() && (!looks_like_ca || publisher.is_none()) {
                        publisher = Some(s);
                        if !looks_like_ca {
                            CertFreeCertificateContext(cert);
                            break;
                        }
                    }
                }
                cert = CertEnumCertificatesInStore(store, cert);
            }
            CertCloseStore(store, 0);
            if !hmsg.is_null() {
                CryptMsgClose(hmsg);
            }
        }
        (
            publisher.or_else(|| Some("Verified publisher".into())),
            true,
        )
    }

    #[repr(C)]
    struct NtUnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    /// Transiently read a browser process's command line via `NtQueryInformationProcess`
    /// (`ProcessCommandLineInformation = 60`), parse ONLY sanitized structural flags
    /// (`--type`, `--utility-sub-type`, `--extension-process`, `--profile-directory`),
    /// and immediately drop the raw command line. NEVER called for non-browser executables!
    fn query_browser_sanitized_flags_win(h_proc: HANDLE) -> Option<SanitizedBrowserFlags> {
        type NtQueryProcFn =
            unsafe extern "system" fn(HANDLE, u32, *mut core::ffi::c_void, u32, *mut u32) -> i32;
        static NT_QUERY: OnceLock<Option<NtQueryProcFn>> = OnceLock::new();
        let func = (*NT_QUERY.get_or_init(|| unsafe {
            let ntdll = wide_str(std::ffi::OsStr::new("ntdll.dll"));
            let hmod = GetModuleHandleW(ntdll.as_ptr());
            if hmod.is_null() {
                return None;
            }
            let proc = GetProcAddress(hmod, b"NtQueryInformationProcess\0".as_ptr());
            proc.map(|f| std::mem::transmute::<_, NtQueryProcFn>(f))
        }))?;

        const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
        let mut needed = 0u32;
        unsafe {
            let _ = func(
                h_proc,
                PROCESS_COMMAND_LINE_INFORMATION,
                null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 || needed > 65536 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            let status = func(
                h_proc,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            );
            if status < 0 {
                return None;
            }
            let us = &*(buf.as_ptr() as *const NtUnicodeString);
            if us.buffer.is_null() || us.length == 0 {
                return None;
            }
            let wchar_len = (us.length as usize) / 2;
            let slice = std::slice::from_raw_parts(us.buffer, wchar_len);
            let transient_cmdline = String::from_utf16_lossy(slice);
            let parsed = parse_sanitized_browser_flags_from_cmdline(&transient_cmdline);
            drop(transient_cmdline);
            Some(parsed)
        }
    }

    pub fn collect_processes() -> Result<Vec<RawProcessSample>, String> {
        collect_processes_with_gpu(None)
    }

    pub fn collect_processes_with_gpu(
        pdh: Option<&mut PdhSampler>,
    ) -> Result<Vec<RawProcessSample>, String> {
        let windows = visible_windows_by_pid();
        let (gpu_util_map, gpu_mem_map) = pdh
            .map(|p| p.sample_gpu_by_pid())
            .unwrap_or_else(|| (HashMap::new(), HashMap::new()));
        let my_sid = current_user_sid();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            let Some(snap_guard) = SafeHandle::new(snap) else {
                return Err("CreateToolhelp32Snapshot failed".into());
            };

            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut out = Vec::with_capacity(256);

            if Process32FirstW(snap_guard.raw(), &mut entry) == 0 {
                return Ok(out);
            }

            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let name = String::from_utf16_lossy(&entry.szExeFile)
                    .trim_end_matches('\0')
                    .to_string();

                let mut session_id = None;
                let mut sid_val = 0u32;
                if ProcessIdToSessionId(pid, &mut sid_val) != 0 {
                    session_id = Some(sid_val);
                }

                let window_title = windows.get(&pid).cloned();
                let has_visible_window = window_title.is_some();
                let lower = name.to_ascii_lowercase();
                let is_service = session_id == Some(0)
                    || matches!(
                        lower.as_str(),
                        "svchost.exe" | "services.exe" | "spoolsv.exe"
                    );

                if pid == 0 || pid == 4 {
                    out.push(RawProcessSample {
                        pid,
                        parent_pid: ppid,
                        name,
                        session_id,
                        is_elevated: Some(true),
                        is_protected: true,
                        is_service: true,
                        access_denied: true,
                        is_current_user: Some(false),
                        ..Default::default()
                    });
                } else {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if let Some(proc_guard) = SafeHandle::new(h) {
                        let [mut ct, mut et, mut kt, mut ut] = [FILETIME {
                            dwLowDateTime: 0,
                            dwHighDateTime: 0,
                        }; 4];
                        let has_times =
                            GetProcessTimes(proc_guard.raw(), &mut ct, &mut et, &mut kt, &mut ut)
                                != 0;
                        let create_time_100ns = has_times.then(|| filetime_to_u64(ct));
                        let cpu_time_100ns = has_times
                            .then(|| filetime_to_u64(kt).saturating_add(filetime_to_u64(ut)));

                        let mut pm2: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
                        pm2.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
                        let (pws, pws_est, tws, priv_commit) = if K32GetProcessMemoryInfo(
                            proc_guard.raw(),
                            (&mut pm2 as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
                            pm2.cb,
                        ) != 0
                        {
                            (
                                Some(pm2.PrivateWorkingSetSize as u64),
                                false,
                                Some(pm2.WorkingSetSize as u64),
                                Some(pm2.PrivateUsage as u64),
                            )
                        } else {
                            let mut pm: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
                            pm.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
                            if K32GetProcessMemoryInfo(
                                proc_guard.raw(),
                                (&mut pm as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                                pm.cb,
                            ) != 0
                            {
                                let est = (pm.WorkingSetSize as u64).min(pm.PrivateUsage as u64);
                                (
                                    Some(est),
                                    true,
                                    Some(pm.WorkingSetSize as u64),
                                    Some(pm.PrivateUsage as u64),
                                )
                            } else {
                                (None, false, None, None)
                            }
                        };

                        let (io_read_bytes, io_write_bytes, io_other_bytes) =
                            query_process_io(proc_guard.raw());
                        let is_elevated = is_handle_elevated(proc_guard.raw());
                        let is_protected = is_elevated.is_none() && session_id == Some(0);
                        let owner_id = query_token_user_sid(proc_guard.raw());
                        let is_current_user = match (owner_id.as_deref(), my_sid) {
                            (Some(o), Some(me)) => Some(o.eq_ignore_ascii_case(me)),
                            _ => None,
                        };
                        let image_path = query_image_path_from_handle(proc_guard.raw());
                        let (publisher, publisher_verified) = image_path
                            .as_deref()
                            .map(query_verified_publisher_cached)
                            .unwrap_or((None, false));
                        let browser_flags = if detect_browser_family_from_exe(&name).is_some() {
                            query_browser_sanitized_flags_win(proc_guard.raw())
                        } else {
                            None
                        };

                        out.push(RawProcessSample {
                            pid,
                            parent_pid: ppid,
                            name,
                            create_time_100ns,
                            private_working_set_bytes: pws,
                            private_ws_is_estimate: pws_est,
                            total_working_set_bytes: tws,
                            private_commit_bytes: priv_commit,
                            cpu_time_100ns,
                            session_id,
                            has_visible_window,
                            window_title,
                            is_elevated,
                            is_protected,
                            is_service,
                            access_denied: false,
                            image_path,
                            io_read_bytes,
                            io_write_bytes,
                            io_other_bytes,
                            gpu_pct: gpu_util_map.get(&pid).copied(),
                            gpu_dedicated_bytes: gpu_mem_map.get(&pid).copied(),
                            publisher,
                            publisher_verified,
                            is_current_user,
                            owner_id,
                            browser_flags,
                        });
                    } else {
                        out.push(RawProcessSample {
                            pid,
                            parent_pid: ppid,
                            name,
                            session_id,
                            has_visible_window,
                            window_title,
                            is_elevated: None,
                            is_protected: true,
                            is_service,
                            access_denied: true,
                            is_current_user: Some(false),
                            gpu_pct: gpu_util_map.get(&pid).copied(),
                            gpu_dedicated_bytes: gpu_mem_map.get(&pid).copied(),
                            ..Default::default()
                        });
                    }
                }

                if Process32NextW(snap_guard.raw(), &mut entry) == 0 {
                    break;
                }
            }
            Ok(out)
        }
    }

    pub fn query_process_image_path(pid: u32, expected_create_time: Option<u64>) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            let guard = SafeHandle::new(h)?;
            if let Some(exp_ct) = expected_create_time {
                let mut ct = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut z = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                if GetProcessTimes(guard.raw(), &mut ct, &mut z, &mut z, &mut z) == 0
                    || filetime_to_u64(ct) != exp_ct
                {
                    return None;
                }
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(guard.raw(), 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
            {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            } else {
                None
            }
        }
    }

    pub struct WinCloseExecutor;

    impl WinCloseExecutor {
        fn find_visible_windows(pid: u32) -> Vec<HWND> {
            struct Ctx {
                pid: u32,
                hwnds: Vec<HWND>,
            }
            unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
                if IsWindowVisible(hwnd) == 0 {
                    return 1;
                }
                let style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
                if style & WS_EX_TOOLWINDOW != 0 {
                    return 1;
                }
                let mut win_pid = 0u32;
                GetWindowThreadProcessId(hwnd, &mut win_pid);
                let ctx = &mut *(lparam as *mut Ctx);
                if win_pid == ctx.pid {
                    ctx.hwnds.push(hwnd);
                }
                1
            }
            let mut ctx = Ctx {
                pid,
                hwnds: Vec::new(),
            };
            unsafe {
                EnumWindows(Some(cb), (&mut ctx as *mut Ctx) as LPARAM);
            }
            ctx.hwnds
        }

        fn verify_identity(target: &CloseTarget) -> Result<SafeHandle, CloseActionOutcome> {
            unsafe {
                let h = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | 0x0010_0000,
                    0,
                    target.pid,
                );
                let Some(guard) = SafeHandle::new(h) else {
                    return Err(CloseActionOutcome::AlreadyExited);
                };
                let mut ct = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut z = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                if GetProcessTimes(guard.raw(), &mut ct, &mut z, &mut z, &mut z) == 0
                    || filetime_to_u64(ct) != target.create_time_100ns
                {
                    return Err(CloseActionOutcome::IdentityChangedAborted);
                }
                let mut sid = 0u32;
                if ProcessIdToSessionId(target.pid, &mut sid) == 0 || sid != target.session_id {
                    return Err(CloseActionOutcome::IdentityChangedAborted);
                }
                let mut buf = vec![0u16; 512];
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(guard.raw(), 0, buf.as_mut_ptr(), &mut len) != 0
                    && len > 0
                {
                    let full = String::from_utf16_lossy(&buf[..len as usize]);
                    let base = Path::new(&full)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if !base.eq_ignore_ascii_case(&target.name) {
                        return Err(CloseActionOutcome::IdentityChangedAborted);
                    }
                }
                Ok(guard)
            }
        }
    }

    impl ProcessCloseExecutor for WinCloseExecutor {
        fn now_unix_ms(&self) -> u64 {
            now_unix_ms()
        }

        fn read_available_bytes(&self) -> u64 {
            unsafe {
                let mut mem: MEMORYSTATUSEX = std::mem::zeroed();
                mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
                if GlobalMemoryStatusEx(&mut mem) != 0 {
                    mem.ullAvailPhys
                } else {
                    0
                }
            }
        }

        fn read_target_private_bytes(&self, target: &CloseTarget) -> u64 {
            let Ok(guard) = Self::verify_identity(target) else {
                return 0;
            };
            unsafe {
                let mut pm2: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
                pm2.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
                if K32GetProcessMemoryInfo(
                    guard.raw(),
                    (&mut pm2 as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
                    pm2.cb,
                ) != 0
                {
                    return pm2.PrivateWorkingSetSize as u64;
                }
                let mut pm: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
                pm.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
                if K32GetProcessMemoryInfo(
                    guard.raw(),
                    (&mut pm as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                    pm.cb,
                ) != 0
                {
                    return (pm.WorkingSetSize as u64).min(pm.PrivateUsage as u64);
                }
                0
            }
        }

        fn revalidate_and_request_close(&mut self, target: &CloseTarget) -> CloseActionOutcome {
            let guard = match Self::verify_identity(target) {
                Ok(g) => g,
                Err(outcome) => return outcome,
            };
            let hwnds = Self::find_visible_windows(target.pid);
            if hwnds.is_empty() {
                return CloseActionOutcome::IdentityChangedAborted;
            }
            let mut posted = false;
            unsafe {
                for hwnd in hwnds {
                    if PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 {
                        posted = true;
                    }
                }
            }
            if !posted {
                return CloseActionOutcome::Failed("Unable to post WM_CLOSE to window.".into());
            }
            let deadline = Instant::now() + Duration::from_millis(3500);
            unsafe {
                while Instant::now() < deadline {
                    if WaitForSingleObject(guard.raw(), 150) == WAIT_OBJECT_0 {
                        return CloseActionOutcome::ClosedGracefully;
                    }
                }
            }
            CloseActionOutcome::StillRunningUserPromptOrRefused
        }
    }

    /// Separate Windows force-end executor (`TerminateProcess`) for human-approved, verified
    /// current-user targets ONLY. Revalidates live PID + start time + session + owner SID +
    /// non-elevated + image name immediately before termination. NEVER escalates privileges.
    pub struct WinForceEndExecutor;

    impl WinForceEndExecutor {
        fn open_and_verify(
            target: &ForceEndTarget,
            access: u32,
        ) -> Result<SafeHandle, ForceEndOutcome> {
            if target.pid <= 4 || target.pid == std::process::id() {
                return Err(ForceEndOutcome::RefusedByPolicy(
                    "Critical system or self process refused.".into(),
                ));
            }
            unsafe {
                let h = OpenProcess(access, 0, target.pid);
                let Some(guard) = SafeHandle::new(h) else {
                    // Distinguish already-exited vs access-denied safely.
                    let probe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, target.pid);
                    if SafeHandle::new(probe).is_none() {
                        return Err(ForceEndOutcome::AlreadyExited);
                    }
                    return Err(ForceEndOutcome::RefusedByPolicy(
                        "Access denied without privilege escalation.".into(),
                    ));
                };
                let mut ct = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut z = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                if GetProcessTimes(guard.raw(), &mut ct, &mut z, &mut z, &mut z) == 0
                    || filetime_to_u64(ct) != target.create_time_100ns
                {
                    return Err(ForceEndOutcome::IdentityOrOwnerChangedAborted);
                }
                let mut sid = 0u32;
                if ProcessIdToSessionId(target.pid, &mut sid) == 0 || sid != target.session_id {
                    return Err(ForceEndOutcome::IdentityOrOwnerChangedAborted);
                }
                if is_handle_elevated(guard.raw()) == Some(true) {
                    return Err(ForceEndOutcome::RefusedByPolicy(
                        "Elevated process refused (no privilege escalation).".into(),
                    ));
                }
                let live_owner = query_token_user_sid(guard.raw());
                let cur_owner = current_user_sid();
                match (live_owner.as_deref(), cur_owner) {
                    (Some(lo), Some(co))
                        if lo.eq_ignore_ascii_case(co)
                            && lo.eq_ignore_ascii_case(&target.owner_id) => {}
                    _ => return Err(ForceEndOutcome::IdentityOrOwnerChangedAborted),
                }
                if let Some(full) = query_image_path_from_handle(guard.raw()) {
                    let base = Path::new(&full)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if !base.eq_ignore_ascii_case(&target.name) {
                        return Err(ForceEndOutcome::IdentityOrOwnerChangedAborted);
                    }
                }
                Ok(guard)
            }
        }
    }

    impl ProcessForceEndExecutor for WinForceEndExecutor {
        fn now_unix_ms(&self) -> u64 {
            now_unix_ms()
        }

        fn read_available_bytes(&self) -> u64 {
            unsafe {
                let mut mem: MEMORYSTATUSEX = std::mem::zeroed();
                mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
                if GlobalMemoryStatusEx(&mut mem) != 0 {
                    mem.ullAvailPhys
                } else {
                    0
                }
            }
        }

        fn read_target_private_bytes(&self, target: &ForceEndTarget) -> u64 {
            let Ok(guard) = Self::open_and_verify(target, PROCESS_QUERY_LIMITED_INFORMATION) else {
                return 0;
            };
            unsafe {
                let mut pm2: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
                pm2.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
                if K32GetProcessMemoryInfo(
                    guard.raw(),
                    (&mut pm2 as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
                    pm2.cb,
                ) != 0
                {
                    return pm2.PrivateWorkingSetSize as u64;
                }
                0
            }
        }

        fn revalidate_and_force_end(&mut self, target: &ForceEndTarget) -> ForceEndOutcome {
            let guard = match Self::open_and_verify(
                target,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | 0x0010_0000,
            ) {
                Ok(g) => g,
                Err(outcome) => return outcome,
            };
            unsafe {
                if TerminateProcess(guard.raw(), 1) == 0 {
                    return ForceEndOutcome::Failed("TerminateProcess returned failure.".into());
                }
                let deadline = Instant::now() + Duration::from_millis(2000);
                while Instant::now() < deadline {
                    if WaitForSingleObject(guard.raw(), 100) == WAIT_OBJECT_0 {
                        return ForceEndOutcome::Terminated;
                    }
                }
            }
            ForceEndOutcome::Terminated
        }
    }

    // Native Windows Startup Registry Collector & Toggler
    const HKCU_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const HKLM_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const HKCU_DISABLED: &str = r"Software\RustyScan\DisabledRun";

    fn read_run_key(root: HKEY, subkey: &str) -> Result<Vec<(String, String)>, String> {
        let mut out = vec![];
        unsafe {
            let mut h = null_mut();
            let rc = RegOpenKeyExW(
                root,
                wide_str(subkey.as_ref()).as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
                &mut h,
            );
            if rc == 2 {
                // Key does not exist yet (e.g., DisabledRun) -> genuinely 0 entries
                return Ok(out);
            }
            if rc != 0 {
                return Err(format!("RegOpenKeyExW({subkey}) failed with code {rc}"));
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
        Ok(out)
    }

    fn set_hkcu_value(subkey: &str, name: &str, val: Option<&str>) -> io::Result<()> {
        unsafe {
            let mut h = null_mut();
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide_str(subkey.as_ref()).as_ptr(),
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
            let wname = wide_str(name.as_ref());
            let code = if let Some(v) = val {
                let wval = wide_str(v.as_ref());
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

    pub fn collect_startup(allowlist: &[String]) -> StartupInventory {
        let mut rows = Vec::new();
        let mut errors = Vec::new();
        let mut inaccessible = 0usize;

        match read_run_key(HKEY_CURRENT_USER, HKCU_RUN) {
            Ok(list) => {
                for (name, cmd) in list {
                    let protected = is_startup_protected(&name, &cmd, allowlist);
                    rows.push(StartupItem {
                        suspicious: is_startup_suspicious(&cmd),
                        protected,
                        can_toggle: !protected,
                        name,
                        command: cmd,
                        location: "HKCU\\Run".into(),
                        scope: "User".into(),
                        enabled: true,
                    });
                }
            }
            Err(e) => {
                inaccessible += 1;
                errors.push(e);
            }
        }
        match read_run_key(HKEY_CURRENT_USER, HKCU_DISABLED) {
            Ok(list) => {
                for (name, cmd) in list {
                    let protected = is_startup_protected(&name, &cmd, allowlist);
                    rows.push(StartupItem {
                        suspicious: is_startup_suspicious(&cmd),
                        protected,
                        can_toggle: true,
                        name,
                        command: cmd,
                        location: "HKCU\\Run (Disabled by RustyScan)".into(),
                        scope: "User".into(),
                        enabled: false,
                    });
                }
            }
            Err(e) => {
                inaccessible += 1;
                errors.push(e);
            }
        }
        match read_run_key(HKEY_LOCAL_MACHINE, HKLM_RUN) {
            Ok(list) => {
                for (name, cmd) in list {
                    let protected = is_startup_protected(&name, &cmd, allowlist);
                    rows.push(StartupItem {
                        suspicious: is_startup_suspicious(&cmd),
                        protected,
                        can_toggle: false,
                        name,
                        command: cmd,
                        location: "HKLM\\Run".into(),
                        scope: "Machine".into(),
                        enabled: true,
                    });
                }
            }
            Err(e) => {
                inaccessible += 1;
                errors.push(e);
            }
        }

        rows.sort_by_key(|r| (!r.suspicious, !r.enabled, r.name.to_ascii_lowercase()));
        let status = if errors.is_empty() {
            "fresh"
        } else if !rows.is_empty() {
            "partial"
        } else {
            "denied"
        };
        StartupInventory {
            meta: CollectorMeta {
                status: status.into(),
                source: "win32_registry_live".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: 3usize.saturating_sub(inaccessible),
                    inaccessible,
                    skipped: 0,
                    total_observed: rows.len(),
                    notes: errors.clone(),
                },
                last_error: errors.first().cloned(),
            },
            items: Some(rows),
        }
    }

    pub fn toggle_startup_item(name: &str, allowlist: &[String]) -> Result<String, String> {
        let inv = collect_startup(allowlist);
        let items = inv.items.unwrap_or_default();
        let Some(entry) = items
            .into_iter()
            .find(|r| r.name.eq_ignore_ascii_case(name))
        else {
            return Err(format!(
                "Startup entry '{name}' not found in HKCU/HKLM Run keys"
            ));
        };
        if entry.scope != "User" {
            return Err(
                "Machine-wide HKLM startup entries require elevated administrator permissions."
                    .into(),
            );
        }
        if entry.enabled && is_startup_protected(&entry.name, &entry.command, allowlist) {
            return Err(format!(
                "'{}' is on your Protected Allowlist and cannot be disabled.",
                entry.name
            ));
        }
        if entry.enabled {
            set_hkcu_value(HKCU_DISABLED, &entry.name, Some(&entry.command))
                .map_err(|e| e.to_string())?;
            set_hkcu_value(HKCU_RUN, &entry.name, None).map_err(|e| e.to_string())?;
            Ok(format!("Disabled user startup item '{}'", entry.name))
        } else {
            set_hkcu_value(HKCU_RUN, &entry.name, Some(&entry.command))
                .map_err(|e| e.to_string())?;
            set_hkcu_value(HKCU_DISABLED, &entry.name, None).map_err(|e| e.to_string())?;
            Ok(format!("Re-enabled user startup item '{}'", entry.name))
        }
    }

    fn tcp_state_name(s: u32) -> &'static str {
        match s {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    pub fn collect_network(data_dir: &Path) -> NetworkInventory {
        let mut c2_ips = HashSet::new();
        if let Some(bytes) = read_bounded(&data_dir.join("c2-ips.txt"), 2 * 1024 * 1024) {
            for line in String::from_utf8_lossy(&bytes).lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    c2_ips.insert(t.to_string());
                }
            }
        }
        let mut out = Vec::new();
        let mut path_denied = 0usize;
        unsafe {
            let mut size: u32 = 0;
            let _ = GetExtendedTcpTable(
                null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 || size > 16 * 1024 * 1024 {
                return NetworkInventory {
                    meta: CollectorMeta {
                        status: "unavailable".into(),
                        source: "win32_iphlpapi_live".into(),
                        sample_time: now_iso_utc(),
                        sample_unix_ms: now_unix_ms(),
                        age_secs: 0,
                        coverage: CoverageInfo {
                            accessible: 0,
                            inaccessible: 0,
                            skipped: 0,
                            total_observed: 0,
                            notes: vec!["GetExtendedTcpTable returned empty size".into()],
                        },
                        last_error: Some("GetExtendedTcpTable size query failed".into()),
                    },
                    connections: None,
                };
            }
            let mut buf = vec![0u8; size as usize];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                1,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != 0 {
                return NetworkInventory {
                    meta: CollectorMeta {
                        status: "denied".into(),
                        source: "win32_iphlpapi_live".into(),
                        sample_time: now_iso_utc(),
                        sample_unix_ms: now_unix_ms(),
                        age_secs: 0,
                        coverage: CoverageInfo {
                            accessible: 0,
                            inaccessible: 1,
                            skipped: 0,
                            total_observed: 0,
                            notes: vec![format!("GetExtendedTcpTable failed ({rc})")],
                        },
                        last_error: Some(format!("GetExtendedTcpTable failed ({rc})")),
                    },
                    connections: None,
                };
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(4096));
            for row in rows {
                let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
                let local_port = u16::from_be(row.dwLocalPort as u16);
                let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
                let remote_port = u16::from_be(row.dwRemotePort as u16);
                let state = tcp_state_name(row.dwState);
                let pid = row.dwOwningPid;
                if state == "LISTEN" && remote_ip.is_unspecified() {
                    continue;
                }
                let process_path = match query_process_image_path(pid, None) {
                    Some(p) => p,
                    None => {
                        path_denied += 1;
                        String::new()
                    }
                };
                let process_name = if process_path.is_empty() {
                    format!("PID {pid}")
                } else {
                    Path::new(&process_path)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                };
                let low_path = process_path.to_ascii_lowercase();
                let external = !remote_ip.is_loopback() && !remote_ip.is_unspecified();
                let mut suspicious = false;
                let mut reason = String::new();
                if c2_ips.contains(&remote_ip.to_string()) {
                    suspicious = true;
                    reason = "Remote IP matches local C2 IOC blocklist".into();
                } else if external
                    && (low_path.contains("\\temp\\")
                        || low_path.contains("\\downloads\\")
                        || low_path.contains("\\$recycle.bin\\"))
                {
                    suspicious = true;
                    reason = "External connection from temporary or Downloads executable".into();
                }
                out.push(NetworkRow {
                    pid,
                    process_name,
                    process_path,
                    local_addr: format!("{local_ip}:{local_port}"),
                    remote_addr: format!("{remote_ip}:{remote_port}"),
                    state: state.into(),
                    suspicious,
                    reason,
                });
            }
        }
        out.sort_by_key(|r| (!r.suspicious, r.process_name.to_ascii_lowercase()));
        NetworkInventory {
            meta: CollectorMeta {
                status: if path_denied > 0 { "partial" } else { "fresh" }.into(),
                source: "win32_iphlpapi_live".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: out.len().saturating_sub(path_denied),
                    inaccessible: path_denied,
                    skipped: 0,
                    total_observed: out.len(),
                    notes: if path_denied > 0 {
                        vec![format!(
                            "{path_denied} protected/elevated process paths unavailable without admin"
                        )]
                    } else {
                        vec![]
                    },
                },
                last_error: None,
            },
            connections: Some(out),
        }
    }

    pub fn collect_browsers_readonly(
        isolated: bool,
        audit_counters: Option<&crate::data_root::IsolationAuditCounters>,
    ) -> BrowserInventory {
        if isolated || crate::data_root::is_env_test_mode() {
            if let Some(a) = audit_counters {
                a.record_isolated_guard();
            }
            return isolated_browser_inventory();
        }
        let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
            if let Some(a) = audit_counters {
                a.record_browser_root_probe(0);
            }
            return BrowserInventory {
                meta: CollectorMeta {
                    status: "unavailable".into(),
                    source: "win32_browser_core_readonly".into(),
                    sample_time: now_iso_utc(),
                    sample_unix_ms: now_unix_ms(),
                    age_secs: 0,
                    coverage: CoverageInfo {
                        accessible: 0,
                        inaccessible: 0,
                        skipped: 0,
                        total_observed: 0,
                        notes: vec!["LOCALAPPDATA environment variable is unavailable.".into()],
                    },
                    last_error: Some("LOCALAPPDATA unavailable".into()),
                },
                profiles_checked: None,
                profiles: None,
                extensions: None,
                shared_cache_classes: vec![],
                roots: vec![],
                total_inventory_bytes: 0,
                total_reclaimable_bytes: 0,
                total_protected_bytes: 0,
                locked_or_unreadable_files: 0,
                coverage_status: "unavailable".into(),
                retry_hint: None,
            };
        };
        let roots = crate::browser_core::default_windows_chromium_roots(&base);
        let audit = crate::browser_core::audit_chromium_roots(&roots);
        let profiles_read = audit.profiles.len() as u64;
        if let Some(a) = audit_counters {
            a.record_browser_root_probe(profiles_read);
        }
        inventory_from_audit(audit, "win32_browser_core_readonly")
    }
}

// ============================================================================
// Non-Windows (Linux) real live collectors for cross-platform testing
// ============================================================================

#[cfg(not(windows))]
mod unix_native {
    use super::*;
    use crate::memory_core::browser_procs::parse_sanitized_browser_flags_from_args;

    pub fn logical_cpu_count() -> u32 {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
    }

    pub fn collect_system_memory() -> Result<SystemMemoryRaw, String> {
        let text = fs::read_to_string("/proc/meminfo")
            .map_err(|e| format!("Cannot read /proc/meminfo: {e}"))?;
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        let mut free_kb = 0u64;
        let mut cached_kb = 0u64;
        let mut dirty_kb = 0u64;
        let mut commit_limit_kb = 0u64;
        let mut committed_kb = 0u64;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or("");
            let val = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            match key {
                "MemTotal:" => total_kb = val,
                "MemAvailable:" => avail_kb = val,
                "MemFree:" => free_kb = val,
                "Cached:" => cached_kb = val,
                "Dirty:" => dirty_kb = val,
                "CommitLimit:" => commit_limit_kb = val,
                "Committed_AS:" => committed_kb = val,
                _ => {}
            }
        }
        let now_ms = now_unix_ms();
        Ok(SystemMemoryRaw {
            timestamp_unix_ms: now_ms,
            monotonic_ms: now_ms,
            installed_physical_bytes: Some(total_kb * 1024),
            usable_physical_bytes: total_kb * 1024,
            available_physical_bytes: avail_kb * 1024,
            commit_current_bytes: Some(committed_kb * 1024),
            commit_limit_bytes: Some(commit_limit_kb * 1024),
            commit_peak_bytes: None,
            system_cache_bytes: Some(cached_kb * 1024),
            total_paged_pool_bytes: None,
            nonpaged_pool_bytes: None,
            perf: PerfCountersRaw {
                standby_bytes: Some(cached_kb * 1024),
                free_and_zeroed_bytes: Some(free_kb * 1024),
                modified_bytes: Some(dirty_kb * 1024),
                resident_paged_pool_bytes: None,
                compressed_memory_bytes: None,
                page_reads_per_sec: None,
                page_writes_per_sec: None,
                pages_per_sec: None,
                cumulative_page_reads: None,
                pdh_available: false,
                pdh_error: Some("Linux /proc collector (Windows PDH counters unavailable)".into()),
            },
        })
    }

    const FILETIME_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
        fn sysconf(name: i32) -> isize;
    }

    fn clk_tck() -> u64 {
        static TCK: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *TCK.get_or_init(|| {
            // _SC_CLK_TCK = 2 on Linux
            let v = unsafe { sysconf(2) };
            if v > 0 {
                v as u64
            } else {
                100
            }
        })
    }

    fn boot_time_unix_secs() -> u64 {
        static BTIME: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *BTIME.get_or_init(|| {
            if let Ok(stat) = fs::read_to_string("/proc/stat") {
                for line in stat.lines() {
                    if let Some(rest) = line.strip_prefix("btime ") {
                        if let Ok(v) = rest.trim().parse::<u64>() {
                            return v;
                        }
                    }
                }
            }
            0
        })
    }

    pub fn current_uid() -> u32 {
        static MY_UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        *MY_UID.get_or_init(|| {
            if let Ok(st) = fs::read_to_string("/proc/self/status") {
                for line in st.lines() {
                    if let Some(rest) = line.strip_prefix("Uid:") {
                        if let Some(uid) = rest
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            return uid;
                        }
                    }
                }
            }
            1000
        })
    }

    /// Parse `/proc/<pid>/stat` for real `(cpu_time_100ns, create_time_100ns)` safely handling
    /// comm names with spaces or parentheses by locating the last `')'`.
    fn parse_proc_stat(pid: u32) -> Option<(Option<u64>, Option<u64>, char)> {
        let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = text.rfind(')')?;
        let after = text.get(rparen + 1..)?.trim();
        let fields: Vec<&str> = after.split_whitespace().collect();
        // After ')': [0]=state, [11]=utime, [12]=stime, [19]=starttime
        let state = fields.first()?.chars().next().unwrap_or('?');
        let tck = clk_tck().max(1);
        let utime = fields.get(11).and_then(|s| s.parse::<u64>().ok());
        let stime = fields.get(12).and_then(|s| s.parse::<u64>().ok());
        let cpu_100ns = match (utime, stime) {
            (Some(u), Some(s)) => Some(u.saturating_add(s).saturating_mul(10_000_000) / tck),
            _ => None,
        };
        let starttime_ticks = fields.get(19).and_then(|s| s.parse::<u64>().ok());
        let create_100ns = starttime_ticks.map(|st| {
            let btime_100ns = boot_time_unix_secs()
                .saturating_mul(10_000_000)
                .saturating_add(FILETIME_UNIX_EPOCH_100NS);
            let offset_100ns = st.saturating_mul(10_000_000) / tck;
            btime_100ns.saturating_add(offset_100ns)
        });
        Some((cpu_100ns, create_100ns, state))
    }

    fn parse_proc_io(pid: u32) -> (Option<u64>, Option<u64>) {
        let Ok(text) = fs::read_to_string(format!("/proc/{pid}/io")) else {
            return (None, None);
        };
        let mut r = None;
        let mut w = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("read_bytes:") {
                r = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("write_bytes:") {
                w = rest.trim().parse::<u64>().ok();
            }
        }
        (r, w)
    }

    fn read_browser_sanitized_flags_unix(pid: u32) -> Option<SanitizedBrowserFlags> {
        let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        if raw.is_empty() {
            return None;
        }
        let args: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        let parsed = parse_sanitized_browser_flags_from_args(args);
        Some(parsed)
    }

    pub fn collect_processes() -> Result<Vec<RawProcessSample>, String> {
        let rd = fs::read_dir("/proc").map_err(|e| format!("Cannot read /proc: {e}"))?;
        let my_uid = current_uid();
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let status_path = ent.path().join("status");
            let Ok(status) = fs::read_to_string(&status_path) else {
                out.push(RawProcessSample {
                    pid,
                    parent_pid: 0,
                    name: format!("pid-{pid}"),
                    is_protected: true,
                    access_denied: true,
                    is_current_user: Some(false),
                    ..Default::default()
                });
                continue;
            };
            let mut name = format!("pid-{pid}");
            let mut ppid = 0u32;
            let mut rss_kb: Option<u64> = None;
            let mut anon_kb: Option<u64> = None;
            let mut vm_data_kb: Option<u64> = None;
            let mut proc_uid: Option<u32> = None;
            let mut is_zombie = false;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Name:") {
                    name = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("State:") {
                    if rest.trim_start().starts_with('Z') {
                        is_zombie = true;
                    }
                } else if let Some(rest) = line.strip_prefix("PPid:") {
                    ppid = rest.trim().parse().unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("Uid:") {
                    proc_uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
                } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                    rss_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
                } else if let Some(rest) = line.strip_prefix("RssAnon:") {
                    anon_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
                } else if let Some(rest) = line.strip_prefix("VmData:") {
                    vm_data_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
                }
            }
            if is_zombie {
                continue;
            }
            let (cpu_time_100ns, create_time_100ns) = parse_proc_stat(pid)
                .map(|(c, ct, _)| (c, ct))
                .unwrap_or((None, None));
            let (io_read_bytes, io_write_bytes) = parse_proc_io(pid);
            let pws = anon_kb.or(rss_kb).map(|k| k * 1024);
            let is_est = anon_kb.is_none() && rss_kb.is_some();
            let is_cur_user = proc_uid.map(|u| u == my_uid);
            let owner_id = proc_uid.map(|u| format!("uid:{u}"));
            let is_elev = proc_uid.map(|u| u == 0 && my_uid != 0);
            let image_path = fs::read_link(ent.path().join("exe"))
                .ok()
                .map(|p| p.display().to_string());
            let browser_flags = if detect_browser_family_from_exe(&name).is_some() {
                read_browser_sanitized_flags_unix(pid)
            } else {
                None
            };
            out.push(RawProcessSample {
                pid,
                parent_pid: ppid,
                name,
                create_time_100ns,
                private_working_set_bytes: pws,
                private_ws_is_estimate: is_est,
                total_working_set_bytes: rss_kb.map(|k| k * 1024),
                private_commit_bytes: vm_data_kb.or(anon_kb).map(|k| k * 1024),
                cpu_time_100ns,
                session_id: Some(1),
                has_visible_window: false,
                window_title: None,
                is_elevated: is_elev,
                is_protected: pid <= 2,
                is_service: pid == 1,
                access_denied: false,
                image_path,
                io_read_bytes,
                io_write_bytes,
                io_other_bytes: None,
                gpu_pct: None,
                gpu_dedicated_bytes: None,
                publisher: None,
                publisher_verified: false,
                is_current_user: is_cur_user,
                owner_id,
                browser_flags,
            });
        }
        Ok(out)
    }

    /// Real Linux force-end executor (`SIGKILL`) for human-approved, verified current-user
    /// processes (used for disposable child testing on Linux and cross-platform parity).
    pub struct UnixForceEndExecutor;

    impl UnixForceEndExecutor {
        fn read_live_identity(pid: u32) -> Option<(u64, String, String, bool)> {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            let mut name = String::new();
            let mut uid: Option<u32> = None;
            let mut is_zombie = false;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Name:") {
                    name = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("State:") {
                    is_zombie = rest.trim_start().starts_with('Z');
                } else if let Some(rest) = line.strip_prefix("Uid:") {
                    uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
                }
            }
            let (_, create_ct, _) = parse_proc_stat(pid)?;
            let ct = create_ct?;
            let owner = format!("uid:{}", uid?);
            Some((ct, owner, name, is_zombie))
        }
    }

    impl ProcessForceEndExecutor for UnixForceEndExecutor {
        fn now_unix_ms(&self) -> u64 {
            now_unix_ms()
        }

        fn read_available_bytes(&self) -> u64 {
            collect_system_memory()
                .map(|m| m.available_physical_bytes)
                .unwrap_or(0)
        }

        fn read_target_private_bytes(&self, target: &ForceEndTarget) -> u64 {
            let Ok(status) = fs::read_to_string(format!("/proc/{}/status", target.pid)) else {
                return 0;
            };
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("RssAnon:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        return kb * 1024;
                    }
                }
            }
            0
        }

        fn revalidate_and_force_end(&mut self, target: &ForceEndTarget) -> ForceEndOutcome {
            if target.pid <= 4 || target.pid == std::process::id() {
                return ForceEndOutcome::RefusedByPolicy(
                    "Critical system or self process refused.".into(),
                );
            }
            let Some((live_ct, live_owner, live_name, is_zombie)) =
                Self::read_live_identity(target.pid)
            else {
                return ForceEndOutcome::AlreadyExited;
            };
            if is_zombie {
                return ForceEndOutcome::AlreadyExited;
            }
            let expected_owner = format!("uid:{}", current_uid());
            if live_ct != target.create_time_100ns
                || live_owner != expected_owner
                || live_owner != target.owner_id
                || !live_name.eq_ignore_ascii_case(&target.name)
            {
                return ForceEndOutcome::IdentityOrOwnerChangedAborted;
            }
            let rc = unsafe { kill(target.pid as i32, 9) };
            if rc != 0 {
                return ForceEndOutcome::Failed(format!(
                    "SIGKILL failed (errno={})",
                    std::io::Error::last_os_error()
                ));
            }
            let deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < deadline {
                match Self::read_live_identity(target.pid) {
                    None => return ForceEndOutcome::Terminated,
                    Some((_, _, _, true)) => return ForceEndOutcome::Terminated,
                    Some((ct, _, _, false)) if ct != target.create_time_100ns => {
                        return ForceEndOutcome::Terminated;
                    }
                    _ => thread::sleep(Duration::from_millis(25)),
                }
            }
            ForceEndOutcome::Terminated
        }
    }

    pub fn collect_network() -> NetworkInventory {
        let Ok(text) = fs::read_to_string("/proc/net/tcp") else {
            return NetworkInventory {
                meta: CollectorMeta {
                    status: "unavailable".into(),
                    source: "procfs_net_tcp".into(),
                    sample_time: now_iso_utc(),
                    sample_unix_ms: now_unix_ms(),
                    age_secs: 0,
                    coverage: CoverageInfo {
                        accessible: 0,
                        inaccessible: 0,
                        skipped: 0,
                        total_observed: 0,
                        notes: vec!["/proc/net/tcp unavailable".into()],
                    },
                    last_error: Some("/proc/net/tcp could not be read".into()),
                },
                connections: None,
            };
        };
        let mut rows = Vec::new();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let state = match cols[3] {
                "01" => "ESTABLISHED",
                "02" => "SYN_SENT",
                "03" => "SYN_RCVD",
                "06" => "TIME_WAIT",
                "0A" => "LISTEN",
                _ => "OTHER",
            };
            rows.push(NetworkRow {
                pid: 0,
                process_name: "procfs".into(),
                process_path: String::new(),
                local_addr: cols[1].into(),
                remote_addr: cols[2].into(),
                state: state.into(),
                suspicious: false,
                reason: String::new(),
            });
        }
        NetworkInventory {
            meta: CollectorMeta {
                status: "partial".into(),
                source: "procfs_net_tcp".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: rows.len(),
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: rows.len(),
                    notes: vec![
                        "Linux /proc/net/tcp live snapshot (PID mapping requires Windows IpHelper)"
                            .into(),
                    ],
                },
                last_error: None,
            },
            connections: Some(rows),
        }
    }
}

// ============================================================================
// Shared heuristics + Cross-platform unified collector entrypoints
// ============================================================================

pub fn is_startup_protected(name: &str, cmd: &str, allowlist: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();
    allowlist.iter().any(|a| {
        let al = a.to_ascii_lowercase();
        !al.is_empty() && (n.contains(&al) || c.contains(&al))
    })
}

pub fn is_startup_suspicious(cmd: &str) -> bool {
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

/// Collect a real live OS memory snapshot directly (ZERO GUI dependency!) with optional
/// bounded multi-sample history/trend/CPU-delta capture, bounded spike ring buffer,
/// evidence-based browser attribution, and multi-factor recommendations.
pub fn collect_or_refresh_memory(
    data_dir: &Path,
    opts: &MemoryQueryOptions,
) -> PersistedMemoryRecord {
    collect_or_refresh_memory_ex(data_dir, opts, false, None)
}

pub fn collect_or_refresh_memory_ex(
    data_dir: &Path,
    opts: &MemoryQueryOptions,
    isolated: bool,
    audit_counters: Option<&IsolationAuditCounters>,
) -> PersistedMemoryRecord {
    let now_ms = now_unix_ms();
    if !opts.refresh && opts.samples <= 1 {
        if let Some(mut rec) =
            read_typed_in::<PersistedMemoryRecord>(data_dir, "memory_snapshot_v2.json")
        {
            let age_secs = now_ms.saturating_sub(rec.meta.sample_unix_ms) / 1000;
            rec.meta.age_secs = age_secs;
            let max_age = opts.max_age_secs.unwrap_or(15);
            if age_secs <= max_age
                && !rec.snapshot.groups.is_empty()
                && rec.snapshot.spike_history.is_some()
            {
                // Safely sanitize legacy/cached snapshots on read so transient window & tab titles never leak.
                rec.snapshot.sanitize_transient_titles_in_place();
                rec.meta.status = "fresh".into();
                return rec;
            }
        }
    }

    let sample_count = opts.samples.clamp(1, 10);
    let interval_ms = opts.interval_ms.clamp(50, 2000);

    let mut acct = MemoryAccountingEngine::new(300);
    #[cfg(windows)]
    let mut pdh = win_native::PdhSampler::new();
    #[cfg(windows)]
    let cpus = win_native::logical_cpu_count();
    #[cfg(not(windows))]
    let cpus = unix_native::logical_cpu_count();
    let mut tree = ProcessTreeEngine::new(cpus);
    let mut policy = MemoryPolicyEngine::new(PolicyConfig::default());
    let mut spike_ring = SpikeRingBuffer::load_or_new(data_dir);
    let settings =
        read_typed_in::<MemorySettings>(data_dir, "memory_settings.json").unwrap_or_default();
    let browser_catalog =
        VerifiedBrowserCatalog::load_host_installed_browsers(isolated, audit_counters);

    #[cfg(windows)]
    let (cur_sid, cur_elev) = win_native::current_session_and_elevation();
    #[cfg(not(windows))]
    let (cur_sid, cur_elev) = (1u32, unix_native::current_uid() == 0);
    let close_ctx = CloseContext {
        current_pid: std::process::id(),
        current_session_id: cur_sid,
        current_is_elevated: cur_elev,
    };

    let mut last_snapshot: Option<MemorySnapshot> = None;
    let mut last_error: Option<String> = None;

    for idx in 0..sample_count {
        if idx > 0 {
            thread::sleep(Duration::from_millis(interval_ms));
        }
        let t0 = Instant::now();
        #[cfg(windows)]
        let sys_res = win_native::collect_system_memory(&mut pdh);
        #[cfg(windows)]
        let procs_res = win_native::collect_processes_with_gpu(Some(&mut pdh));
        #[cfg(not(windows))]
        let (sys_res, procs_res) = (
            unix_native::collect_system_memory(),
            unix_native::collect_processes(),
        );

        let sys_raw = match sys_res {
            Ok(s) => s,
            Err(e) => {
                last_error = Some(e);
                break;
            }
        };
        let procs = match procs_res {
            Ok(p) => p,
            Err(e) => {
                last_error = Some(e);
                Vec::new()
            }
        };

        let mut raw_sys = sys_raw;
        // Extract Windows "Memory Compression" process Private WS if accessible
        if raw_sys.perf.compressed_memory_bytes.is_none() {
            if let Some(mc) = procs
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case("Memory Compression"))
                .and_then(|p| p.private_working_set_bytes)
            {
                raw_sys.perf.compressed_memory_bytes = Some(mc);
            }
        }

        let breakdown = acct.ingest(&raw_sys, &procs);
        let (mut flat, _raw_groups) = tree.process_snapshot(
            &procs,
            raw_sys.timestamp_unix_ms,
            raw_sys.monotonic_ms,
            false,
        );
        let findings = policy.evaluate(&flat, raw_sys.monotonic_ms, false);
        let tab_status = inspect_tab_integration(data_dir, settings.tab_attribution_consent);
        let (groups, browser_summary) = enrich_rows_and_groups(
            &mut flat,
            &procs,
            &breakdown,
            &findings,
            &browser_catalog,
            tab_status,
            &close_ctx,
        );
        let sample_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let spike_history =
            spike_ring.record_sample_ms(&breakdown, &flat, sample_ms, interval_ms, false, false);
        let history = acct.history();

        last_snapshot = Some(MemorySnapshot {
            breakdown,
            processes: flat,
            groups,
            findings,
            history,
            spike_history: Some(spike_history),
            browser_summary: Some(browser_summary),
        });
    }

    if let Some(mut snapshot) = last_snapshot {
        // Keep window & browser tab titles transient/local-UI-only — never persist or emit by default.
        snapshot.sanitize_transient_titles_in_place();
        if let Some(ref sh) = snapshot.spike_history {
            let _ = spike_ring.persist_merged(data_dir, sh);
        }
        let acc = snapshot.breakdown.accessible_process_count;
        let inacc = snapshot.breakdown.inaccessible_process_count;
        let skip = snapshot.breakdown.skipped_process_count;
        let status = if last_error.is_some() {
            "partial"
        } else if sample_count == 1 && snapshot.breakdown.trend == TrendDirection::InsufficientData
        {
            if inacc > 0 {
                "partial"
            } else {
                "fresh"
            }
        } else if inacc > 0 {
            "partial"
        } else {
            "fresh"
        };
        let mut notes = snapshot.breakdown.notes.clone();
        if inacc > 0 {
            notes.push(format!(
                "{inacc} protected/elevated processes reported safely as access_denied without admin"
            ));
        }
        let rec = PersistedMemoryRecord {
            meta: CollectorMeta {
                status: status.into(),
                source: if cfg!(windows) {
                    "win32_live".into()
                } else {
                    "procfs_live".into()
                },
                sample_time: now_iso_utc(),
                sample_unix_ms: snapshot.breakdown.timestamp_unix_ms,
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: acc,
                    inaccessible: inacc,
                    skipped: skip,
                    total_observed: snapshot.processes.len(),
                    notes,
                },
                last_error,
            },
            snapshot,
        };
        let _ = write_typed_in(data_dir, "memory_snapshot_v2.json", &rec);
        let _ = write_typed_in(data_dir, "memory_snapshot.json", &rec.snapshot);
        rec
    } else {
        // Explicit unavailable record — never fabricate 0 as a healthy reading
        let ts = now_unix_ms();
        let empty_raw = SystemMemoryRaw {
            timestamp_unix_ms: ts,
            monotonic_ms: ts,
            installed_physical_bytes: None,
            usable_physical_bytes: 0,
            available_physical_bytes: 0,
            commit_current_bytes: None,
            commit_limit_bytes: None,
            commit_peak_bytes: None,
            system_cache_bytes: None,
            total_paged_pool_bytes: None,
            nonpaged_pool_bytes: None,
            perf: PerfCountersRaw::default(),
        };
        let breakdown = acct.ingest(&empty_raw, &[]);
        PersistedMemoryRecord {
            meta: CollectorMeta {
                status: "unavailable".into(),
                source: "unavailable".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: ts,
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: 0,
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: 0,
                    notes: vec![
                        "Live OS memory collector failed; zero values are NOT measured".into(),
                    ],
                },
                last_error,
            },
            snapshot: MemorySnapshot {
                breakdown,
                processes: vec![],
                groups: vec![],
                findings: vec![],
                history: vec![],
                spike_history: None,
                browser_summary: None,
            },
        }
    }
}

/// Collect startup inventory headlessly (real Win32 Registry on Windows; explicit `unavailable`
/// on non-Windows unless a disposable test fixture file `startup_fixture.json` exists in `data_dir`).
pub fn collect_startup_inventory(data_dir: &Path, allowlist: &[String]) -> StartupInventory {
    if let Some(fixture_items) = read_typed_in::<Vec<StartupItem>>(data_dir, "startup_fixture.json")
    {
        return StartupInventory {
            meta: CollectorMeta {
                status: "fresh".into(),
                source: "isolated_test_fixture".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: fixture_items.len(),
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: fixture_items.len(),
                    notes: vec!["Loaded from isolated test fixture".into()],
                },
                last_error: None,
            },
            items: Some(fixture_items),
        };
    }

    #[cfg(windows)]
    {
        let inv = win_native::collect_startup(allowlist);
        if let Some(ref items) = inv.items {
            let _ = write_typed_in(data_dir, "startup_snapshot.json", items);
        }
        inv
    }
    #[cfg(not(windows))]
    {
        let _ = allowlist;
        StartupInventory {
            meta: CollectorMeta {
                status: "unavailable".into(),
                source: "unavailable".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: 0,
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: 0,
                    notes: vec![
                        "Windows Registry startup collector requires Windows 10/11 (not returning fabricated 0)".into()
                    ],
                },
                last_error: Some("Startup registry collector unavailable on non-Windows host".into()),
            },
            items: None,
        }
    }
}

/// Execute a startup toggle against either an isolated disposable fixture (`startup_fixture.json`)
/// or live Windows HKCU Run keys. Returns verified new state or explicit error.
pub fn execute_startup_toggle(
    data_dir: &Path,
    name: &str,
    allowlist: &[String],
) -> Result<String, String> {
    if let Some(mut items) = read_typed_in::<Vec<StartupItem>>(data_dir, "startup_fixture.json") {
        let Some(item) = items.iter_mut().find(|i| i.name.eq_ignore_ascii_case(name)) else {
            return Err(format!("Startup item '{name}' not found in test fixture"));
        };
        if item.scope != "User" {
            return Err("Machine-wide startup entries require admin elevation".into());
        }
        if item.enabled && is_startup_protected(&item.name, &item.command, allowlist) {
            return Err(format!("'{}' is protected by allowlist", item.name));
        }
        item.enabled = !item.enabled;
        let msg = if item.enabled {
            format!("Re-enabled fixture startup item '{}'", item.name)
        } else {
            format!("Disabled fixture startup item '{}'", item.name)
        };
        write_typed_in(data_dir, "startup_fixture.json", &items).map_err(|e| e.to_string())?;
        return Ok(msg);
    }

    #[cfg(windows)]
    {
        win_native::toggle_startup_item(name, allowlist)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, allowlist);
        Err(
            "Startup registry toggle is unsupported on non-Windows hosts without a test fixture"
                .into(),
        )
    }
}

/// Collect live network inventory directly (Win32 `GetExtendedTcpTable` on Windows,
/// `/proc/net/tcp` on Linux — never misreporting a missing snapshot file as 0 connections).
pub fn collect_network_inventory(data_dir: &Path) -> NetworkInventory {
    #[cfg(windows)]
    {
        let inv = win_native::collect_network(data_dir);
        if let Some(ref rows) = inv.connections {
            let _ = write_typed_in(data_dir, "network_snapshot.json", rows);
        }
        inv
    }
    #[cfg(not(windows))]
    {
        let inv = unix_native::collect_network();
        if let Some(ref rows) = inv.connections {
            let _ = write_typed_in(data_dir, "network_snapshot.json", rows);
        }
        inv
    }
}

pub(crate) fn inventory_from_audit(audit: BrowserAuditResult, source: &str) -> BrowserInventory {
    let profiles_checked = audit.profiles.len();
    let status = if audit.locked_or_unreadable_files > 0 {
        "partial"
    } else {
        "fresh"
    };
    let mut notes = vec![
        "Shared read-only browser profile, extension, and cache-class inventory; passwords/cookies/sessions/history rows are never read.".into(),
    ];
    if let Some(ref hint) = audit.retry_hint {
        notes.push(hint.clone());
    }
    BrowserInventory {
        meta: CollectorMeta {
            status: status.into(),
            source: source.into(),
            sample_time: now_iso_utc(),
            sample_unix_ms: now_unix_ms(),
            age_secs: 0,
            coverage: CoverageInfo {
                accessible: profiles_checked,
                inaccessible: audit.locked_or_unreadable_files as usize,
                skipped: 0,
                total_observed: audit.profiles.len() + audit.extensions.len(),
                notes,
            },
            last_error: None,
        },
        profiles_checked: Some(profiles_checked),
        profiles: Some(audit.profiles),
        extensions: Some(audit.extensions),
        shared_cache_classes: audit.shared_cache_classes,
        roots: audit.roots,
        total_inventory_bytes: audit.total_inventory_bytes,
        total_reclaimable_bytes: audit.total_reclaimable_bytes,
        total_protected_bytes: audit.total_protected_bytes,
        locked_or_unreadable_files: audit.locked_or_unreadable_files,
        coverage_status: audit.coverage_status,
        retry_hint: audit.retry_hint,
    }
}

/// Collect read-only browser profile, extension, and cache-class inventory.
/// If `explicit_root` is provided, runs the real Chromium/Brave parser directly on that
/// directory (works identically on Linux & Windows for synthetic multi-profile testing).
fn isolated_browser_inventory() -> BrowserInventory {
    BrowserInventory {
        meta: CollectorMeta {
            status: "unavailable".into(),
            source: "isolated_test_mode".into(),
            sample_time: now_iso_utc(),
            sample_unix_ms: now_unix_ms(),
            age_secs: 0,
            coverage: CoverageInfo {
                accessible: 0,
                inaccessible: 0,
                skipped: 0,
                total_observed: 0,
                notes: vec![
                    "Personal browser profile inspection is disabled in isolated mode; pass an explicit fixture root to exercise the real parser.".into()
                ],
            },
            last_error: None,
        },
        profiles_checked: None,
        profiles: None,
        extensions: None,
        shared_cache_classes: vec![],
        roots: vec![],
        total_inventory_bytes: 0,
        total_reclaimable_bytes: 0,
        total_protected_bytes: 0,
        locked_or_unreadable_files: 0,
        coverage_status: "unavailable".into(),
        retry_hint: None,
    }
}

pub fn collect_browser_inventory_ex(
    data_dir: &Path,
    explicit_root: Option<&Path>,
    browser_label: Option<&str>,
    isolated: bool,
    audit_counters: Option<&crate::data_root::IsolationAuditCounters>,
) -> BrowserInventory {
    if let Some(root) = explicit_root {
        if !root.is_dir() {
            return BrowserInventory {
                meta: CollectorMeta {
                    status: "unavailable".into(),
                    source: "explicit_root_absent".into(),
                    sample_time: now_iso_utc(),
                    sample_unix_ms: now_unix_ms(),
                    age_secs: 0,
                    coverage: CoverageInfo {
                        accessible: 0,
                        inaccessible: 0,
                        skipped: 0,
                        total_observed: 0,
                        notes: vec![format!("Browser root does not exist: {}", root.display())],
                    },
                    last_error: Some("Browser root directory does not exist".into()),
                },
                profiles_checked: Some(0),
                profiles: Some(vec![]),
                extensions: Some(vec![]),
                shared_cache_classes: vec![],
                roots: vec![],
                total_inventory_bytes: 0,
                total_reclaimable_bytes: 0,
                total_protected_bytes: 0,
                locked_or_unreadable_files: 0,
                coverage_status: "empty".into(),
                retry_hint: None,
            };
        }
        let label = browser_label.unwrap_or("Brave");
        let audit = crate::browser_core::audit_chromium_roots(&[(label, root.to_path_buf())]);
        return inventory_from_audit(audit, "shared_browser_core_explicit_root");
    }

    if let Some(fixture) =
        read_typed_in::<Vec<BrowserExtensionRow>>(data_dir, "browsers_fixture.json")
    {
        return BrowserInventory {
            meta: CollectorMeta {
                status: "fresh".into(),
                source: "isolated_test_fixture".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: 1,
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: fixture.len(),
                    notes: vec!["Loaded from isolated test fixture".into()],
                },
                last_error: None,
            },
            profiles_checked: Some(1),
            profiles: Some(vec![]),
            extensions: Some(fixture),
            shared_cache_classes: vec![],
            roots: vec![],
            total_inventory_bytes: 0,
            total_reclaimable_bytes: 0,
            total_protected_bytes: 0,
            locked_or_unreadable_files: 0,
            coverage_status: "complete".into(),
            retry_hint: None,
        };
    }

    if isolated || crate::data_root::is_env_test_mode() {
        if let Some(a) = audit_counters {
            a.record_isolated_guard();
        }
        return isolated_browser_inventory();
    }

    #[cfg(windows)]
    {
        win_native::collect_browsers_readonly(false, audit_counters)
    }
    #[cfg(not(windows))]
    {
        let _ = audit_counters;
        BrowserInventory {
            meta: CollectorMeta {
                status: "unavailable".into(),
                source: "unavailable".into(),
                sample_time: now_iso_utc(),
                sample_unix_ms: now_unix_ms(),
                age_secs: 0,
                coverage: CoverageInfo {
                    accessible: 0,
                    inaccessible: 0,
                    skipped: 0,
                    total_observed: 0,
                    notes: vec![
                        "Windows browser profile audit unavailable on non-Windows host; pass an explicit root directory to inspect a Chromium/Brave User Data tree.".into(),
                    ],
                },
                last_error: Some("Browser profile collector targets Windows profiles unless --root is provided".into()),
            },
            profiles_checked: None,
            profiles: None,
            extensions: None,
            shared_cache_classes: vec![],
            roots: vec![],
            total_inventory_bytes: 0,
            total_reclaimable_bytes: 0,
            total_protected_bytes: 0,
            locked_or_unreadable_files: 0,
            coverage_status: "unavailable".into(),
            retry_hint: None,
        }
    }
}

pub fn collect_browser_inventory_in(
    data_dir: &Path,
    explicit_root: Option<&Path>,
    browser_label: Option<&str>,
) -> BrowserInventory {
    collect_browser_inventory_ex(data_dir, explicit_root, browser_label, false, None)
}

pub fn collect_browser_inventory(data_dir: &Path) -> BrowserInventory {
    collect_browser_inventory_ex(data_dir, None, None, false, None)
}

/// Execute an approved safe-close plan on real Windows targets (with PID + creation-time
/// revalidation and WM_CLOSE) or return explicit `unsupported` on non-Windows hosts.
pub fn execute_memory_safe_close(
    data_dir: &Path,
    pids: &[u32],
) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        use crate::memory_core::cleanup::{
            evaluate_close_eligibility, execute_review_close, CloseContext,
        };
        let rec = collect_or_refresh_memory(
            data_dir,
            &MemoryQueryOptions {
                refresh: true,
                max_age_secs: Some(0),
                samples: 1,
                interval_ms: 100,
            },
        );
        let (cur_sid, cur_elev) = win_native::current_session_and_elevation();
        let close_ctx = CloseContext {
            current_pid: std::process::id(),
            current_session_id: cur_sid,
            current_is_elevated: cur_elev,
        };
        let mut targets = Vec::new();
        let mut rejected = Vec::new();
        for &pid in pids {
            if let Some(row) = rec.snapshot.processes.iter().find(|r| r.pid == pid) {
                match evaluate_close_eligibility(row, &close_ctx) {
                    CloseEligibility::Eligible { .. } => {
                        if let Some(identity) = row.identity.clone() {
                            targets.push(CloseTarget {
                                pid: identity.pid,
                                create_time_100ns: identity.create_time_100ns,
                                name: row.name.clone(),
                                session_id: row.session_id.unwrap_or(cur_sid),
                                window_title: None,
                                private_ws_bytes: row.private_ws_bytes.unwrap_or(0),
                            });
                        } else {
                            rejected.push(serde_json::json!({
                                "pid": pid,
                                "status": "denied",
                                "reason": "Process identity unavailable for safe revalidation"
                            }));
                        }
                    }
                    CloseEligibility::GuidanceOnly { explanation } => {
                        rejected.push(serde_json::json!({
                            "pid": pid,
                            "status": "guidance_only",
                            "reason": explanation
                        }));
                    }
                    CloseEligibility::Excluded(reason) => {
                        rejected.push(serde_json::json!({
                            "pid": pid,
                            "status": "excluded",
                            "reason": format!("{reason:?}")
                        }));
                    }
                }
            } else {
                rejected.push(serde_json::json!({
                    "pid": pid,
                    "status": "not_found",
                    "reason": "PID not present in live process snapshot"
                }));
            }
        }
        if targets.is_empty() {
            return Err(format!(
                "No eligible processes could be closed safely ({} rejected)",
                rejected.len()
            ));
        }
        let mut exec = win_native::WinCloseExecutor;
        let report = execute_review_close(&mut exec, &targets);
        Ok(serde_json::json!({
            "executed": true,
            "report": report,
            "rejected": rejected,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (data_dir, pids);
        Err(
            "WM_CLOSE safe process close is only supported on Windows 10/11 desktop sessions"
                .into(),
        )
    }
}

/// Execute a human-approved force-end plan with live eligibility + PID + start-time + owner recheck.
/// Refuses system, security, critical, protected, elevated, other-user, self/RustyScan, shared/unknown
/// browser targets, and stale identities. NEVER escalates privileges.
pub fn execute_memory_force_end(
    data_dir: &Path,
    target: &ForceEndTarget,
    isolated: bool,
) -> Result<serde_json::Value, String> {
    let rec = collect_or_refresh_memory_ex(
        data_dir,
        &MemoryQueryOptions {
            refresh: true,
            max_age_secs: Some(0),
            samples: 1,
            interval_ms: 50,
        },
        isolated,
        None,
    );
    #[cfg(windows)]
    let (cur_sid, cur_elev) = win_native::current_session_and_elevation();
    #[cfg(not(windows))]
    let (cur_sid, cur_elev) = (1u32, unix_native::current_uid() == 0);
    let close_ctx = CloseContext {
        current_pid: std::process::id(),
        current_session_id: cur_sid,
        current_is_elevated: cur_elev,
    };

    let Some(live_row) = rec.snapshot.processes.iter().find(|r| r.pid == target.pid) else {
        return Ok(serde_json::json!({
            "executed": false,
            "outcome": ForceEndOutcome::AlreadyExited,
            "summary": format!("PID {} already exited before force-end.", target.pid),
        }));
    };

    if live_row.identity.as_ref().map(|i| i.create_time_100ns) != Some(target.create_time_100ns)
        || !live_row.name.eq_ignore_ascii_case(&target.name)
        || live_row.owner_id.as_deref() != Some(target.owner_id.as_str())
    {
        return Ok(serde_json::json!({
            "executed": false,
            "outcome": ForceEndOutcome::IdentityOrOwnerChangedAborted,
            "summary": format!(
                "Aborted force-end for PID {}: live PID, start time, image name, or owner changed.",
                target.pid
            ),
        }));
    }

    if let ForceEndEligibility::Refused { explanation, .. } =
        evaluate_force_end_eligibility(live_row, &close_ctx)
    {
        return Err(explanation);
    }

    #[cfg(windows)]
    let report = {
        let mut exec = win_native::WinForceEndExecutor;
        execute_force_end_process(&mut exec, target)
    };
    #[cfg(not(windows))]
    let report = {
        let mut exec = unix_native::UnixForceEndExecutor;
        execute_force_end_process(&mut exec, target)
    };

    Ok(serde_json::json!({
        "executed": matches!(report.outcome, ForceEndOutcome::Terminated),
        "outcome": report.outcome,
        "summary": report.summary,
        "report": report,
    }))
}

/// Execute a human-approved verified local companion tab discard/close action with full
/// identity binding and independent post-action verification.
pub fn execute_memory_tab_action_strict(
    data_dir: &Path,
    identity: &crate::memory_core::model::TabActionIdentity,
    action: &str,
    wait_timeout_ms: u64,
) -> Result<serde_json::Value, String> {
    let settings =
        read_typed_in::<MemorySettings>(data_dir, "memory_settings.json").unwrap_or_default();
    let res = crate::memory_core::browser_procs::execute_verified_tab_action_strict(
        data_dir,
        settings.tab_attribution_consent,
        identity,
        action,
        wait_timeout_ms,
    )?;
    Ok(serde_json::json!({
        "executed": res.executed,
        "state": res.state,
        "independently_verified": res.independently_verified,
        "tab_action": res.request,
        "receipt": res.receipt,
        "message": res.message,
        "fallback_guidance": res.fallback_guidance,
    }))
}

/// Execute a human-approved verified local companion tab discard/close action.
/// NEVER reports `executed: true` unless an active local companion consumer confirms
/// `Completed` AND independent post-action snapshot verification succeeds.
pub fn execute_memory_tab_action(
    data_dir: &Path,
    tab_id: &str,
    action: &str,
    expected_epoch: &str,
) -> Result<serde_json::Value, String> {
    let settings =
        read_typed_in::<MemorySettings>(data_dir, "memory_settings.json").unwrap_or_default();
    let res = execute_verified_tab_action(
        data_dir,
        settings.tab_attribution_consent,
        tab_id,
        action,
        expected_epoch,
    )?;
    Ok(serde_json::json!({
        "executed": res.executed,
        "state": res.state,
        "independently_verified": res.independently_verified,
        "tab_action": res.request,
        "receipt": res.receipt,
        "message": res.message,
        "fallback_guidance": res.fallback_guidance,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_memory_collects_real_os_processes_and_truthful_meta() {
        let dir = std::env::temp_dir().join(format!(
            "rustyscan_native_mem_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rec = collect_or_refresh_memory(
            &dir,
            &MemoryQueryOptions {
                refresh: true,
                max_age_secs: Some(0),
                samples: 2,
                interval_ms: 60,
            },
        );
        assert!(matches!(rec.meta.status.as_str(), "fresh" | "partial"));
        assert!(rec.snapshot.breakdown.usable_physical_bytes > 0);
        assert!(
            !rec.snapshot.groups.is_empty(),
            "Headless memory collector must return live OS app groups, never 0"
        );
        assert_eq!(rec.snapshot.history.len(), 2);

        // Startup collector on non-Windows must explicitly report unavailable (NOT 0 items!)
        #[cfg(not(windows))]
        {
            let st = collect_startup_inventory(&dir, &[]);
            assert_eq!(st.meta.status, "unavailable");
            assert!(st.items.is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
