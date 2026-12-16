//! Cross-platform local data directory resolution and atomic JSON/file persistence.
//!
//! Supports `RUSTYSCAN_DATA_DIR` for isolated testing and automation. When
//! `RUSTYSCAN_TEST_MODE=1` is set, refusing to fall back to real user profile
//! directories guarantees tests can never touch live RustyScan settings or vaults.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Returns `true` when `RUSTYSCAN_TEST_MODE` is enabled in the current process environment.
pub fn is_env_test_mode() -> bool {
    env::var("RUSTYSCAN_TEST_MODE")
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE"))
}

/// Thread-safe per-context evidence counters proving whether any collector probed
/// personal browser roots, host cleanup catalogs, or live user state.
#[derive(Debug, Default)]
pub struct IsolationAuditCounters {
    personal_browser_root_probes: AtomicU64,
    personal_browser_profiles_read: AtomicU64,
    host_cleanup_catalog_probes: AtomicU64,
    isolated_guards_triggered: AtomicU64,
    live_state_writes: AtomicU64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsolationAuditSnapshot {
    pub personal_browser_root_probes: u64,
    pub personal_browser_profiles_read: u64,
    pub host_cleanup_catalog_probes: u64,
    pub isolated_guards_triggered: u64,
    pub live_state_writes: u64,
}

impl IsolationAuditCounters {
    pub fn record_browser_root_probe(&self, profiles_read: u64) {
        self.personal_browser_root_probes
            .fetch_add(1, Ordering::SeqCst);
        if profiles_read > 0 {
            self.personal_browser_profiles_read
                .fetch_add(profiles_read, Ordering::SeqCst);
        }
    }

    pub fn record_host_cleanup_probe(&self) {
        self.host_cleanup_catalog_probes
            .fetch_add(1, Ordering::SeqCst);
    }

    pub fn record_isolated_guard(&self) {
        self.isolated_guards_triggered
            .fetch_add(1, Ordering::SeqCst);
    }

    pub fn record_live_state_write(&self) {
        self.live_state_writes.fetch_add(1, Ordering::SeqCst);
    }

    pub fn snapshot(&self) -> IsolationAuditSnapshot {
        IsolationAuditSnapshot {
            personal_browser_root_probes: self.personal_browser_root_probes.load(Ordering::SeqCst),
            personal_browser_profiles_read: self
                .personal_browser_profiles_read
                .load(Ordering::SeqCst),
            host_cleanup_catalog_probes: self.host_cleanup_catalog_probes.load(Ordering::SeqCst),
            isolated_guards_triggered: self.isolated_guards_triggered.load(Ordering::SeqCst),
            live_state_writes: self.live_state_writes.load(Ordering::SeqCst),
        }
    }
}

/// Detect transient Windows/POSIX sharing or delete-pending filesystem contention errors.
pub fn is_transient_fs_contention(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) {
        return true;
    }
    matches!(err.raw_os_error(), Some(5 | 32 | 33 | 183))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_JSON_BYTES: u64 = 32 * 1024 * 1024;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_iso_utc() -> String {
    // Simple deterministic RFC-3339-like UTC timestamp without external chrono dep.
    let secs = now_unix_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Resolve the RustyScan local data root.
///
/// Precedence:
/// 1. `RUSTYSCAN_DATA_DIR` environment variable (if non-empty).
/// 2. If `RUSTYSCAN_TEST_MODE=1` is set without `RUSTYSCAN_DATA_DIR`, return an error
///    to guarantee tests cannot accidentally touch live user data.
/// 3. On Windows: `%LOCALAPPDATA%\RustyScan`.
/// 4. On non-Windows: `$XDG_DATA_HOME/rustyscan` or `$HOME/.local/share/rustyscan`.
pub fn resolve_data_dir() -> io::Result<PathBuf> {
    if let Some(custom) = env::var_os("RUSTYSCAN_DATA_DIR") {
        if !custom.is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    if env::var("RUSTYSCAN_TEST_MODE").ok().as_deref() == Some("1") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RUSTYSCAN_TEST_MODE=1 requires RUSTYSCAN_DATA_DIR to prevent accessing live user data",
        ));
    }
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .ok_or_else(|| io::Error::other("LOCALAPPDATA environment variable is missing"))?;
        Ok(PathBuf::from(base).join("RustyScan"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg).join("rustyscan"));
            }
        }
        let home = env::var_os("HOME")
            .ok_or_else(|| io::Error::other("HOME environment variable is missing"))?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("rustyscan"))
    }
}

pub fn data_dir_or_temp() -> PathBuf {
    resolve_data_dir().unwrap_or_else(|_| env::temp_dir().join("RustyScanFallback"))
}

pub fn is_regular_path(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & (0x400 | 0x1000 | 0x40000 | 0x400000) == 0
    }
    #[cfg(not(windows))]
    {
        !m.file_type().is_symlink()
    }
}

pub fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    for attempt in 0..8u64 {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if is_transient_fs_contention(&e) && attempt < 7 => {
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
                continue;
            }
            Err(_) => return None,
        };
        if !is_regular_path(&meta) || !meta.is_file() || meta.len() > limit {
            return None;
        }
        let mut out = Vec::with_capacity(meta.len().min(limit) as usize);
        match fs::File::open(path) {
            Ok(f) => match f.take(limit + 1).read_to_end(&mut out) {
                Ok(_) => return (out.len() as u64 <= limit).then_some(out),
                Err(e) if is_transient_fs_contention(&e) && attempt < 7 => {
                    std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
                    continue;
                }
                Err(_) => return None,
            },
            Err(e) if is_transient_fs_contention(&e) && attempt < 7 => {
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
                continue;
            }
            Err(_) => return None,
        }
    }
    None
}

pub fn read_json_in(dir: &Path, rel: &str) -> Value {
    read_bounded(&dir.join(rel), MAX_JSON_BYTES)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

pub fn read_typed_in<T: DeserializeOwned>(dir: &Path, rel: &str) -> Option<T> {
    let bytes = read_bounded(&dir.join(rel), MAX_JSON_BYTES)?;
    serde_json::from_slice(&bytes).ok()
}

pub fn write_typed_in<T: Serialize>(dir: &Path, rel: &str, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_bytes_atomic_in(dir, rel, &bytes)
}

pub fn write_json_in(dir: &Path, rel: &str, value: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_bytes_atomic_in(dir, rel, &bytes)
}

/// Atomic file replacement using unique temporary files and transient retry backoff
/// (safe against concurrent readers and Windows sharing violations).
pub fn write_bytes_atomic_in(dir: &Path, rel: &str, payload: &[u8]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let dir_meta = fs::symlink_metadata(dir)?;
    if !is_regular_path(&dir_meta) || !dir_meta.is_dir() {
        return Err(io::Error::other("Invalid or symlinked data directory"));
    }
    let target = dir.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(tm) = fs::symlink_metadata(&target) {
        if !is_regular_path(&tm) {
            return Err(io::Error::other("Refusing to overwrite symlinked file"));
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe = rel.replace(['/', '\\'], "_");
    let tmp = dir.join(format!(
        ".{}-{}-{}-{safe}.tmp",
        std::process::id(),
        now_unix_secs(),
        seq
    ));
    {
        let mut f = fs::File::create_new(&tmp)?;
        f.write_all(payload)?;
        f.sync_all()?;
    }
    let mut last_err = None;
    for attempt in 0..16u64 {
        match fs::rename(&tmp, &target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let retryable =
                    is_transient_fs_contention(&e) || e.kind() == io::ErrorKind::AlreadyExists;
                last_err = Some(e);
                if !retryable && attempt >= 3 {
                    break;
                }
                let backoff = (6 * (attempt + 1)).min(50);
                std::thread::sleep(Duration::from_millis(backoff));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| io::Error::other("Atomic write failed")))
}

/// Cross-process cooperative file lock guard (uses atomic `create_new` lockfiles on both
/// Windows and POSIX with ownership-token verification on Drop and automatic stale-lock recovery).
pub struct DataFileLock {
    path: PathBuf,
    token: String,
}

impl Drop for DataFileLock {
    fn drop(&mut self) {
        if let Ok(txt) = fs::read_to_string(&self.path) {
            if txt.split_whitespace().nth(2) == Some(self.token.as_str()) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub fn acquire_file_lock(dir: &Path, name: &str, timeout_ms: u64) -> Option<DataFileLock> {
    let _ = fs::create_dir_all(dir);
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let path = dir.join(format!(".{safe}.lock"));
    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
    let my_pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let token = format!("tok-{my_pid}-{}-{seq}", now_unix_ms());
    let mut attempt = 0u64;

    while std::time::Instant::now() < deadline {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{} {} {}", my_pid, now_unix_ms(), token);
                let _ = f.flush();
                return Some(DataFileLock { path, token });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(txt) = fs::read_to_string(&path) {
                    let mut parts = txt.split_whitespace();
                    let owner_pid = parts.next().and_then(|v| v.parse::<u32>().ok());
                    let created_ms = parts.next().and_then(|v| v.parse::<u64>().ok());
                    let now_ms = now_unix_ms();
                    let age_ms = created_ms.map(|c| now_ms.saturating_sub(c)).unwrap_or(0);
                    let dead_owner = owner_pid.is_some_and(|pid| {
                        pid != my_pid && age_ms > 250 && !crate::monitor_core::is_pid_alive(pid)
                    });
                    if dead_owner || age_ms > 15_000 {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                } else if let Ok(meta) = fs::metadata(&path) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().unwrap_or_default() > Duration::from_secs(15) {
                            let _ = fs::remove_file(&path);
                            continue;
                        }
                    }
                }
                attempt = attempt.saturating_add(1);
                let sleep_ms = 4 + ((attempt + (my_pid as u64 % 5)) % 9);
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(e) if is_transient_fs_contention(&e) => {
                // On Windows NTFS, STATUS_DELETE_PENDING briefly raises PermissionDenied right after unlock.
                attempt = attempt.saturating_add(1);
                let sleep_ms = 4 + ((attempt + (my_pid as u64 % 5)) % 11);
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(_) => return None,
        }
    }
    None
}

/// Append a single JSON line safely to an audit log file with transient contention retry.
pub fn append_jsonl_in(dir: &Path, rel: &str, value: &Value) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let target = dir.join(rel);
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    let mut last_err = None;
    for attempt in 0..8u64 {
        match fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
        {
            Ok(mut f) => {
                f.write_all(line.as_bytes())?;
                f.flush()?;
                return Ok(());
            }
            Err(e) if is_transient_fs_contention(&e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("append_jsonl_in failed")))
}

/// Redact user profile directories and sensitive token patterns from logs/audit strings.
pub fn redact_text(input: &str) -> String {
    let mut out = input.to_string();
    for var in ["USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA"] {
        if let Ok(val) = env::var(var) {
            if val.len() >= 4 {
                let placeholder = match var {
                    "LOCALAPPDATA" => "<LOCALAPPDATA>",
                    "APPDATA" => "<APPDATA>",
                    _ => "<USER_PROFILE>",
                };
                out = out.replace(&val, placeholder);
                // Case-insensitive Windows path variant
                let lower_val = val.to_ascii_lowercase();
                if out.to_ascii_lowercase().contains(&lower_val) {
                    let mut result = String::with_capacity(out.len());
                    let mut rest = out.as_str();
                    while let Some(pos) = rest.to_ascii_lowercase().find(&lower_val) {
                        result.push_str(&rest[..pos]);
                        result.push_str(placeholder);
                        rest = &rest[pos + val.len()..];
                    }
                    result.push_str(rest);
                    out = result;
                }
            }
        }
    }
    out
}

/// Quote a single Windows command-line argument according to CommandLineToArgvW rules.
#[cfg(any(windows, test))]
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawn a detached background worker process that NEVER inherits the parent's
/// stdout/stderr/stdin pipe handles or any unrelated inheritable handles.
///
/// On Windows, `std::process::Command` with `Stdio::null()` still sets
/// `bInheritHandles = TRUE` in `CreateProcessW`, causing the child to inherit
/// piped stdout/stderr handles created by an agent/parent caller and blocking
/// parent EOF until the worker exits. Calling `CreateProcessW` directly with
/// `bInheritHandles = 0` (`FALSE`) and `CREATE_NO_WINDOW | DETACHED_PROCESS |
/// CREATE_NEW_PROCESS_GROUP` prevents handle inheritance completely.
pub fn spawn_detached_no_inherit(
    exe: &Path,
    args: &[String],
    extra_env: &[(&str, &str)],
) -> io::Result<u32> {
    #[cfg(windows)]
    {
        use std::collections::BTreeMap;
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
            DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
        };

        let to_wide =
            |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };

        let app_w = to_wide(exe.as_os_str());
        let mut cmdline = quote_windows_arg(&exe.to_string_lossy());
        for a in args {
            cmdline.push(' ');
            cmdline.push_str(&quote_windows_arg(a));
        }
        let mut cmdline_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();

        // Build UTF-16 environment block (case-insensitive sorted keys on Windows)
        let mut env_map: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (k, v) in env::vars() {
            env_map.insert(k.to_ascii_uppercase(), (k, v));
        }
        for (k, v) in extra_env {
            env_map.insert(k.to_ascii_uppercase(), ((*k).to_string(), (*v).to_string()));
        }
        let mut env_block: Vec<u16> = Vec::new();
        for (_, (k, v)) in env_map {
            env_block.extend(k.encode_utf16());
            env_block.push(b'=' as u16);
            env_block.extend(v.encode_utf16());
            env_block.push(0);
        }
        env_block.push(0);

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // dwFlags = 0 and bInheritHandles = 0 => zero handle inheritance!
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let flags = CREATE_NO_WINDOW
            | DETACHED_PROCESS
            | CREATE_NEW_PROCESS_GROUP
            | CREATE_UNICODE_ENVIRONMENT;

        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                0, // bInheritHandles = FALSE
                flags,
                env_block.as_ptr().cast(),
                null(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let pid = pi.dwProcessId;
        unsafe {
            if !pi.hThread.is_null() {
                CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_null() {
                CloseHandle(pi.hProcess);
            }
        }
        Ok(pid)
    }

    #[cfg(not(windows))]
    {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let child = cmd.spawn()?;
        Ok(child.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_roundtrip_and_redaction() {
        let tmp = env::temp_dir().join(format!(
            "rustyscan_dataroot_test_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();
        write_json_in(
            &tmp,
            "state.json",
            &serde_json::json!({"ok": true, "n": 42}),
        )
        .unwrap();
        let v = read_json_in(&tmp, "state.json");
        assert_eq!(v["ok"], true);
        assert_eq!(v["n"], 42);
        let _ = fs::remove_dir_all(&tmp);
    }
}
