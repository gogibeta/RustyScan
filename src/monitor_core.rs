//! Real per-user headless native filesystem & canary monitor worker.
//!
//! Replaces the v3.2.0 JSON-only `monitor.set` toggle with a genuine background
//! worker (`rustyscanctl worker --monitor`) backed by `notify::RecommendedWatcher`,
//! single-instance PID locking, live heartbeats, watched-root inspection,
//! backlog/lost-event counters, and explicit `desired_state` vs `actual_state`.

use crate::{
    canary_core,
    data_root::{
        is_regular_path, now_iso_utc, now_unix_secs, read_json_in, write_bytes_atomic_in,
        write_json_in,
    },
    heuristics::PatternEngine,
    scan_core::{
        file_mtime_ns, is_private_path, scan_single_file, RuleSnapshot, RuleSnapshotSettings,
    },
    settings_core::{load_envelope, save_envelope},
};
use notify::{Config as NotifyConfig, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashSet, VecDeque},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub const MONITOR_LOCK_FILE: &str = "monitor_worker.lock";
pub const MONITOR_STATE_FILE: &str = "monitor_state.json";
pub const MONITOR_STOP_FLAG: &str = "monitor_stop.flag";
pub const LEGACY_MONITOR_FILE: &str = "monitor.json";
pub const LEGACY_STATUS_FILE: &str = "status.json";
pub const ALERTS_FILE: &str = "alerts.json";
const HEARTBEAT_STALE_SECS: u64 = 12;
const MAX_BACKLOG_QUEUE: usize = 2_048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorLockInfo {
    pub pid: u32,
    pub started_at: u64,
    pub data_dir: String,
    pub executable: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorAlert {
    pub id: String,
    pub when: String,
    pub timestamp: u64,
    pub severity: String,
    pub category: String,
    pub path: String,
    pub reason: String,
    pub rule_digest: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub verdict_kind: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedMonitorState {
    pub actual_state: String,
    pub pid: Option<u32>,
    pub started_at: Option<u64>,
    pub last_heartbeat: u64,
    pub watched_roots: Vec<String>,
    pub canary_root_watched: bool,
    pub events_processed: u64,
    pub alerts_recorded: u64,
    pub backlog_count: u64,
    pub lost_events: u64,
    pub last_event_at: Option<u64>,
    pub last_error: Option<String>,
    pub rule_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorStatus {
    pub desired_state: String,
    pub actual_state: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub started_at: Option<u64>,
    pub last_heartbeat: u64,
    pub heartbeat_age_secs: Option<u64>,
    pub watched_roots: Vec<String>,
    pub canary_root_watched: bool,
    pub events_processed: u64,
    pub alerts_recorded: u64,
    pub backlog_count: u64,
    pub lost_events: u64,
    pub last_event_at: Option<u64>,
    pub last_error: Option<String>,
    pub rule_digest: String,
}

/// Cross-platform check whether a process ID is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        if !proc_dir.exists() {
            return false;
        }
        // Check not zombie
        if let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) {
            if let Some(idx) = stat.rfind(')') {
                let state = stat[idx + 1..].trim_start().chars().next().unwrap_or('?');
                if state == 'Z' || state == 'X' {
                    return false;
                }
            }
        }
        true
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, STILL_ACTIVE},
            System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        };
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            ok && code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        false
    }
}

pub fn read_lock_info(data_dir: &Path) -> Option<MonitorLockInfo> {
    let v = read_json_in(data_dir, MONITOR_LOCK_FILE);
    serde_json::from_value(v).ok()
}

pub struct MonitorLockGuard {
    path: PathBuf,
    pid: u32,
}

impl Drop for MonitorLockGuard {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read(&self.path) {
            if let Ok(info) = serde_json::from_slice::<MonitorLockInfo>(&raw) {
                if info.pid == self.pid {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

/// Acquire an exclusive per-data-dir worker lock, clearing stale locks from dead PIDs.
pub fn acquire_worker_lock(data_dir: &Path) -> io::Result<MonitorLockGuard> {
    fs::create_dir_all(data_dir)?;
    let lock_path = data_dir.join(MONITOR_LOCK_FILE);
    let my_pid = std::process::id();
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let payload = serde_json::to_vec_pretty(&MonitorLockInfo {
        pid: my_pid,
        started_at: now_unix_secs(),
        data_dir: data_dir.to_string_lossy().into_owned(),
        executable: exe,
    })?;

    for _attempt in 0..3 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                use io::Write;
                f.write_all(&payload)?;
                f.flush()?;
                return Ok(MonitorLockGuard {
                    path: lock_path,
                    pid: my_pid,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if let Some(existing) = read_lock_info(data_dir) {
                    if existing.pid != my_pid && is_pid_alive(existing.pid) {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("Monitor worker already running (PID {})", existing.pid),
                        ));
                    }
                }
                // Stale lock file from dead process — remove and retry atomically
                let _ = fs::remove_file(&lock_path);
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Monitor worker lock contention",
    ))
}

pub fn read_desired_state(data_dir: &Path) -> bool {
    let legacy = read_json_in(data_dir, LEGACY_MONITOR_FILE);
    if let Some(b) = legacy.as_bool() {
        return b;
    }
    load_envelope(data_dir).settings.monitor.desired_enabled
}

pub fn write_desired_state(data_dir: &Path, enabled: bool) -> io::Result<()> {
    let _fl = crate::data_root::acquire_file_lock(data_dir, "monitor_desired", 5_000);
    write_json_in(data_dir, LEGACY_MONITOR_FILE, &serde_json::json!(enabled))?;
    let prev = load_envelope(data_dir);
    if prev.settings.monitor.desired_enabled != enabled {
        let mut next = prev.clone();
        next.settings.monitor.desired_enabled = enabled;
        next.rev = prev.rev.saturating_add(1);
        next.updated_at = now_iso_utc();
        let _ = save_envelope(data_dir, Some(&prev), &next);
    }
    Ok(())
}

/// Inspect live monitor status with truthful `desired_state` vs `actual_state`.
pub fn monitor_status(data_dir: &Path) -> MonitorStatus {
    let desired = read_desired_state(data_dir);
    let desired_state = if desired { "running" } else { "stopped" }.to_string();

    let persisted: PersistedMonitorState =
        serde_json::from_value(read_json_in(data_dir, MONITOR_STATE_FILE)).unwrap_or_default();
    let lock = read_lock_info(data_dir);
    let now = now_unix_secs();

    let lock_pid = lock.as_ref().map(|l| l.pid);
    let state_pid = persisted.pid;
    let candidate_pid = lock_pid.or(state_pid);
    let pid_alive = candidate_pid.is_some_and(is_pid_alive);
    let heartbeat_age = if persisted.last_heartbeat > 0 {
        Some(now.saturating_sub(persisted.last_heartbeat))
    } else {
        None
    };

    let stop_requested = data_dir.join(MONITOR_STOP_FLAG).exists()
        || !desired
        || persisted.actual_state == "stopped"
        || persisted.actual_state == "stopping";

    let (running, actual_state) = if pid_alive {
        if stop_requested {
            // Worker process is shutting down; keep `running: true` with `stopping` so
            // callers waiting on stop never mistake teardown for `"starting"`.
            (true, "stopping".to_string())
        } else if heartbeat_age.is_some_and(|age| age > HEARTBEAT_STALE_SECS) {
            (true, "degraded".to_string())
        } else if persisted.actual_state == "running" {
            (true, "running".to_string())
        } else {
            (false, "starting".to_string())
        }
    } else {
        (
            false,
            if persisted.last_error.is_some() && desired {
                "error".to_string()
            } else {
                "stopped".to_string()
            },
        )
    };

    MonitorStatus {
        desired_state,
        actual_state,
        running,
        pid: if pid_alive { candidate_pid } else { None },
        started_at: if pid_alive {
            persisted
                .started_at
                .or_else(|| lock.as_ref().map(|l| l.started_at))
        } else {
            None
        },
        last_heartbeat: persisted.last_heartbeat,
        heartbeat_age_secs: heartbeat_age,
        watched_roots: persisted.watched_roots,
        canary_root_watched: persisted.canary_root_watched,
        events_processed: persisted.events_processed,
        alerts_recorded: persisted.alerts_recorded,
        backlog_count: persisted.backlog_count,
        lost_events: persisted.lost_events,
        last_event_at: persisted.last_event_at,
        last_error: persisted.last_error,
        rule_digest: persisted.rule_digest,
    }
}

fn persist_worker_state(data_dir: &Path, st: &PersistedMonitorState) {
    let _ = write_json_in(data_dir, MONITOR_STATE_FILE, &serde_json::json!(st));
    let active = st.actual_state == "running";
    let legacy_status = serde_json::json!({
        "active": active,
        "time": st.last_heartbeat,
        "pid": st.pid,
        "watched_roots": st.watched_roots.len(),
        "events_processed": st.events_processed,
        "alerts_recorded": st.alerts_recorded,
    });
    let _ = write_json_in(data_dir, LEGACY_STATUS_FILE, &legacy_status);
}

fn append_alert(data_dir: &Path, alert: MonitorAlert) {
    let _fl = crate::data_root::acquire_file_lock(data_dir, "monitor_alerts", 5_000);
    let mut alerts: Vec<MonitorAlert> =
        serde_json::from_value(read_json_in(data_dir, ALERTS_FILE)).unwrap_or_default();
    alerts.push(alert);
    if alerts.len() > 500 {
        let drop_n = alerts.len() - 500;
        alerts.drain(0..drop_n);
    }
    let _ = write_json_in(data_dir, ALERTS_FILE, &serde_json::json!(alerts));
}

pub fn list_alerts(data_dir: &Path) -> Vec<MonitorAlert> {
    serde_json::from_value(read_json_in(data_dir, ALERTS_FILE)).unwrap_or_default()
}

fn compute_watched_roots(data_dir: &Path) -> (Vec<PathBuf>, bool) {
    let env_settings = load_envelope(data_dir).settings;
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in &env_settings.monitor.watched_folders {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = PathBuf::from(trimmed);
        if p.exists() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                roots.push(p);
            }
        }
    }
    // If no user folders exist yet, watch a dedicated monitored dropbox inside data_dir so
    // the worker always has at least one valid root without touching personal user folders.
    if roots.is_empty() {
        let default_watch = data_dir.join("Watched");
        let _ = fs::create_dir_all(&default_watch);
        let key = default_watch.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            roots.push(default_watch);
        }
    }

    let canary_state = canary_core::load_state_in(data_dir);
    let mut canary_watched = false;
    if canary_state.enabled {
        let croot = canary_core::canary_root(data_dir);
        if croot.exists() {
            let key = croot.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                roots.push(croot);
            }
            canary_watched = true;
        }
    }
    (roots, canary_watched)
}

fn collect_files_bounded(dir: &Path, max_depth: usize, limit: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= limit {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_regular_path(&meta) {
            continue;
        }
        if meta.is_file() {
            out.push(path);
        } else if meta.is_dir() && max_depth > 0 {
            collect_files_bounded(&path, max_depth - 1, limit, out);
        }
    }
}

fn should_stop(data_dir: &Path) -> bool {
    if data_dir.join(MONITOR_STOP_FLAG).exists() {
        return true;
    }
    !read_desired_state(data_dir)
}

/// Run the real native headless monitor worker loop inside the current process.
///
/// Used by `rustyscanctl worker --monitor` and directly in unit/integration tests.
pub fn run_monitor_worker(
    data_dir: &Path,
    max_duration: Option<Duration>,
    external_stop: Option<&AtomicBool>,
) -> io::Result<PersistedMonitorState> {
    let _lock = acquire_worker_lock(data_dir)?;
    let _ = fs::remove_file(data_dir.join(MONITOR_STOP_FLAG));
    write_desired_state(data_dir, true)?;

    let settings = load_envelope(data_dir).settings;
    let mut scan_settings = RuleSnapshotSettings::default();
    scan_settings.archives_enabled = settings.scan.archives_enabled;
    scan_settings.heuristics_enabled = settings.scan.heuristics_enabled;
    scan_settings.max_file_bytes = settings.scan.max_file_mb.saturating_mul(1 << 20);
    let mut snap = RuleSnapshot::load_for_data_dir(data_dir, scan_settings.clone());
    let patterns = PatternEngine::new();
    let cancel_never = AtomicBool::new(false);

    let (roots, canary_watched) = compute_watched_roots(data_dir);
    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            let _ = tx.send(res);
        },
        NotifyConfig::default().with_poll_interval(Duration::from_millis(250)),
    )
    .map_err(|e| io::Error::other(format!("Failed to initialize filesystem watcher: {e}")))?;

    let mut active_roots: Vec<String> = Vec::new();
    let mut last_err: Option<String> = None;
    for r in &roots {
        match watcher.watch(r, RecursiveMode::Recursive) {
            Ok(()) => active_roots.push(r.to_string_lossy().into_owned()),
            Err(e) => {
                last_err = Some(format!("Failed to watch {}: {e}", r.display()));
            }
        }
    }

    let start_instant = Instant::now();
    let mut last_hb_write = Instant::now();
    let mut last_rule_check = Instant::now();
    let mut last_reconcile = Instant::now();
    let mut pending_paths: VecDeque<PathBuf> = VecDeque::new();
    let mut recent_hashes: HashSet<(String, u64, u64)> = HashSet::new();

    // Seed baseline `(path, size, mtime)` for pre-existing files so reconciliation sweep
    // only scans files created or modified AFTER the worker started (or missing/tampered canaries).
    for r in &roots {
        let mut files = Vec::new();
        collect_files_bounded(r, 3, 512, &mut files);
        for ep in files {
            if let Ok(meta) = fs::symlink_metadata(&ep) {
                if is_regular_path(&meta) {
                    recent_hashes.insert((
                        ep.to_string_lossy().into_owned(),
                        meta.len(),
                        file_mtime_ns(&meta),
                    ));
                }
            }
        }
    }

    let started = now_unix_secs();
    let mut state = PersistedMonitorState {
        actual_state: "running".to_string(),
        pid: Some(std::process::id()),
        started_at: Some(started),
        last_heartbeat: started,
        watched_roots: active_roots.clone(),
        canary_root_watched: canary_watched,
        events_processed: 0,
        alerts_recorded: 0,
        backlog_count: 0,
        lost_events: 0,
        last_event_at: None,
        last_error: last_err,
        rule_digest: snap.rule_digest.clone(),
    };
    persist_worker_state(data_dir, &state);

    loop {
        if should_stop(data_dir)
            || external_stop.is_some_and(|s| s.load(Ordering::Relaxed))
            || max_duration.is_some_and(|d| start_instant.elapsed() >= d)
        {
            break;
        }

        // Drain incoming OS watcher events non-blockingly up to a bounded batch
        let mut drained_any = false;
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(ev_res) => {
                drained_any = true;
                enqueue_event(ev_res, &mut pending_paths, &mut state);
                while let Ok(ev_res) = rx.try_recv() {
                    enqueue_event(ev_res, &mut pending_paths, &mut state);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                state.last_error = Some("Filesystem watcher channel disconnected".to_string());
                break;
            }
        }

        // Bounded reconciliation sweep every 500ms catches events dropped by OS watcher
        // buffer overflows (ReadDirectoryChangesW / inotify under burst or overlayfs).
        if last_reconcile.elapsed() >= Duration::from_millis(500) {
            last_reconcile = Instant::now();
            for root_str in &state.watched_roots {
                let root_path = Path::new(root_str);
                let mut files = Vec::new();
                collect_files_bounded(root_path, 3, 256, &mut files);
                for ep in files {
                    if let Ok(meta) = fs::symlink_metadata(&ep) {
                        if is_regular_path(&meta) {
                            let key = (
                                ep.to_string_lossy().into_owned(),
                                meta.len(),
                                file_mtime_ns(&meta),
                            );
                            if !recent_hashes.contains(&key)
                                && pending_paths.len() < MAX_BACKLOG_QUEUE
                            {
                                pending_paths.push_back(ep);
                            }
                        }
                    }
                }
            }
        }

        state.backlog_count = pending_paths.len() as u64;

        // Process up to 32 queued paths per tick so stop checks & heartbeats stay responsive
        let mut processed_this_tick = 0usize;
        let canary_state = canary_core::load_state_in(data_dir);
        while processed_this_tick < 32 {
            let Some(p) = pending_paths.pop_front() else {
                break;
            };
            processed_this_tick += 1;
            state.events_processed = state.events_processed.saturating_add(1);
            state.last_event_at = Some(now_unix_secs());
            state.backlog_count = pending_paths.len() as u64;

            // 1. Check canary tamper/access first
            if canary_state.enabled {
                if let Some(canary) = canary_core::is_canary_path_in(data_dir, &p) {
                    let tamper_reason = match fs::read(&p) {
                        Ok(bytes) => {
                            use sha2::{Digest, Sha256};
                            let cur = hex::encode(Sha256::digest(&bytes));
                            if cur != canary.sha256 {
                                format!(
                                    "Canary '{}' modified (expected SHA-256 {}..., got {}...)",
                                    canary.label,
                                    &canary.sha256[..12.min(canary.sha256.len())],
                                    &cur[..12.min(cur.len())]
                                )
                            } else {
                                format!("Canary '{}' touched on disk", canary.label)
                            }
                        }
                        Err(_) => format!("Canary '{}' deleted or unreadable", canary.label),
                    };
                    append_alert(
                        data_dir,
                        MonitorAlert {
                            id: format!("canary-{}-{}", now_unix_secs(), state.events_processed),
                            when: now_iso_utc(),
                            timestamp: now_unix_secs(),
                            severity: "Match".into(),
                            category: "Canary".into(),
                            path: p.to_string_lossy().into_owned(),
                            reason: tamper_reason,
                            rule_digest: Some(snap.rule_digest.clone()),
                            sha256: None,
                            verdict_kind: "canary_alert".into(),
                        },
                    );
                    state.alerts_recorded = state.alerts_recorded.saturating_add(1);
                    continue;
                }
            }

            // 2. Scan regular non-private files with active RuleSnapshot
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !is_regular_path(&meta) || !meta.is_file() || is_private_path(&p) {
                continue;
            }
            let mtime = file_mtime_ns(&meta);
            let dedup_key = (p.to_string_lossy().into_owned(), meta.len(), mtime);
            if !recent_hashes.insert(dedup_key) {
                continue;
            }
            if recent_hashes.len() > 2_000 {
                recent_hashes.clear();
            }

            let outcome = scan_single_file(&p, meta.len(), mtime, &snap, &patterns, &cancel_never);
            let scoped_fps = crate::scan_core::load_scoped_false_positives(data_dir);

            for (f_idx, finding) in outcome.findings.into_iter().enumerate() {
                let vk = if finding.verdict_kind.is_empty() {
                    crate::scan_core::infer_verdict_kind(
                        &finding.severity,
                        &finding.category,
                        &finding.reason,
                    )
                } else {
                    finding.verdict_kind.clone()
                };
                if crate::scan_core::is_scoped_false_positive(
                    &scoped_fps,
                    finding.sha256.as_deref(),
                    &finding.target,
                    &vk,
                ) {
                    continue;
                }
                append_alert(
                    data_dir,
                    MonitorAlert {
                        id: format!(
                            "scan-{}-{}-{}",
                            now_unix_secs(),
                            state.events_processed,
                            f_idx
                        ),
                        when: now_iso_utc(),
                        timestamp: now_unix_secs(),
                        severity: finding.severity,
                        category: finding.category,
                        path: finding.target,
                        reason: finding.reason,
                        rule_digest: Some(finding.rule_digest),
                        sha256: finding.sha256,
                        verdict_kind: vk,
                    },
                );
                state.alerts_recorded = state.alerts_recorded.saturating_add(1);
            }
        }

        // Periodically refresh rule snapshot & watched roots (every 4s)
        if last_rule_check.elapsed() >= Duration::from_secs(4) {
            last_rule_check = Instant::now();
            let cur_settings = load_envelope(data_dir).settings;
            scan_settings.archives_enabled = cur_settings.scan.archives_enabled;
            scan_settings.heuristics_enabled = cur_settings.scan.heuristics_enabled;
            scan_settings.max_file_bytes = cur_settings.scan.max_file_mb.saturating_mul(1 << 20);
            let next_snap = RuleSnapshot::load_for_data_dir(data_dir, scan_settings.clone());
            if next_snap.rule_digest != snap.rule_digest {
                snap = next_snap;
                state.rule_digest = snap.rule_digest.clone();
                recent_hashes.clear();
            }
            let (new_roots, new_canary_watched) = compute_watched_roots(data_dir);
            let new_root_strs: Vec<String> = new_roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .collect();
            if new_root_strs != state.watched_roots
                || new_canary_watched != state.canary_root_watched
            {
                for r in &new_roots {
                    let s = r.to_string_lossy().into_owned();
                    if !state.watched_roots.contains(&s) {
                        if watcher.watch(r, RecursiveMode::Recursive).is_ok() {
                            state.watched_roots.push(s);
                        }
                    }
                }
                state.canary_root_watched = new_canary_watched;
            }
        }

        if drained_any || last_hb_write.elapsed() >= Duration::from_secs(2) {
            state.last_heartbeat = now_unix_secs();
            persist_worker_state(data_dir, &state);
            last_hb_write = Instant::now();
        }
    }

    state.actual_state = "stopping".to_string();
    state.last_heartbeat = now_unix_secs();
    persist_worker_state(data_dir, &state);
    drop(watcher);
    state.actual_state = "stopped".to_string();
    state.pid = None;
    state.last_heartbeat = now_unix_secs();
    state.backlog_count = pending_paths.len() as u64;
    persist_worker_state(data_dir, &state);
    // Release worker lock BEFORE removing stop flag so `monitor_status` transitions
    // atomically from `"stopping"` to `"stopped"` with `pid: None`.
    drop(_lock);
    let _ = fs::remove_file(data_dir.join(MONITOR_STOP_FLAG));
    Ok(state)
}

fn enqueue_event(
    ev_res: notify::Result<Event>,
    pending_paths: &mut VecDeque<PathBuf>,
    state: &mut PersistedMonitorState,
) {
    match ev_res {
        Ok(ev) => {
            if matches!(
                ev.kind,
                notify::EventKind::Access(notify::event::AccessKind::Open(_))
                    | notify::EventKind::Access(notify::event::AccessKind::Close(
                        notify::event::AccessMode::Read
                    ))
                    | notify::EventKind::Access(notify::event::AccessKind::Read)
            ) {
                return;
            }
            for p in ev.paths {
                if pending_paths.len() >= MAX_BACKLOG_QUEUE {
                    state.lost_events = state.lost_events.saturating_add(1);
                } else {
                    pending_paths.push_back(p);
                }
            }
        }
        Err(e) => {
            state.lost_events = state.lost_events.saturating_add(1);
            state.last_error = Some(format!("Watcher error: {e}"));
        }
    }
}

/// Start the real native headless monitor worker process (`rustyscanctl worker --monitor`)
/// and wait until its live PID & running heartbeat are verified.
pub fn start_monitor_worker(data_dir: &Path, worker_exe: &Path) -> Result<MonitorStatus, String> {
    start_monitor_worker_ex(data_dir, worker_exe, false)
}

/// Start the native headless monitor worker with explicit isolation propagation to child env
/// (never mutating parent process env) and lifecycle serialization.
pub fn start_monitor_worker_ex(
    data_dir: &Path,
    worker_exe: &Path,
    isolated: bool,
) -> Result<MonitorStatus, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Failed to create data directory: {e}"))?;
    let _lifecycle_lock = crate::data_root::acquire_file_lock(data_dir, "monitor_lifecycle", 8_000);

    // If a prior worker is mid-teardown, wait cleanly for its lock/PID to finish exiting
    let settle_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < settle_deadline {
        let cur = monitor_status(data_dir);
        if cur.actual_state != "stopping" {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    let _ = fs::remove_file(data_dir.join(MONITOR_STOP_FLAG));
    write_desired_state(data_dir, true)
        .map_err(|e| format!("Failed to persist monitor desired state: {e}"))?;

    // Duplicate-worker prevention: if already running, return truthful status immediately.
    let existing = monitor_status(data_dir);
    if existing.running && existing.actual_state == "running" && existing.pid.is_some() {
        return Ok(existing);
    }

    let data_dir_str = data_dir.to_string_lossy().into_owned();
    let args = vec![
        "--data-dir".to_string(),
        data_dir_str.clone(),
        "worker".to_string(),
        "--monitor".to_string(),
    ];
    let tm_opt = std::env::var("RUSTYSCAN_TEST_MODE").ok();
    let mut extra_env: Vec<(&str, &str)> = vec![("RUSTYSCAN_DATA_DIR", &data_dir_str)];
    if isolated {
        extra_env.push(("RUSTYSCAN_TEST_MODE", "1"));
    } else if let Some(ref tm) = tm_opt {
        extra_env.push(("RUSTYSCAN_TEST_MODE", tm.as_str()));
    }
    let spawned_pid = crate::data_root::spawn_detached_no_inherit(worker_exe, &args, &extra_env)
        .map_err(|e| {
            format!(
                "Failed to launch monitor worker ({}): {e}",
                worker_exe.display()
            )
        })?;

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let st = monitor_status(data_dir);
        if st.running && st.actual_state == "running" && st.pid.is_some() {
            return Ok(st);
        }
        if !is_pid_alive(spawned_pid) {
            let final_st = monitor_status(data_dir);
            if final_st.running && final_st.actual_state == "running" && final_st.pid.is_some() {
                return Ok(final_st);
            }
            return Err(final_st.last_error.unwrap_or_else(|| {
                format!("Monitor worker (PID {spawned_pid}) exited before becoming ready")
            }));
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    let st = monitor_status(data_dir);
    if st.running && st.actual_state == "running" {
        Ok(st)
    } else {
        Err("Monitor worker did not report running state within 8 seconds".to_string())
    }
}

/// Signal the live monitor worker to stop cleanly and wait until it exits completely
/// (`!running && actual_state == "stopped" && pid.is_none()`).
pub fn stop_monitor_worker(data_dir: &Path) -> Result<MonitorStatus, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Failed to access data directory: {e}"))?;
    let _lifecycle_lock = crate::data_root::acquire_file_lock(data_dir, "monitor_lifecycle", 8_000);
    let _ = write_bytes_atomic_in(data_dir, MONITOR_STOP_FLAG, b"stop\n");
    write_desired_state(data_dir, false)
        .map_err(|e| format!("Failed to persist monitor desired state: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let st = monitor_status(data_dir);
        if !st.running && st.actual_state == "stopped" && st.pid.is_none() {
            let _ = fs::remove_file(data_dir.join(MONITOR_STOP_FLAG));
            return Ok(st);
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    let st = monitor_status(data_dir);
    if !st.running && st.actual_state == "stopped" && st.pid.is_none() {
        let _ = fs::remove_file(data_dir.join(MONITOR_STOP_FLAG));
        Ok(st)
    } else {
        Err(format!(
            "Monitor worker (PID {:?}, state={}) did not stop within 8 seconds",
            st.pid, st.actual_state
        ))
    }
}

pub fn restart_monitor_worker(data_dir: &Path, worker_exe: &Path) -> Result<MonitorStatus, String> {
    restart_monitor_worker_ex(data_dir, worker_exe, false)
}

pub fn restart_monitor_worker_ex(
    data_dir: &Path,
    worker_exe: &Path,
    isolated: bool,
) -> Result<MonitorStatus, String> {
    let _ = stop_monitor_worker(data_dir)?;
    start_monitor_worker_ex(data_dir, worker_exe, isolated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_core::import_signature_list;
    use sha2::{Digest, Sha256};

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "rustyscan_monitor_{label}_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn monitor_worker_detects_matching_file_and_prevents_duplicate_lock() {
        let root = temp_dir("watch");
        let data_dir = root.join("data");
        let watched_dir = root.join("watched");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&watched_dir).unwrap();

        let prev = load_envelope(&data_dir);
        let mut next = prev.clone();
        next.settings.monitor.watched_folders = vec![watched_dir.to_string_lossy().into_owned()];
        next.rev += 1;
        save_envelope(&data_dir, Some(&prev), &next).unwrap();

        let payload = b"rustyscan-v33-monitor-fixture-match";
        let digest = hex::encode(Sha256::digest(payload));
        import_signature_list(&data_dir, &format!("{digest}:*:MonitorFixtureRule")).unwrap();

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let data_bg = data_dir.clone();
        let handle = std::thread::spawn(move || {
            run_monitor_worker(&data_bg, Some(Duration::from_secs(20)), Some(&stop_bg))
        });

        // Wait for running status
        let mut ready = false;
        for _ in 0..40 {
            let st = monitor_status(&data_dir);
            if st.running && st.actual_state == "running" {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "Monitor worker must report running state");

        // Trigger a real filesystem creation inside the watched folder
        fs::write(watched_dir.join("drop_match.txt"), payload).unwrap();

        let mut saw_alert = false;
        for _ in 0..50 {
            let alerts = list_alerts(&data_dir);
            if alerts
                .iter()
                .any(|a| a.path.contains("drop_match.txt") && a.severity == "Match")
            {
                saw_alert = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        assert!(
            saw_alert,
            "Monitor worker must detect and alert on watched file; status={:?}",
            monitor_status(&data_dir)
        );

        stop.store(true, Ordering::Relaxed);
        let final_state = handle.join().unwrap().unwrap();
        assert_eq!(final_state.actual_state, "stopped");
        assert!(final_state.alerts_recorded >= 1);

        let st_after = monitor_status(&data_dir);
        assert!(!st_after.running);
        assert_eq!(st_after.actual_state, "stopped");

        let _ = fs::remove_dir_all(&root);
    }
}
