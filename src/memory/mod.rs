pub mod actions;
pub mod collector;

use crate::desktop;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc, Arc, Condvar, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use RustyScan::agent_core::MEMORY_SNAPSHOT_FILE;
fn data_dir() -> std::path::PathBuf {
    RustyScan::data_root::resolve_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("RustyScan"))
}
use RustyScan::memory_core::{
    accounting::MemoryAccountingEngine,
    alerts::LowMemoryAlertEngine,
    browser_procs::{inspect_tab_integration, VerifiedBrowserCatalogCache},
    cleanup::CloseContext,
    model::*,
    policy::{MemoryPolicyEngine, PolicyConfig},
    scheduler::{
        AdaptiveSamplerScheduler, MonotonicClock, SchedulerDecision, SystemMonotonicClock,
    },
    spikes::SpikeRingBuffer,
    tree::{enrich_rows_and_groups, ProcessTreeEngine},
};

const SETTINGS_FILE: &str = "memory_settings.json";

pub fn load_settings() -> MemorySettings {
    desktop::get_typed::<MemorySettings>(SETTINGS_FILE).unwrap_or_default()
}

pub fn save_settings(settings: &MemorySettings) {
    let dir = data_dir();
    if RustyScan::settings_core::save_memory_settings_synced(&dir, settings).is_err() {
        let _ = desktop::put_typed(SETTINGS_FILE, settings);
    }
}

#[derive(Clone, Debug)]
pub enum SamplerUpdate {
    Snapshot(MemorySnapshot),
    Error(String),
}

pub enum SamplerCommand {
    RefreshNow,
    UpdateSettings(MemorySettings),
    DismissFinding(String),
    IgnoreProcessName(String),
    UndoDecision,
}

/// Single bounded, cancellable background sampler used by the Memory Manager UI.
/// Uses millisecond-exact `AdaptiveSamplerScheduler` + Condvar sleeping (ZERO busy polling:
/// parks indefinitely while paused, preserves exact millisecond intervals like 500ms/1500ms),
/// lightweight cached browser metadata discovery (ZERO cache walks), transient-only titles
/// (redacted before persistence), and locked read-merge-write spike history persistence.
pub struct MemorySampler {
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    visible: Arc<AtomicBool>,
    poll_visible_ms: Arc<AtomicU64>,
    poll_hidden_ms: Arc<AtomicU64>,
    wake_pair: Arc<(Mutex<u64>, Condvar)>,
    cmd_tx: mpsc::SyncSender<SamplerCommand>,
    pub rx: mpsc::Receiver<SamplerUpdate>,
    worker: Option<JoinHandle<()>>,
}

impl MemorySampler {
    pub fn start(initial_settings: MemorySettings) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let visible = Arc::new(AtomicBool::new(false));
        let poll_visible_ms =
            Arc::new(AtomicU64::new(initial_settings.effective_visible_poll_ms()));
        let poll_hidden_ms = Arc::new(AtomicU64::new(initial_settings.effective_hidden_poll_ms()));
        let wake_pair = Arc::new((Mutex::new(0u64), Condvar::new()));

        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<SamplerCommand>(16);
        let (out_tx, out_rx) = mpsc::sync_channel::<SamplerUpdate>(4);

        let s_stop = stop.clone();
        let s_paused = paused.clone();
        let s_visible = visible.clone();
        let s_vis_ms = poll_visible_ms.clone();
        let s_hid_ms = poll_hidden_ms.clone();
        let s_wake = wake_pair.clone();

        let worker = thread::spawn(move || {
            let root_dir = data_dir();
            let clock = SystemMonotonicClock::new();
            let mut scheduler =
                AdaptiveSamplerScheduler::from_settings(&initial_settings, false, false);
            let mut pdh = collector::PdhSampler::new();
            let mut accounting = MemoryAccountingEngine::new(initial_settings.history_window_secs);
            let mut tree = ProcessTreeEngine::new(collector::logical_cpu_count());
            let mut policy = MemoryPolicyEngine::new(PolicyConfig::default());
            policy.load_decisions(
                initial_settings.dismissed_keys.clone(),
                initial_settings.ignored_process_names.clone(),
            );
            let mut spike_ring = SpikeRingBuffer::load_or_new(&root_dir);
            let mut catalog_cache =
                VerifiedBrowserCatalogCache::new(VerifiedBrowserCatalogCache::DEFAULT_TTL_MS);
            let mut settings = initial_settings;
            let mut last_wake_seq = 0u64;

            while !s_stop.load(Ordering::Relaxed) {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        SamplerCommand::RefreshNow => {
                            scheduler.request_refresh_now();
                        }
                        SamplerCommand::UpdateSettings(next) => {
                            accounting.set_window_secs(next.history_window_secs);
                            let vis_ms = next.effective_visible_poll_ms();
                            let hid_ms = next.effective_hidden_poll_ms();
                            s_vis_ms.store(vis_ms, Ordering::Relaxed);
                            s_hid_ms.store(hid_ms, Ordering::Relaxed);
                            scheduler.update_from_settings(&next);
                            policy.load_decisions(
                                next.dismissed_keys.clone(),
                                next.ignored_process_names.clone(),
                            );
                            settings = next;
                            scheduler.request_refresh_now();
                        }
                        SamplerCommand::DismissFinding(key) => {
                            policy.dismiss(key);
                            settings.dismissed_keys = policy.dismissed_keys.clone();
                            save_settings(&settings);
                            scheduler.request_refresh_now();
                        }
                        SamplerCommand::IgnoreProcessName(name) => {
                            policy.ignore_process_name(&name);
                            settings.ignored_process_names = policy.ignored_names.clone();
                            save_settings(&settings);
                            scheduler.request_refresh_now();
                        }
                        SamplerCommand::UndoDecision => {
                            if policy.undo().is_some() {
                                settings.dismissed_keys = policy.dismissed_keys.clone();
                                settings.ignored_process_names = policy.ignored_names.clone();
                                save_settings(&settings);
                                scheduler.request_refresh_now();
                            }
                        }
                    }
                }

                let is_visible = s_visible.load(Ordering::Relaxed);
                let is_paused = s_paused.load(Ordering::Relaxed);
                scheduler.set_visible(is_visible);
                scheduler.set_paused(is_paused);
                let interval_ms = scheduler.active_interval_ms();
                let now_mono = clock.now_ms();

                if scheduler.next_decision(now_mono) == SchedulerDecision::SampleNow {
                    let sample_start = Instant::now();
                    scheduler.mark_sampled(now_mono);

                    // Lightweight cached metadata-only browser catalog (ZERO cache directory walks!).
                    let browser_catalog = catalog_cache.load_host_installed_browsers(false, None);

                    let sys_res = collector::collect_system_memory(&mut pdh);
                    let procs_res = collector::collect_processes_with_gpu(Some(&mut pdh));

                    match (sys_res, procs_res) {
                        (Ok(mut sys_raw), Ok(procs)) => {
                            if sys_raw.perf.compressed_memory_bytes.is_none() {
                                if let Some(mc) = procs
                                    .iter()
                                    .find(|p| p.name.eq_ignore_ascii_case("Memory Compression"))
                                {
                                    sys_raw.perf.compressed_memory_bytes =
                                        mc.private_working_set_bytes;
                                }
                            }
                            let breakdown = accounting.ingest(&sys_raw, &procs);
                            let (mut flat_rows, _raw_groups) = tree.process_snapshot(
                                &procs,
                                sys_raw.timestamp_unix_ms,
                                sys_raw.monotonic_ms,
                                breakdown.discontinuity_detected,
                            );
                            let findings = policy.evaluate(
                                &flat_rows,
                                sys_raw.monotonic_ms,
                                breakdown.discontinuity_detected,
                            );
                            let (cur_sid, cur_elev) = collector::current_session_and_elevation();
                            let close_ctx = CloseContext {
                                current_pid: std::process::id(),
                                current_session_id: cur_sid,
                                current_is_elevated: cur_elev,
                            };
                            let tab_status = inspect_tab_integration(
                                &root_dir,
                                settings.tab_attribution_consent,
                            );
                            let (groups, browser_summary) = enrich_rows_and_groups(
                                &mut flat_rows,
                                &procs,
                                &breakdown,
                                &findings,
                                &browser_catalog,
                                tab_status,
                                &close_ctx,
                            );
                            let sample_ms = sample_start.elapsed().as_secs_f64() * 1000.0;
                            let spike_history = spike_ring.record_sample_ms(
                                &breakdown,
                                &flat_rows,
                                sample_ms,
                                interval_ms,
                                is_paused,
                                is_visible,
                            );
                            let _ = spike_ring.persist_merged(&root_dir, &spike_history);

                            // Live UI snapshot keeps transient window & browser titles in memory ONLY.
                            let ui_snap = MemorySnapshot {
                                breakdown,
                                processes: flat_rows,
                                groups,
                                findings,
                                history: accounting.history(),
                                spike_history: Some(spike_history),
                                browser_summary: Some(browser_summary),
                            };

                            // Persisted snapshots ALWAYS strip transient window & browser tab titles!
                            let persisted_snap = ui_snap.redacted_for_persistence();
                            let _ = desktop::put_typed(MEMORY_SNAPSHOT_FILE, &persisted_snap);
                            let inacc = persisted_snap.breakdown.inaccessible_process_count;
                            let acc = persisted_snap.breakdown.accessible_process_count;
                            let skip = persisted_snap.breakdown.skipped_process_count;
                            let rec = RustyScan::native_collectors::PersistedMemoryRecord {
                                meta: RustyScan::native_collectors::CollectorMeta {
                                    status: if inacc > 0 { "partial" } else { "fresh" }.into(),
                                    source: "win32_desktop_sampler".into(),
                                    sample_time: RustyScan::data_root::now_iso_utc(),
                                    sample_unix_ms: persisted_snap.breakdown.timestamp_unix_ms,
                                    age_secs: 0,
                                    coverage: RustyScan::native_collectors::CoverageInfo {
                                        accessible: acc,
                                        inaccessible: inacc,
                                        skipped: skip,
                                        total_observed: acc + inacc + skip,
                                        notes: persisted_snap.breakdown.notes.clone(),
                                    },
                                    last_error: None,
                                },
                                snapshot: persisted_snap,
                            };
                            let _ = desktop::put_typed("memory_snapshot_v2.json", &rec);
                            let _ = out_tx.try_send(SamplerUpdate::Snapshot(ui_snap));
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            let _ = out_tx.try_send(SamplerUpdate::Error(e));
                        }
                    }
                }

                // Event-driven adaptive sleep via Condvar using exact millisecond scheduler (ZERO busy polling!).
                let (lock, cvar) = &*s_wake;
                let mut seq = lock.lock().unwrap_or_else(|e| e.into_inner());
                if *seq != last_wake_seq {
                    last_wake_seq = *seq;
                    continue;
                }
                if s_stop.load(Ordering::Relaxed) {
                    break;
                }
                match scheduler.next_decision(clock.now_ms()) {
                    SchedulerDecision::SampleNow => {}
                    SchedulerDecision::ParkUntilWoken => {
                        seq = cvar.wait(seq).unwrap_or_else(|e| e.into_inner());
                        last_wake_seq = *seq;
                    }
                    SchedulerDecision::SleepMs(wait_ms) => {
                        let (guard, _) = cvar
                            .wait_timeout(seq, Duration::from_millis(wait_ms))
                            .unwrap_or_else(|e| e.into_inner());
                        last_wake_seq = *guard;
                    }
                }
            }
        });

        Self {
            stop,
            paused,
            visible,
            poll_visible_ms,
            poll_hidden_ms,
            wake_pair,
            cmd_tx,
            rx: out_rx,
            worker: Some(worker),
        }
    }

    fn notify_worker(&self) {
        let (lock, cvar) = &*self.wake_pair;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_one();
        }
    }

    pub fn set_visible(&self, vis: bool) {
        let prev = self.visible.swap(vis, Ordering::Relaxed);
        if prev != vis {
            self.notify_worker();
        }
    }

    pub fn set_paused(&self, p: bool) {
        let prev = self.paused.swap(p, Ordering::Relaxed);
        if prev != p {
            self.notify_worker();
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn refresh_now(&self) {
        let _ = self.cmd_tx.try_send(SamplerCommand::RefreshNow);
        self.notify_worker();
    }

    pub fn update_settings(&self, s: MemorySettings) {
        self.poll_visible_ms
            .store(s.effective_visible_poll_ms(), Ordering::Relaxed);
        self.poll_hidden_ms
            .store(s.effective_hidden_poll_ms(), Ordering::Relaxed);
        let _ = self.cmd_tx.try_send(SamplerCommand::UpdateSettings(s));
        self.notify_worker();
    }

    pub fn dismiss_finding(&self, key: String) {
        let _ = self.cmd_tx.try_send(SamplerCommand::DismissFinding(key));
        self.notify_worker();
    }

    pub fn ignore_process_name(&self, name: String) {
        let _ = self
            .cmd_tx
            .try_send(SamplerCommand::IgnoreProcessName(name));
        self.notify_worker();
    }

    pub fn undo_decision(&self) {
        let _ = self.cmd_tx.try_send(SamplerCommand::UndoDecision);
        self.notify_worker();
    }
}

impl Drop for MemorySampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.notify_worker();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// Lightweight monitor-only memory watcher embedded inside the single `watch::run()` background loop.
/// Uses exact millisecond scheduling, TTL+mtime lightweight browser metadata cache (ZERO cache walks),
/// redacted snapshot persistence, and locked read-merge-write spike persistence so watch events are never blocked.
pub struct BackgroundMemoryMonitor {
    clock: SystemMonotonicClock,
    scheduler: AdaptiveSamplerScheduler,
    pdh: collector::PdhSampler,
    accounting: MemoryAccountingEngine,
    tree: ProcessTreeEngine,
    alerts: LowMemoryAlertEngine,
    spike_ring: SpikeRingBuffer,
    catalog_cache: VerifiedBrowserCatalogCache,
    settings: MemorySettings,
    last_settings_reload: Instant,
}

impl BackgroundMemoryMonitor {
    pub fn new() -> Self {
        let settings = load_settings();
        let root_dir = data_dir();
        let scheduler = AdaptiveSamplerScheduler::from_settings(&settings, false, false);
        Self {
            clock: SystemMonotonicClock::new(),
            scheduler,
            pdh: collector::PdhSampler::new(),
            accounting: MemoryAccountingEngine::new(settings.history_window_secs),
            tree: ProcessTreeEngine::new(collector::logical_cpu_count()),
            alerts: LowMemoryAlertEngine::new(),
            spike_ring: SpikeRingBuffer::load_or_new(&root_dir),
            catalog_cache: VerifiedBrowserCatalogCache::new(
                VerifiedBrowserCatalogCache::DEFAULT_TTL_MS,
            ),
            settings,
            last_settings_reload: Instant::now(),
        }
    }

    pub fn poll_if_due(&mut self) -> Option<MemoryAlertEvent> {
        if self.last_settings_reload.elapsed() >= Duration::from_secs(15) {
            self.settings = load_settings();
            self.scheduler.update_from_settings(&self.settings);
            self.last_settings_reload = Instant::now();
        }
        let now_mono = self.clock.now_ms();
        if self.scheduler.next_decision(now_mono) != SchedulerDecision::SampleNow {
            return None;
        }
        let start = Instant::now();
        let interval_ms = self.scheduler.active_interval_ms();
        self.scheduler.mark_sampled(now_mono);

        let mut sys_raw = collector::collect_system_memory(&mut self.pdh).ok()?;
        let procs = collector::collect_processes_with_gpu(Some(&mut self.pdh)).ok()?;
        if sys_raw.perf.compressed_memory_bytes.is_none() {
            if let Some(mc) = procs
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case("Memory Compression"))
            {
                sys_raw.perf.compressed_memory_bytes = mc.private_working_set_bytes;
            }
        }
        let breakdown = self.accounting.ingest(&sys_raw, &procs);
        let (mut flat_rows, _raw_groups) = self.tree.process_snapshot(
            &procs,
            sys_raw.timestamp_unix_ms,
            sys_raw.monotonic_ms,
            breakdown.discontinuity_detected,
        );
        let root_dir = data_dir();
        let (cur_sid, cur_elev) = collector::current_session_and_elevation();
        let close_ctx = CloseContext {
            current_pid: std::process::id(),
            current_session_id: cur_sid,
            current_is_elevated: cur_elev,
        };
        // Cached lightweight metadata-only catalog (ZERO cache walks, non-blocking in watch loop!).
        let catalog = self.catalog_cache.load_host_installed_browsers(false, None);
        let tab_status = inspect_tab_integration(&root_dir, self.settings.tab_attribution_consent);
        let (groups, browser_summary) = enrich_rows_and_groups(
            &mut flat_rows,
            &procs,
            &breakdown,
            &[],
            &catalog,
            tab_status,
            &close_ctx,
        );
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let spike_history = self.spike_ring.record_sample_ms(
            &breakdown,
            &flat_rows,
            elapsed_ms,
            interval_ms,
            false,
            false,
        );
        let _ = self.spike_ring.persist_merged(&root_dir, &spike_history);

        let snap = MemorySnapshot {
            breakdown: breakdown.clone(),
            processes: flat_rows,
            groups: groups.clone(),
            findings: Vec::new(),
            history: self.accounting.history(),
            spike_history: Some(spike_history),
            browser_summary: Some(browser_summary),
        };
        // Persist ONLY redacted snapshot (zero transient window/tab titles written to disk!).
        let _ = desktop::put_typed(MEMORY_SNAPSHOT_FILE, &snap.redacted_for_persistence());

        if !self.settings.alerts.enabled {
            return None;
        }
        self.alerts
            .evaluate(&self.settings.alerts, &breakdown, &groups)
    }
}
