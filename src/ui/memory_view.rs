use super::{components::*, theme};
use crate::memory::{
    self,
    actions::{WinCloseExecutor, WinForceEndExecutor},
    collector, MemorySampler, SamplerUpdate,
};
use eframe::egui::{self as e, vec2, Color32, Pos2, Rect, Stroke, Ui};
use std::collections::{HashMap, HashSet};
use std::thread;
use std::time::Instant;
use RustyScan::memory_core::{
    cleanup::{
        evaluate_close_eligibility, execute_force_end_process, execute_review_close, CloseContext,
    },
    export::{export_csv, export_json},
    model::*,
    recommendations::evaluate_force_end_eligibility,
    spikes::HARDWARE_SENSORS_NOTE,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MemorySubTab {
    Overview,
    Processes,
    Findings,
    Review,
    AlertsExport,
}

impl MemorySubTab {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Processes,
            2 => Self::Findings,
            3 => Self::Review,
            4 => Self::AlertsExport,
            _ => Self::Overview,
        }
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug.trim().to_ascii_lowercase().as_str() {
            "overview" | "details" => Some(Self::Overview),
            "processes" | "tree" | "groups" => Some(Self::Processes),
            "findings" => Some(Self::Findings),
            "review" | "close" | "reclaim" => Some(Self::Review),
            "alerts" | "alerts_export" | "export" => Some(Self::AlertsExport),
            _ => None,
        }
    }

    pub fn as_slug(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Processes => "processes",
            Self::Findings => "findings",
            Self::Review => "review",
            Self::AlertsExport => "alerts",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SortCol {
    PrivateWs,
    TotalWs,
    PrivateCommit,
    Cpu,
    Io,
    Gpu,
    Delta,
    Name,
    Pid,
    Age,
    Verdict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessFilter {
    All,
    Browsers,
    Actionable,
    BuildAndRustyScan,
}

type CloseJob = thread::JoinHandle<CloseVerificationReport>;
type ForceEndJob = thread::JoinHandle<ForceEndReport>;

pub struct MemoryViewState {
    sampler: Option<MemorySampler>,
    pub settings: MemorySettings,
    pub snapshot: Option<MemorySnapshot>,
    pub last_received: Option<Instant>,
    pub last_error: Option<String>,
    pub sub_tab: MemorySubTab,
    pub show_detailed: bool,
    pub fixture_mode: bool,
    // Task Manager-style Processes view state (preserved across live refreshes)
    pub group_mode: bool,
    pub compact_rows: bool,
    process_filter: ProcessFilter,
    pub search: String,
    sort_col: SortCol,
    sort_desc: bool,
    pub page_idx: usize,
    pub expanded_groups: HashSet<String>,
    pub expanded_pids: HashSet<u32>,
    pub selected_pid: Option<u32>,
    pub selected_spike_id: Option<String>,
    pub show_browser_panel: bool,
    pub revealed_paths: HashMap<u32, String>,
    // Review / Safe Close state (explicit opt-in only, never pre-selected)
    pub selected_close_pids: HashSet<u32>,
    close_job: Option<CloseJob>,
    pub last_close_report: Option<CloseVerificationReport>,
    // Separate explicitly confirmed Force-End modal state
    pub pending_force_end: Option<ForceEndTarget>,
    pub force_end_acknowledged: bool,
    force_end_job: Option<ForceEndJob>,
    pub last_force_end_report: Option<ForceEndReport>,
    // Findings undo feedback
    pub can_undo_finding: bool,
    pub status_banner: String,
}

impl MemoryViewState {
    pub fn new() -> Self {
        let settings = memory::load_settings();
        Self {
            sampler: None,
            settings,
            snapshot: None,
            last_received: None,
            last_error: None,
            sub_tab: MemorySubTab::Overview,
            show_detailed: true,
            fixture_mode: false,
            group_mode: true,
            compact_rows: true,
            process_filter: ProcessFilter::All,
            search: String::new(),
            sort_col: SortCol::PrivateWs,
            sort_desc: true,
            page_idx: 0,
            expanded_groups: HashSet::new(),
            expanded_pids: HashSet::new(),
            selected_pid: None,
            selected_spike_id: None,
            show_browser_panel: false,
            revealed_paths: HashMap::new(),
            selected_close_pids: HashSet::new(),
            close_job: None,
            last_close_report: None,
            pending_force_end: None,
            force_end_acknowledged: false,
            force_end_job: None,
            last_force_end_report: None,
            can_undo_finding: false,
            status_banner: String::new(),
        }
    }

    pub fn is_terminal_or_populated(&self) -> bool {
        self.snapshot.is_some() || self.last_error.is_some()
    }

    /// Populate a realistic, deterministic local telemetry snapshot strictly for `--ui-test-fixture`
    /// layout verification across resolutions and DPI scaling.
    pub fn load_deterministic_fixture(&mut self) {
        self.fixture_mode = true;
        let gib = 1024u64 * 1024 * 1024;
        let mib = 1024u64 * 1024;
        let usable = 16 * gib - 256 * mib;
        let in_use = 9 * gib + 412 * mib;
        let available = usable - in_use;
        let standby = 4 * gib + 128 * mib;
        let free = available.saturating_sub(standby);

        let breakdown = SystemMemoryBreakdown {
            timestamp_unix_ms: 1_765_000_000_000,
            monotonic_ms: 120_000,
            installed_physical_bytes: Some(16 * gib),
            usable_physical_bytes: usable,
            hardware_reserved_bytes: Some(256 * mib),
            available_bytes: available,
            in_use_bytes: in_use,
            in_use_pct: (in_use as f64 / usable as f64) * 100.0,
            available_pct: (available as f64 / usable as f64) * 100.0,
            standby_bytes: Some(standby),
            free_and_zeroed_bytes: Some(free),
            modified_bytes: Some(218 * mib),
            resident_paged_pool_bytes: Some(462 * mib),
            total_paged_pool_bytes: Some(714 * mib),
            nonpaged_pool_bytes: Some(388 * mib),
            system_cache_bytes: Some(1_120 * mib),
            commit_current_bytes: Some(12 * gib + 310 * mib),
            commit_limit_bytes: Some(20 * gib),
            commit_peak_bytes: Some(13 * gib + 80 * mib),
            commit_pct: Some(61.5),
            compressed_memory_bytes: Some(540 * mib),
            pages_per_sec: Some(14.2),
            page_reads_per_sec: Some(4.1),
            page_writes_per_sec: Some(1.6),
            measured_process_private_ws_bytes: 6 * gib + 240 * mib,
            private_ws_contains_estimates: false,
            unattributed_residual_bytes: in_use
                .saturating_sub(6 * gib + 240 * mib + 462 * mib + 388 * mib + 540 * mib),
            accessible_process_count: 142,
            inaccessible_process_count: 19,
            skipped_process_count: 2,
            pressure: PressureLevel::Elevated,
            trend: TrendDirection::Stable,
            discontinuity_detected: false,
            counter_reset_detected: false,
            notes: vec![
                "Deterministic layout verification fixture active (--ui-test-fixture).".into(),
            ],
        };

        let make_row = |pid: u32,
                        ppid: u32,
                        name: &str,
                        pub_name: Option<&str>,
                        pws_mib: u64,
                        tws_mib: u64,
                        commit_mib: u64,
                        cpu: f64,
                        io_kib: f64,
                        gpu: Option<f64>,
                        delta_mib: i64,
                        visible: bool,
                        title: Option<&str>,
                        kids: Vec<u32>,
                        br: Option<BrowserProcessAttribution>,
                        rec: ProcessRecommendation| FlatProcessRow {
            pid,
            identity: Some(ProcessIdentity {
                pid,
                create_time_100ns: 133_000_000_000 + pid as u64,
            }),
            parent_pid: ppid,
            parent_status: if ppid == 0 {
                ParentLinkStatus::Root
            } else {
                ParentLinkStatus::Verified(ProcessIdentity {
                    pid: ppid,
                    create_time_100ns: 133_000_000_000 + ppid as u64,
                })
            },
            name: name.into(),
            session_id: Some(1),
            access_denied: false,
            is_elevated: Some(false),
            is_protected: false,
            is_service: false,
            image_path: Some(format!("C:\\Program Files\\{}\\{}", name, name)),
            has_visible_window: visible,
            window_title: title.map(String::from),
            private_ws_bytes: Some(pws_mib * mib),
            private_ws_is_estimate: false,
            total_ws_bytes: Some(tws_mib * mib),
            private_commit_bytes: Some(commit_mib * mib),
            cpu_pct: Some(cpu),
            age_secs: Some(3600 + pid as u64 * 12),
            private_ws_delta_bytes: Some(delta_mib * mib as i64),
            child_pids: kids,
            tree_depth: if ppid == 1200 { 0 } else { 1 },
            publisher: pub_name.map(String::from),
            publisher_verified: pub_name.is_some(),
            io_read_bytes_per_sec: Some(io_kib * 512.0),
            io_write_bytes_per_sec: Some(io_kib * 512.0),
            io_bytes_per_sec: Some(io_kib * 1024.0),
            gpu_pct: gpu,
            gpu_dedicated_bytes: gpu.map(|_| 180 * mib),
            sustained_cpu_pct: Some((cpu * 0.85).max(0.0)),
            sustained_private_ws_bytes: Some(pws_mib * mib),
            sustained_high_secs: if pws_mib >= 512 { 120 } else { 0 },
            peak_cpu_pct: Some(cpu * 1.4),
            peak_private_ws_bytes: Some((pws_mib + 32) * mib),
            is_current_user: Some(true),
            owner_id: Some("S-1-5-21-1000".into()),
            is_rustyscan_worker: name.eq_ignore_ascii_case("RustyScan.exe"),
            is_short_lived_build_tool: false,
            browser_attribution: br,
            recommendation: Some(rec),
        };

        let processes = vec![
            make_row(
                4100,
                1200,
                "brave.exe",
                Some("Brave Software, Inc."),
                1480,
                1820,
                1940,
                3.4,
                420.0,
                None,
                18,
                true,
                Some("Documentation - Brave"),
                vec![4101, 4102],
                Some(BrowserProcessAttribution {
                    browser_family: "Brave".into(),
                    role: BrowserProcessRole::MainBrowser,
                    utility_sub_service: None,
                    profile_dir: Some("Profile 1".into()),
                    profile_display_name: Some("Work".into()),
                    profile_scope: ProfileAttributionScope::VerifiedSingleProfile,
                    extension_name: None,
                    tab_titles: vec![],
                    verified_tab_ids: vec![],
                    is_shared_or_unknown: false,
                    evidence_note: "Main browser process (launch profile verified).".into(),
                }),
                ProcessRecommendation {
                    verdict: RecommendationVerdict::Keep,
                    risk_level: WorkLossRisk::Medium,
                    summary: "Keep — active visible browser window.".into(),
                    factors: vec!["High RAM alone is not a problem while actively used.".into()],
                    suggested_action: SuggestedAction::None,
                },
            ),
            make_row(
                4101,
                4100,
                "brave.exe",
                Some("Brave Software, Inc."),
                640,
                790,
                810,
                1.1,
                80.0,
                Some(12.4),
                6,
                false,
                None,
                vec![],
                Some(BrowserProcessAttribution {
                    browser_family: "Brave".into(),
                    role: BrowserProcessRole::Gpu,
                    utility_sub_service: None,
                    profile_dir: None,
                    profile_display_name: None,
                    profile_scope: ProfileAttributionScope::SharedAcrossProfiles,
                    extension_name: None,
                    tab_titles: vec![],
                    verified_tab_ids: vec![],
                    is_shared_or_unknown: true,
                    evidence_note: "Shared GPU process across all open Brave profiles/tabs.".into(),
                }),
                ProcessRecommendation {
                    verdict: RecommendationVerdict::Keep,
                    risk_level: WorkLossRisk::High,
                    summary: "Keep — shared Brave GPU process (inspect via Shift+Esc).".into(),
                    factors: vec!["Shared across profiles; never blindly killed.".into()],
                    suggested_action: SuggestedAction::BrowserTaskManager,
                },
            ),
            make_row(
                4102,
                4100,
                "brave.exe",
                Some("Brave Software, Inc."),
                420,
                510,
                560,
                0.5,
                24.0,
                None,
                -4,
                false,
                None,
                vec![],
                Some(BrowserProcessAttribution {
                    browser_family: "Brave".into(),
                    role: BrowserProcessRole::Renderer,
                    utility_sub_service: None,
                    profile_dir: None,
                    profile_display_name: None,
                    profile_scope: ProfileAttributionScope::Unknown,
                    extension_name: None,
                    tab_titles: vec![],
                    verified_tab_ids: vec![],
                    is_shared_or_unknown: true,
                    evidence_note:
                        "Renderer process (use Shift+Esc in Brave for exact tab mapping).".into(),
                }),
                ProcessRecommendation {
                    verdict: RecommendationVerdict::Review,
                    risk_level: WorkLossRisk::Medium,
                    summary: "Review inside Brave Task Manager (Shift+Esc).".into(),
                    factors: vec!["Multi-profile renderer without tab bridge mapping.".into()],
                    suggested_action: SuggestedAction::BrowserTaskManager,
                },
            ),
            make_row(
                5200,
                1200,
                "editor.exe",
                Some("Example Code Tools"),
                1120,
                1340,
                1500,
                1.8,
                210.0,
                None,
                12,
                true,
                Some("Workspace - Editor"),
                vec![],
                None,
                ProcessRecommendation {
                    verdict: RecommendationVerdict::Keep,
                    risk_level: WorkLossRisk::Medium,
                    summary: "Keep — active editor window.".into(),
                    factors: vec!["Visible user window with active I/O.".into()],
                    suggested_action: SuggestedAction::None,
                },
            ),
            make_row(
                6300,
                1200,
                "orphan_helper.exe",
                None,
                285,
                340,
                360,
                0.0,
                0.0,
                None,
                0,
                false,
                None,
                vec![],
                None,
                ProcessRecommendation {
                    verdict: RecommendationVerdict::ConsiderClosing,
                    risk_level: WorkLossRisk::Low,
                    summary:
                        "Consider closing — background helper stayed idle after parent exited."
                            .into(),
                    factors: vec![
                        "Parent exited; retaining 285 MiB with 0% CPU and no visible window."
                            .into(),
                    ],
                    suggested_action: SuggestedAction::ForceEndWithApproval,
                },
            ),
        ];

        let groups = RustyScan::memory_core::tree::aggregate_app_groups(&processes);
        let history: Vec<HistoryPoint> = (0..24)
            .map(|i| {
                let wave = (i as u64 % 5) * 90 * mib;
                let iu = 8 * gib + 800 * mib + wave;
                HistoryPoint {
                    monotonic_ms: i as u64 * 5_000,
                    timestamp_unix_ms: 1_765_000_000_000 + i as u64 * 5_000,
                    in_use_bytes: iu,
                    available_bytes: usable.saturating_sub(iu),
                    usable_bytes: usable,
                    commit_current_bytes: Some(12 * gib + wave),
                    commit_limit_bytes: Some(20 * gib),
                    pages_per_sec: Some(14.2),
                    discontinuity: false,
                }
            })
            .collect();

        let spike_history = SpikeHistorySnapshot {
            ring_capacity: 360,
            ring_entries: 24,
            recent_samples: vec![],
            spikes: vec![SpikeEvent {
                spike_id: "spk-fixture-1".into(),
                kind: SpikeKind::CpuSpike,
                started_unix_ms: 1_765_000_080_000,
                peak_unix_ms: 1_765_000_085_000,
                ended_unix_ms: 1_765_000_090_000,
                peak_system_in_use_pct: 64.2,
                peak_total_cpu_pct: 78.5,
                peak_io_bytes_per_sec: (42 * mib) as f64,
                peak_gpu_pct: Some(12.4),
                contributors: vec![
                    SpikeContributor {
                        pid: 9012,
                        create_time_100ns: Some(133_000_009_012),
                        name: "rustc.exe".into(),
                        app_group: "rustc.exe".into(),
                        browser_role: None,
                        profile_name: None,
                        private_ws_bytes: 820 * mib,
                        cpu_pct: 62.0,
                        io_bytes_per_sec: (30 * mib) as f64,
                        gpu_pct: None,
                        still_running: false,
                        short_lived: true,
                        is_rustyscan_worker: false,
                    },
                    SpikeContributor {
                        pid: 7700,
                        create_time_100ns: Some(133_000_007_700),
                        name: "RustyScan.exe".into(),
                        app_group: "RustyScan.exe".into(),
                        browser_role: None,
                        profile_name: None,
                        private_ws_bytes: 64 * mib,
                        cpu_pct: 8.2,
                        io_bytes_per_sec: (8 * mib) as f64,
                        gpu_pct: None,
                        still_running: true,
                        short_lived: false,
                        is_rustyscan_worker: true,
                    },
                ],
                cpu_peak: None,
                memory_peak: None,
                io_peak: None,
                gpu_peak: None,
                summary: "CPU Spike (peak CPU 78.5%, RAM 64.2%): rustc.exe [build, exited], RustyScan.exe [RustyScan]".into(),
            }],
            overhead: SamplerOverheadStats {
                last_sample_ms: 14.2,
                avg_sample_ms: 15.8,
                p95_sample_ms: 21.4,
                max_sample_ms: 24.0,
                active_interval_secs: 2,
                active_interval_ms: 2_000,
                paused: false,
                visible_mode: true,
                ring_buffer_entries: 24,
                ring_buffer_capacity: 360,
                estimated_ring_bytes: 28 * 1024,
                self_private_ws_bytes: Some(46 * mib),
                self_cpu_pct: Some(0.6),
                rustyscan_total_private_ws_bytes: 46 * mib,
                hardware_sensors_note: HARDWARE_SENSORS_NOTE.into(),
            },
        };

        let browser_summary = BrowserRuntimeSummary {
            installed_families: vec!["Brave".into(), "Edge".into()],
            installed_only_families: vec!["Edge".into()],
            running_families: vec![RunningBrowserFamilySummary {
                browser_family: "Brave".into(),
                installed_profile_count: 2,
                installed_profile_names: vec!["Personal".into(), "Work".into()],
                running_process_count: 3,
                running_private_ws_bytes: (1480 + 640 + 420) * mib,
                main_count: 1,
                gpu_count: 1,
                utility_count: 0,
                renderer_count: 1,
                extension_count: 0,
                shared_or_unknown_count: 2,
                attributed_profile_names: vec!["Work".into()],
            }],
            tab_integration: TabIntegrationStatus {
                consent_enabled: false,
                bridge_connected: false,
                consumer_connected: false,
                actions_supported: false,
                supported_actions: vec![],
                bridge_epoch: None,
                browser_family: None,
                browser_instance_id: None,
                bridge_age_secs: None,
                verified_tab_count: 0,
                total_tab_count: 0,
                tabs: vec![],
                capabilities: TabIntegrationCapabilities {
                    consent_required: true,
                    local_companion_protocol_supported: true,
                    consumer_connected: false,
                    actions_supported: false,
                    supported_actions: vec![],
                    brave_stable_process_api_supported: false,
                    remote_debugging_used: false,
                    urls_or_secrets_collected: false,
                    limitation_note: "Stable Brave does not expose chrome.processes; remote debugging is never used.".into(),
                    fallback_guidance: "Press Shift+Esc inside Brave for built-in per-tab Task Manager.".into(),
                },
                status_note: "Opt-in local tab bridge disabled.".into(),
            },
        };

        self.expanded_groups.insert("brave.exe".into());
        self.selected_pid = Some(4100);
        self.snapshot = Some(MemorySnapshot {
            breakdown,
            processes,
            groups,
            findings: vec![],
            history,
            spike_history: Some(spike_history),
            browser_summary: Some(browser_summary),
        });
        self.last_received = Some(Instant::now());
        self.last_error = None;
    }

    pub fn ensure_started(&mut self) {
        if self.fixture_mode {
            return;
        }
        if self.sampler.is_none() {
            self.sampler = Some(MemorySampler::start(self.settings.clone()));
        }
    }

    pub fn set_visible(&mut self, visible: bool) {
        if self.fixture_mode {
            return;
        }
        if visible {
            self.ensure_started();
        }
        if let Some(ref s) = self.sampler {
            s.set_visible(visible);
        }
    }

    pub fn poll_updates(&mut self) -> bool {
        let mut changed = false;
        if let Some(ref sampler) = self.sampler {
            while let Ok(upd) = sampler.rx.try_recv() {
                match upd {
                    SamplerUpdate::Snapshot(snap) => {
                        self.snapshot = Some(snap);
                        self.last_received = Some(Instant::now());
                        self.last_error = None;
                        changed = true;
                    }
                    SamplerUpdate::Error(err) => {
                        self.last_error = Some(err);
                        changed = true;
                    }
                }
            }
        }
        if self.close_job.as_ref().is_some_and(|j| j.is_finished()) {
            if let Some(job) = self.close_job.take() {
                if let Ok(rep) = job.join() {
                    self.status_banner = rep.summary.clone();
                    self.last_close_report = Some(rep);
                    self.selected_close_pids.clear();
                    if let Some(ref s) = self.sampler {
                        s.refresh_now();
                    }
                    changed = true;
                }
            }
        }
        if self.force_end_job.as_ref().is_some_and(|j| j.is_finished()) {
            if let Some(job) = self.force_end_job.take() {
                if let Ok(rep) = job.join() {
                    self.status_banner = rep.summary.clone();
                    self.last_force_end_report = Some(rep);
                    if let Some(ref s) = self.sampler {
                        s.refresh_now();
                    }
                    changed = true;
                }
            }
        }
        changed
    }

    pub fn render(&mut self, u: &mut Ui) {
        self.ensure_started();
        let t = theme::tokens();

        // Top control header: two explicit responsive split_rows so tabs & window selectors NEVER overlap.
        let paused = self.is_paused();
        let fixture_mode = self.fixture_mode;
        let last_age_s = self.last_received.map(|at| at.elapsed().as_secs());
        let header_state = self
            .snapshot
            .as_ref()
            .map(|snap| (snap.breakdown.pressure, snap.breakdown.trend));
        let mut go_review = false;
        let mut do_refresh = false;
        let mut do_toggle_pause = false;
        card(u, |u| {
            split_row(
                u,
                680.0,
                |u| {
                    if let Some((pressure, trend)) = header_state {
                        let (p_fg, p_bg) = match pressure {
                            PressureLevel::Normal => (t.success, t.success_soft),
                            PressureLevel::Elevated => (t.info, t.info_soft),
                            PressureLevel::High => (t.warning, t.warning_soft),
                            PressureLevel::Critical => (t.danger, t.danger_soft),
                        };
                        pill(u, pressure.label(), p_fg, p_bg);
                        pill(u, trend.label(), t.text_secondary, t.bg_elevated);
                        if let Some(age_s) = last_age_s {
                            let stale = age_s > 30 && !paused && !fixture_mode;
                            if stale {
                                pill(
                                    u,
                                    &format!("Stale ({age_s}s ago)"),
                                    t.warning,
                                    t.warning_soft,
                                );
                            } else {
                                u.label(text_mono(
                                    format!("Updated {age_s}s ago"),
                                    11.5,
                                    t.text_muted,
                                ));
                            }
                        }
                    } else {
                        pill(u, "Loading...", t.info, t.info_soft);
                    }
                },
                |u| {
                    if compact_button(u, "Review Memory", BtnKind::Primary) {
                        go_review = true;
                    }
                    if compact_button(u, "Refresh", BtnKind::Secondary) {
                        do_refresh = true;
                    }
                    if compact_button(
                        u,
                        if paused { "Resume" } else { "Pause" },
                        BtnKind::Secondary,
                    ) {
                        do_toggle_pause = true;
                    }
                },
            );
            if go_review {
                self.sub_tab = MemorySubTab::Review;
            }
            if do_refresh {
                if let Some(ref s) = self.sampler {
                    s.refresh_now();
                }
            }
            if do_toggle_pause {
                if let Some(ref s) = self.sampler {
                    s.set_paused(!paused);
                }
            }

            u.add_space(6.0);
            u.separator();
            u.add_space(6.0);

            let finding_count = self
                .snapshot
                .as_ref()
                .map(|s| s.findings.len())
                .unwrap_or(0);
            let tabs = [
                (MemorySubTab::Overview, "Overview".to_string()),
                (MemorySubTab::Processes, "Processes".to_string()),
                (
                    MemorySubTab::Findings,
                    if finding_count > 0 {
                        format!("Findings ({finding_count})")
                    } else {
                        "Findings".to_string()
                    },
                ),
                (MemorySubTab::Review, "Review".to_string()),
                (MemorySubTab::AlertsExport, "Alerts & Export".to_string()),
            ];

            // Breakpoint 840px ensures 5 tabs + 4 window chips never collide at 1180x780 or 125/150% DPI.
            split_row(
                u,
                840.0,
                |u| {
                    for (tab, label) in &tabs {
                        let active = self.sub_tab == *tab;
                        if subtab_button(u, label, active) {
                            self.sub_tab = *tab;
                        }
                    }
                },
                |u| {
                    // Keep visual order strictly monotonic left-to-right ("Window: 2m 5m 15m 30m")
                    // both when right-aligned on wide viewports and when stacked on narrow viewports.
                    let is_rtl = u.layout().main_dir() == e::Direction::RightToLeft;
                    let windows: Vec<(&str, u64)> = RustyScan::layout_audit::MEMORY_TIME_WINDOWS
                        .iter()
                        .map(|&(id, lbl)| {
                            let secs = match id {
                                "2m" => 120,
                                "5m" => 300,
                                "15m" => 900,
                                _ => 1800,
                            };
                            (lbl, secs)
                        })
                        .collect();
                    if is_rtl {
                        for &(lbl, secs) in windows.iter().rev() {
                            let sel = self.settings.history_window_secs == secs;
                            if u.selectable_label(
                                sel,
                                text_semi(lbl, 11.5, if sel { t.accent } else { t.text_muted }),
                            )
                            .clicked()
                            {
                                self.settings.history_window_secs = secs;
                                memory::save_settings(&self.settings);
                                if let Some(ref s) = self.sampler {
                                    s.update_settings(self.settings.clone());
                                }
                            }
                        }
                        u.label(text_reg("Window:", 11.5, t.text_muted));
                    } else {
                        u.label(text_reg("Window:", 11.5, t.text_muted));
                        for &(lbl, secs) in windows.iter() {
                            let sel = self.settings.history_window_secs == secs;
                            if u.selectable_label(
                                sel,
                                text_semi(lbl, 11.5, if sel { t.accent } else { t.text_muted }),
                            )
                            .clicked()
                            {
                                self.settings.history_window_secs = secs;
                                memory::save_settings(&self.settings);
                                if let Some(ref s) = self.sampler {
                                    s.update_settings(self.settings.clone());
                                }
                            }
                        }
                    }
                },
            );
        });

        if !self.status_banner.is_empty() {
            let banner = self.status_banner.clone();
            let mut clear = false;
            card(u, |u| {
                split_row(
                    u,
                    500.0,
                    |u| {
                        pill(u, "Status", t.info, t.info_soft);
                        u.label(text_reg(&banner, 12.5, t.text_primary));
                    },
                    |u| {
                        if compact_button(u, "Clear", BtnKind::Secondary) {
                            clear = true;
                        }
                    },
                );
            });
            if clear {
                self.status_banner.clear();
            }
        }

        if let Some(ref err) = self.last_error {
            card(u, |u| {
                u.horizontal_wrapped(|u| {
                    pill(u, "Collection Error", t.danger, t.danger_soft);
                    u.label(text_reg(err, 12.5, t.danger));
                });
            });
        }

        let Some(snap) = self.snapshot.clone() else {
            card(u, |u| {
                u.horizontal(|u| {
                    u.spinner();
                    u.label(text_semi(
                        "Collecting Windows memory telemetry...",
                        14.5,
                        t.text_primary,
                    ));
                });
                u.add_space(4.0);
                u.label(text_reg(
                    "Reading physical RAM, performance counters, and process memory locally. No external tools or admin rights required.",
                    12.5,
                    t.text_secondary,
                ));
            });
            return;
        };

        match self.sub_tab {
            MemorySubTab::Overview => self.render_overview(u, &snap),
            MemorySubTab::Processes => self.render_processes(u, &snap),
            MemorySubTab::Findings => self.render_findings(u, &snap),
            MemorySubTab::Review => self.render_review(u, &snap),
            MemorySubTab::AlertsExport => self.render_alerts_export(u, &snap),
        }
    }

    fn is_paused(&self) -> bool {
        self.sampler.as_ref().is_some_and(|s| s.is_paused())
    }

    fn render_overview(&mut self, u: &mut Ui, snap: &MemorySnapshot) {
        let t = theme::tokens();
        let b = &snap.breakdown;

        card(u, |u| {
            split_row(
                u,
                640.0,
                |u| {
                    u.label(text_bold("Physical RAM", 15.5, t.text_primary));
                },
                |u| {
                    u.label(text_mono(
                        format!(
                            "{} In Use ({:.1}%)  |  {} Available ({:.1}%)  |  {} Usable",
                            format_bytes_human(b.in_use_bytes),
                            b.in_use_pct,
                            format_bytes_human(b.available_bytes),
                            b.available_pct,
                            format_bytes_human(b.usable_physical_bytes),
                        ),
                        12.0,
                        t.text_secondary,
                    ));
                },
            );
            u.add_space(6.0);
            draw_physical_memory_bar(u, b);
            u.add_space(6.0);

            u.horizontal_wrapped(|u| {
                legend_chip(
                    u,
                    t.accent,
                    &format!("In Use: {}", format_bytes_human(b.in_use_bytes)),
                );
                if let Some(sb) = b.standby_bytes {
                    legend_chip(
                        u,
                        t.info,
                        &format!("Standby (inside Available): {}", format_bytes_human(sb)),
                    );
                }
                if let Some(fz) = b.free_and_zeroed_bytes {
                    legend_chip(
                        u,
                        t.success,
                        &format!(
                            "Free & Zeroed (inside Available): {}",
                            format_bytes_human(fz)
                        ),
                    );
                }
                if let Some(hw) = b.hardware_reserved_bytes {
                    if hw > 0 {
                        legend_chip(
                            u,
                            t.text_muted,
                            &format!("Hardware Reserved: {}", format_bytes_human(hw)),
                        );
                    }
                }
            });

            if !b.notes.is_empty() {
                u.add_space(4.0);
                for note in &b.notes {
                    u.label(text_reg(format!("Note: {note}"), 11.5, t.text_muted));
                }
            }
        });

        card(u, |u| {
            split_row(
                u,
                480.0,
                |u| {
                    u.label(text_semi("Memory History", 14.5, t.text_primary));
                },
                |u| {
                    u.label(text_mono(
                        format!("{} samples", snap.history.len()),
                        11.5,
                        t.text_muted,
                    ));
                },
            );
            u.add_space(6.0);
            draw_history_chart(u, &snap.history);
        });

        card(u, |u| {
            split_row(
                u,
                560.0,
                |u| {
                    u.label(text_semi(
                        "Largest Contributors (Private Working Set)",
                        14.5,
                        t.text_primary,
                    ));
                },
                |u| {
                    if compact_button(u, "Inspect All Processes", BtnKind::Secondary) {
                        self.sub_tab = MemorySubTab::Processes;
                    }
                },
            );
            u.label(text_reg(
                "Grouped by application (each process counted once; shared pages are never summed across processes).",
                12.0,
                t.text_muted,
            ));
            u.add_space(6.0);
            if snap.groups.is_empty() {
                u.label(text_reg(
                    "No accessible process memory readings yet.",
                    12.5,
                    t.text_muted,
                ));
            } else {
                for g in snap.groups.iter().take(6) {
                    split_row(
                        u,
                        680.0,
                        |u| {
                            u.label(text_semi(&g.display_name, 13.0, t.text_primary));
                            pill(
                                u,
                                &format!("{} proc", g.process_count),
                                t.text_secondary,
                                t.bg_elevated,
                            );
                            if g.has_estimates {
                                pill(u, "~est", t.warning, t.warning_soft);
                            }
                        },
                        |u| {
                            u.label(text_mono(
                                format!(
                                    "Priv {}  |  Commit {}  |  Delta {}",
                                    format_bytes_human(g.sum_private_ws_bytes),
                                    format_bytes_human(g.sum_private_commit_bytes),
                                    format_signed_bytes_human(g.net_private_ws_delta_bytes),
                                ),
                                12.0,
                                t.text_primary,
                            ));
                        },
                    );
                    u.separator();
                }
            }
        });

        card(u, |u| {
            let show = self.show_detailed;
            let mut toggle = false;
            split_row(
                u,
                500.0,
                |u| {
                    u.label(text_semi(
                        "Detailed Memory Accounting",
                        14.5,
                        t.text_primary,
                    ));
                },
                |u| {
                    if compact_button(
                        u,
                        if show { "Hide Details" } else { "Show Details" },
                        BtnKind::Secondary,
                    ) {
                        toggle = true;
                    }
                },
            );
            if toggle {
                self.show_detailed = !self.show_detailed;
            }
            if self.show_detailed {
                u.add_space(6.0);
                let opt_b =
                    |v: Option<u64>| v.map(format_bytes_human).unwrap_or_else(|| "N/A".into());
                let opt_f = |v: Option<f64>| {
                    v.map(|x| format!("{x:.1}/s"))
                        .unwrap_or_else(|| "N/A".into())
                };

                let rows = [
                    ("Installed Physical RAM", opt_b(b.installed_physical_bytes), "GetPhysicallyInstalledSystemMemory (firmware/SMBIOS)"),
                    ("Usable Physical RAM", format_bytes_human(b.usable_physical_bytes), "GlobalMemoryStatusEx.ullTotalPhys (OS-addressable RAM)"),
                    ("Hardware Reserved", opt_b(b.hardware_reserved_bytes), "Installed minus Usable (BIOS/iGPU/MMIO reserved)"),
                    ("Physical In Use", format!("{} ({:.1}%)", format_bytes_human(b.in_use_bytes), b.in_use_pct), "Computed as Usable minus Available"),
                    ("Available Physical RAM", format!("{} ({:.1}%)", format_bytes_human(b.available_bytes), b.available_pct), "GlobalMemoryStatusEx.ullAvailPhys (Standby + Free/Zeroed live inside this)"),
                    ("Standby Cache (inside Available)", opt_b(b.standby_bytes), "PDH Standby Cache Normal + Core + Reserve Bytes"),
                    ("Free & Zeroed (inside Available)", opt_b(b.free_and_zeroed_bytes), "PDH Free & Zero Page List Bytes"),
                    ("Modified Page List", opt_b(b.modified_bytes), "PDH Modified Page List Bytes (dirty pages awaiting write-out)"),
                    ("Resident Paged Pool", opt_b(b.resident_paged_pool_bytes), "PDH Pool Paged Resident Bytes (physically in RAM; distinct from Total Paged Pool)"),
                    ("Total Paged Pool (virtual + resident)", opt_b(b.total_paged_pool_bytes), "K32GetPerformanceInfo.KernelPaged * PageSize"),
                    ("Nonpaged Pool (resident)", opt_b(b.nonpaged_pool_bytes), "K32GetPerformanceInfo.KernelNonpaged * PageSize"),
                    ("System File Cache", opt_b(b.system_cache_bytes), "K32GetPerformanceInfo.SystemCache * PageSize (overlaps Standby; not added twice)"),
                    ("Compressed Memory", opt_b(b.compressed_memory_bytes), "Memory Compression store (shown only when accessible)"),
                    ("Commit Current / Limit", format!("{} / {}", opt_b(b.commit_current_bytes), opt_b(b.commit_limit_bytes)), "Commit Limit = Usable RAM + Pagefile (not installed RAM)"),
                    ("Commit Peak", opt_b(b.commit_peak_bytes), "Peak virtual commit charge since boot"),
                    ("Paging (Pages / Reads / Writes)", format!("{} | {} | {}", opt_f(b.pages_per_sec), opt_f(b.page_reads_per_sec), opt_f(b.page_writes_per_sec)), "PDH \\Memory\\Pages/sec, Page Reads/sec, Page Writes/sec"),
                    ("Measured Process Private WS", format!("{}{}", format_bytes_human(b.measured_process_private_ws_bytes), if b.private_ws_contains_estimates { " (~contains estimates)" } else { "" }), "Sum of per-process Private Working Set (shared pages excluded)"),
                    ("Unattributed Physical Residual", format_bytes_human(b.unattributed_residual_bytes), "In Use minus (Measured Private WS + Resident Kernel Pools + Compressed). Includes shared DLLs, GPU/driver allocations, and inaccessible processes."),
                    ("Process Visibility", format!("{} accessible | {} access-denied | {} skipped", b.accessible_process_count, b.inaccessible_process_count, b.skipped_process_count), "Non-elevated sessions cannot inspect protected/system processes"),
                ];

                e::Grid::new("mem_detail_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing(vec2(12.0, 5.0))
                    .show(u, |u| {
                        u.label(text_semi("Metric", 12.0, t.text_muted));
                        u.label(text_semi("Value", 12.0, t.text_muted));
                        u.label(text_semi("Source / Accounting Note", 12.0, t.text_muted));
                        u.end_row();
                        for (k, v, src) in rows {
                            u.label(text_semi(k, 12.0, t.text_primary));
                            u.label(text_mono(v, 12.0, t.text_primary));
                            u.label(text_reg(src, 11.5, t.text_muted));
                            u.end_row();
                        }
                    });
            }
        });
    }

    fn render_processes(&mut self, u: &mut Ui, snap: &MemorySnapshot) {
        let t = theme::tokens();
        let (cur_sid, cur_elev) = if self.fixture_mode {
            (1, false)
        } else {
            collector::current_session_and_elevation()
        };
        let close_ctx = CloseContext {
            current_pid: std::process::id(),
            current_session_id: cur_sid,
            current_is_elevated: cur_elev,
        };

        // 1. Compact Toolbar: Mode, Filters, Density, Sort, Search & Sampler Overhead
        card(u, |u| {
            let group_mode = self.group_mode;
            let compact = self.compact_rows;
            let cur_filter = self.process_filter;
            let show_browser_panel = self.show_browser_panel;
            let mut next_group_mode = group_mode;
            let mut next_compact = compact;
            let mut next_filter = cur_filter;
            let mut toggle_browser_panel = false;
            let mut reset_page = false;

            split_row(
                u,
                840.0,
                |u| {
                    if subtab_button(u, "App Groups", group_mode) {
                        next_group_mode = true;
                        reset_page = true;
                    }
                    if subtab_button(u, "Process Tree", !group_mode) {
                        next_group_mode = false;
                        reset_page = true;
                    }
                    u.separator();
                    for (flt, lbl) in [
                        (ProcessFilter::All, "All"),
                        (ProcessFilter::Browsers, "Browsers"),
                        (ProcessFilter::Actionable, "Review / Close"),
                        (ProcessFilter::BuildAndRustyScan, "Builds / Workers"),
                    ] {
                        let active = cur_filter == flt;
                        if u.selectable_label(
                            active,
                            text_semi(lbl, 11.5, if active { t.accent } else { t.text_muted }),
                        )
                        .clicked()
                        {
                            next_filter = flt;
                            reset_page = true;
                        }
                    }
                },
                |u| {
                    if compact_button(
                        u,
                        if show_browser_panel {
                            "Hide Browsers"
                        } else {
                            "Browser & Tabs"
                        },
                        BtnKind::Secondary,
                    ) {
                        toggle_browser_panel = true;
                    }
                    if compact_button(
                        u,
                        if compact { "Dense" } else { "Comfy" },
                        BtnKind::Secondary,
                    ) {
                        next_compact = !compact;
                    }
                    if let Some(ref sh) = snap.spike_history {
                        let ov = &sh.overhead;
                        pill(
                            u,
                            &format!(
                                "Sampler {:.1}ms (p95 {:.1}ms) | Ring {}/{}",
                                ov.last_sample_ms,
                                ov.p95_sample_ms,
                                ov.ring_buffer_entries,
                                ov.ring_buffer_capacity
                            ),
                            t.text_secondary,
                            t.bg_elevated,
                        );
                    }
                },
            );
            self.group_mode = next_group_mode;
            self.compact_rows = next_compact;
            self.process_filter = next_filter;
            if toggle_browser_panel {
                self.show_browser_panel = !self.show_browser_panel;
            }
            if reset_page {
                self.page_idx = 0;
            }

            u.add_space(5.0);
            split_row(
                u,
                720.0,
                |u| {
                    if search_input(
                        u,
                        &mut self.search,
                        "Search name, PID, publisher, browser role or profile (Up/Down/Left/Right keys navigate)...",
                    ) {
                        self.page_idx = 0;
                    }
                },
                |u| {
                    u.label(text_mono(
                        format!(
                            "Self: {} | Temp/RPM: N/A (not invented)",
                            snap.spike_history
                                .as_ref()
                                .and_then(|s| s.overhead.self_private_ws_bytes)
                                .map(format_bytes_human)
                                .unwrap_or_else(|| "N/A".into())
                        ),
                        10.5,
                        t.text_muted,
                    ))
                    .on_hover_text(HARDWARE_SENSORS_NOTE);
                },
            );
        });

        // 2. Compact Spike History Strip + Clickable Contributors Drawer
        if let Some(ref sh) = snap.spike_history {
            if !sh.spikes.is_empty() {
                card(u, |u| {
                    let mut clicked_spike: Option<String> = None;
                    let mut clear_spike = false;
                    split_row(
                        u,
                        720.0,
                        |u| {
                            u.label(text_semi(
                                format!("Recent Spikes ({})", sh.spikes.len()),
                                12.5,
                                t.text_primary,
                            ));
                            u.horizontal_wrapped(|u| {
                                for sp in sh.spikes.iter().rev().take(6) {
                                    let active = self.selected_spike_id.as_deref()
                                        == Some(sp.spike_id.as_str());
                                    let lbl = format!(
                                        "{} {:.0}% CPU / {:.0}% RAM",
                                        sp.kind.label(),
                                        sp.peak_total_cpu_pct,
                                        sp.peak_system_in_use_pct
                                    );
                                    if u.selectable_label(
                                        active,
                                        text_mono(
                                            lbl,
                                            11.0,
                                            if active { t.accent } else { t.warning },
                                        ),
                                    )
                                    .on_hover_text(&sp.summary)
                                    .clicked()
                                    {
                                        clicked_spike = Some(sp.spike_id.clone());
                                    }
                                }
                            });
                        },
                        |u| {
                            if self.selected_spike_id.is_some()
                                && compact_button(u, "Close Spike", BtnKind::Secondary)
                            {
                                clear_spike = true;
                            }
                        },
                    );
                    if let Some(id) = clicked_spike {
                        self.selected_spike_id = if self.selected_spike_id.as_deref() == Some(&id) {
                            None
                        } else {
                            Some(id)
                        };
                    }
                    if clear_spike {
                        self.selected_spike_id = None;
                    }
                    if let Some(ref sid) = self.selected_spike_id {
                        if let Some(sp) = sh.spikes.iter().find(|s| &s.spike_id == sid) {
                            u.add_space(4.0);
                            u.separator();
                            u.label(text_reg(&sp.summary, 11.5, t.text_secondary));
                            e::Grid::new("spike_contrib_grid")
                                .num_columns(6)
                                .striped(true)
                                .spacing(vec2(10.0, 3.0))
                                .show(u, |u| {
                                    u.label(text_semi("Contributor", 11.0, t.text_muted));
                                    u.label(text_semi("PID", 11.0, t.text_muted));
                                    u.label(text_semi("CPU", 11.0, t.text_muted));
                                    u.label(text_semi("Priv WS", 11.0, t.text_muted));
                                    u.label(text_semi("I/O", 11.0, t.text_muted));
                                    u.label(text_semi("Status", 11.0, t.text_muted));
                                    u.end_row();
                                    for c in &sp.contributors {
                                        let mut tags = Vec::new();
                                        if let Some(ref br) = c.browser_role {
                                            tags.push(br.as_str());
                                        }
                                        if c.short_lived {
                                            tags.push("build");
                                        }
                                        if c.is_rustyscan_worker {
                                            tags.push("RustyScan");
                                        }
                                        let name_lbl = if tags.is_empty() {
                                            c.name.clone()
                                        } else {
                                            format!("{} [{}]", c.name, tags.join(", "))
                                        };
                                        u.label(text_semi(name_lbl, 11.5, t.text_primary));
                                        u.label(text_mono(
                                            format!("{}", c.pid),
                                            11.0,
                                            t.text_muted,
                                        ));
                                        u.label(text_mono(
                                            format!("{:.1}%", c.cpu_pct),
                                            11.0,
                                            t.text_primary,
                                        ));
                                        u.label(text_mono(
                                            format_bytes_human(c.private_ws_bytes),
                                            11.0,
                                            t.text_primary,
                                        ));
                                        u.label(text_mono(
                                            format_rate(Some(c.io_bytes_per_sec)),
                                            11.0,
                                            t.text_secondary,
                                        ));
                                        if c.still_running {
                                            pill(u, "Running", t.success, t.success_soft);
                                        } else {
                                            pill(u, "Exited", t.info, t.info_soft);
                                        }
                                        u.end_row();
                                    }
                                });
                        }
                    }
                });
            }
        }

        // 3. Optional Browser Installed-vs-Running & Consent-Based Tab Integration Drawer
        if self.show_browser_panel {
            if let Some(ref bsum) = snap.browser_summary {
                let mut consent_changed = false;
                card(u, |u| {
                    u.label(text_semi(
                        "Browser Attribution & Opt-In Local Tab Bridge",
                        13.0,
                        t.text_primary,
                    ));
                    u.horizontal_wrapped(|u| {
                        let inst = if bsum.installed_families.is_empty() {
                            "None detected".into()
                        } else {
                            bsum.installed_families.join(", ")
                        };
                        pill(u, &format!("Installed: {inst}"), t.info, t.info_soft);
                        if !bsum.installed_only_families.is_empty() {
                            pill(
                                u,
                                &format!(
                                    "Not Running: {}",
                                    bsum.installed_only_families.join(", ")
                                ),
                                t.text_secondary,
                                t.bg_elevated,
                            );
                        }
                        pill(u, "Remote Debugging: Never Used", t.success, t.success_soft);
                        pill(
                            u,
                            "URLs / Secrets: Never Collected",
                            t.success,
                            t.success_soft,
                        );
                    });
                    for rf in &bsum.running_families {
                        u.label(text_mono(
                            format!(
                                "{} — {} proc ({}) | Main:{} GPU:{} Util:{} Rend:{} Ext:{} | Shared/Unknown:{} | Installed profiles: {}",
                                rf.browser_family,
                                rf.running_process_count,
                                format_bytes_human(rf.running_private_ws_bytes),
                                rf.main_count,
                                rf.gpu_count,
                                rf.utility_count,
                                rf.renderer_count,
                                rf.extension_count,
                                rf.shared_or_unknown_count,
                                rf.installed_profile_count,
                            ),
                            11.0,
                            t.text_secondary,
                        ));
                    }
                    u.add_space(4.0);
                    if u.checkbox(
                        &mut self.settings.tab_attribution_consent,
                        "Enable optional local companion tab bridge (strictly opt-in; never collects URLs or secrets)",
                    )
                    .changed()
                    {
                        consent_changed = true;
                    }
                    u.label(text_reg(
                        &bsum.tab_integration.status_note,
                        11.5,
                        t.text_secondary,
                    ));
                    u.label(text_reg(
                        &bsum.tab_integration.capabilities.limitation_note,
                        11.0,
                        t.text_muted,
                    ));
                    u.label(text_semi(
                        &bsum.tab_integration.capabilities.fallback_guidance,
                        11.5,
                        t.info,
                    ));
                    if bsum.tab_integration.consent_enabled
                        && bsum.tab_integration.bridge_connected
                        && !bsum.tab_integration.tabs.is_empty()
                    {
                        u.add_space(4.0);
                        for tab in bsum.tab_integration.tabs.iter().take(12) {
                            split_row(
                                u,
                                560.0,
                                |u| {
                                    u.label(text_semi(&tab.title, 11.5, t.text_primary));
                                    if let Some(ref pn) = tab.profile_display_name {
                                        pill(u, pn, t.info, t.info_soft);
                                    }
                                    if let Some(pid) = tab.os_pid {
                                        u.label(text_mono(
                                            format!("PID {pid}"),
                                            10.5,
                                            t.text_muted,
                                        ));
                                    }
                                },
                                |u| {
                                    let action_identity = RustyScan::memory_core::browser_procs::build_tab_action_identity(
                                        &bsum.tab_integration,
                                        tab,
                                    );
                                    let can_discard = tab.verified_mapping
                                        && tab.discardable
                                        && !tab.discarded
                                        && !self.fixture_mode
                                        && bsum.tab_integration.consumer_connected
                                        && bsum.tab_integration.actions_supported
                                        && bsum
                                            .tab_integration
                                            .supported_actions
                                            .iter()
                                            .any(|a| a == "discard")
                                        && action_identity.is_some();
                                    let btn = u.add_enabled(
                                        can_discard,
                                        egui::Button::new("Discard Tab").small(),
                                    );
                                    if !can_discard {
                                        btn.on_disabled_hover_text(
                                            "Requires an active local companion consumer with verified tab identity; use Shift+Esc in your browser.",
                                        );
                                    } else if btn.clicked() {
                                        if let Some(identity) = action_identity {
                                            let dir = RustyScan::data_root::resolve_data_dir()
                                                .unwrap_or_else(|_| {
                                                    std::env::temp_dir().join("RustyScan")
                                                });
                                            match RustyScan::memory_core::browser_procs::execute_verified_tab_action_strict(
                                                &dir,
                                                self.settings.tab_attribution_consent,
                                                &identity,
                                                "discard",
                                                RustyScan::memory_core::browser_procs::TAB_ACTION_DEFAULT_WAIT_MS,
                                            ) {
                                                Ok(res) if res.executed => {
                                                    self.status_banner = format!(
                                                        "Verified discard completed for tab '{}' ({}).",
                                                        tab.tab_id,
                                                        res.state.as_str()
                                                    );
                                                }
                                                Ok(res) => {
                                                    self.status_banner = format!(
                                                        "Tab discard {}: {} ({})",
                                                        res.state.as_str(),
                                                        res.message,
                                                        res.fallback_guidance
                                                    );
                                                }
                                                Err(e) => self.status_banner = e,
                                            }
                                        }
                                    }
                                },
                            );
                        }
                    }
                });
                if consent_changed {
                    memory::save_settings(&self.settings);
                    if let Some(ref s) = self.sampler {
                        s.update_settings(self.settings.clone());
                    }
                }
            }
        }

        let q = self.search.trim().to_ascii_lowercase();
        let by_pid: HashMap<u32, &FlatProcessRow> =
            snap.processes.iter().map(|p| (p.pid, p)).collect();

        let active_filter = self.process_filter;
        let matches_filter = |r: &FlatProcessRow| -> bool {
            let f_ok = match active_filter {
                ProcessFilter::All => true,
                ProcessFilter::Browsers => r.browser_attribution.is_some(),
                ProcessFilter::Actionable => r.recommendation.as_ref().is_some_and(|rec| {
                    matches!(
                        rec.verdict,
                        RecommendationVerdict::Review | RecommendationVerdict::ConsiderClosing
                    )
                }),
                ProcessFilter::BuildAndRustyScan => {
                    r.is_short_lived_build_tool || r.is_rustyscan_worker
                }
            };
            if !f_ok {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            r.name.to_ascii_lowercase().contains(&q)
                || r.pid.to_string().contains(&q)
                || r.publisher
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                || r.window_title
                    .as_deref()
                    .is_some_and(|w| w.to_ascii_lowercase().contains(&q))
                || r.browser_attribution.as_ref().is_some_and(|b| {
                    b.browser_family.to_ascii_lowercase().contains(&q)
                        || b.role.label().to_ascii_lowercase().contains(&q)
                        || b.profile_display_name
                            .as_deref()
                            .is_some_and(|pn| pn.to_ascii_lowercase().contains(&q))
                })
        };

        // 4. Compact Selected Process Inspector + Separate Graceful Close & Force-End Controls
        if let Some(sel_pid) = self.selected_pid {
            if let Some(sel) = by_pid.get(&sel_pid) {
                let mut clear_sel = false;
                let mut reveal_path = false;
                let mut trigger_graceful_close = false;
                let mut open_force_end_modal: Option<ForceEndTarget> = None;

                let close_elig = evaluate_close_eligibility(sel, &close_ctx);
                let force_elig = evaluate_force_end_eligibility(sel, &close_ctx);

                card(u, |u| {
                    split_row(
                        u,
                        680.0,
                        |u| {
                            u.label(text_semi(
                                format!(
                                    "{} (PID {} <- PPID {})",
                                    sel.name, sel.pid, sel.parent_pid
                                ),
                                13.0,
                                t.text_primary,
                            ));
                            if let Some(ref pub_name) = sel.publisher {
                                pill(
                                    u,
                                    &format!(
                                        "{}{pub_name}",
                                        if sel.publisher_verified {
                                            "Verified: "
                                        } else {
                                            ""
                                        }
                                    ),
                                    if sel.publisher_verified {
                                        t.success
                                    } else {
                                        t.text_secondary
                                    },
                                    if sel.publisher_verified {
                                        t.success_soft
                                    } else {
                                        t.bg_elevated
                                    },
                                );
                            }
                            if let Some(ref br) = sel.browser_attribution {
                                pill(
                                    u,
                                    &format!("{} {}", br.browser_family, br.role.label()),
                                    t.info,
                                    t.info_soft,
                                );
                                if let Some(ref pn) = br.profile_display_name {
                                    pill(u, &format!("Profile: {pn}"), t.accent, t.bg_elevated);
                                } else if br.is_shared_or_unknown {
                                    pill(u, "Shared / Unknown", t.warning, t.warning_soft);
                                }
                            }
                            if let Some(ref rec) = sel.recommendation {
                                let (fg, bg) = verdict_colors(rec.verdict, &t);
                                pill(u, rec.verdict.label(), fg, bg);
                            }
                        },
                        |u| {
                            if compact_button(u, "Close", BtnKind::Secondary) {
                                clear_sel = true;
                            }
                            if compact_button(u, "Path", BtnKind::Secondary) {
                                reveal_path = true;
                            }
                            if matches!(close_elig, CloseEligibility::Eligible { .. })
                                && !self.fixture_mode
                                && self.close_job.is_none()
                                && compact_button(u, "Graceful Close (WM_CLOSE)", BtnKind::Primary)
                            {
                                trigger_graceful_close = true;
                            }
                            match &force_elig {
                                ForceEndEligibility::Eligible {
                                    affected_work_warning,
                                } => {
                                    if !self.fixture_mode
                                        && self.force_end_job.is_none()
                                        && compact_button(u, "Force-End...", BtnKind::Danger)
                                    {
                                        if let Some(ref id) = sel.identity {
                                            open_force_end_modal = Some(ForceEndTarget {
                                                pid: id.pid,
                                                create_time_100ns: id.create_time_100ns,
                                                name: sel.name.clone(),
                                                session_id: sel.session_id.unwrap_or(cur_sid),
                                                owner_id: sel.owner_id.clone().unwrap_or_default(),
                                                private_ws_bytes: sel.private_ws_bytes.unwrap_or(0),
                                                affected_work_warning: affected_work_warning
                                                    .clone(),
                                            });
                                        }
                                    }
                                }
                                ForceEndEligibility::Refused { explanation, .. } => {
                                    u.add_enabled(
                                        false,
                                        e::Button::new(text_reg("Force-End", 11.5, t.text_muted)),
                                    )
                                    .on_disabled_hover_text(explanation);
                                }
                            }
                        },
                    );
                    u.add_space(3.0);
                    let fmt_opt =
                        |v: Option<u64>| v.map(format_bytes_human).unwrap_or_else(|| "N/A".into());
                    u.label(text_mono(
                        format!(
                            "Priv {} | Commit {} | CPU {} (Sust {}, Peak {}) | I/O {} | GPU {} | Time {} | Parent: {}",
                            fmt_opt(sel.private_ws_bytes),
                            fmt_opt(sel.private_commit_bytes),
                            sel.cpu_pct.map(|c| format!("{c:.1}%")).unwrap_or_else(|| "N/A".into()),
                            sel.sustained_cpu_pct.map(|c| format!("{c:.1}%")).unwrap_or_else(|| "N/A".into()),
                            sel.peak_cpu_pct.map(|c| format!("{c:.1}%")).unwrap_or_else(|| "N/A".into()),
                            format_rate(sel.io_bytes_per_sec),
                            sel.gpu_pct.map(|g| format!("{g:.1}%")).unwrap_or_else(|| "N/A".into()),
                            sel.age_secs.map(format_age).unwrap_or_else(|| "N/A".into()),
                            sel.parent_status.label(),
                        ),
                        11.0,
                        t.text_secondary,
                    ));
                    if let Some(ref rec) = sel.recommendation {
                        u.label(text_reg(
                            format!(
                                "Recommendation ({}): {}",
                                rec.risk_level.label(),
                                rec.summary
                            ),
                            11.5,
                            t.text_primary,
                        ));
                    }
                    if let Some(ref br) = sel.browser_attribution {
                        u.label(text_reg(
                            format!("Browser evidence: {}", br.evidence_note),
                            11.0,
                            t.text_muted,
                        ));
                    }
                    if let Some(ref title) = sel.window_title {
                        u.label(text_reg(format!("Window: {title}"), 11.5, t.text_secondary));
                    }
                    if let Some(path) = self.revealed_paths.get(&sel.pid) {
                        u.label(text_mono(format!("Image: {path}"), 11.0, t.text_muted));
                    }
                });

                if trigger_graceful_close {
                    if let Some(ref id) = sel.identity {
                        let target = CloseTarget {
                            pid: id.pid,
                            create_time_100ns: id.create_time_100ns,
                            name: sel.name.clone(),
                            session_id: sel.session_id.unwrap_or(cur_sid),
                            window_title: sel.window_title.clone(),
                            private_ws_bytes: sel.private_ws_bytes.unwrap_or(0),
                        };
                        self.close_job = Some(thread::spawn(move || {
                            let mut exec = WinCloseExecutor;
                            execute_review_close(&mut exec, &[target])
                        }));
                    }
                }
                if let Some(ft) = open_force_end_modal {
                    self.pending_force_end = Some(ft);
                    self.force_end_acknowledged = false;
                }
                if reveal_path {
                    let ct = sel.identity.as_ref().map(|i| i.create_time_100ns);
                    let p = if self.fixture_mode {
                        sel.image_path
                            .clone()
                            .unwrap_or_else(|| format!("C:\\Program Files\\{}", sel.name))
                    } else {
                        collector::query_process_image_path(sel.pid, ct)
                            .unwrap_or_else(|| "Unavailable (access denied or exited)".into())
                    };
                    self.revealed_paths.insert(sel.pid, p);
                }
                if clear_sel {
                    self.selected_pid = None;
                }
            }
        }

        // 5. Dense Sortable Task Manager Table (App Groups OR Expandable Process Tree)
        let row_h = if self.compact_rows { 24.0 } else { 30.0 };
        let page_size = if self.compact_rows { 40usize } else { 25usize };
        let mut visible_pid_order: Vec<u32> = Vec::new();

        card(u, |u| {
            // Sortable column header bar
            let headers = [
                (SortCol::Name, "Process / Role / Publisher"),
                (SortCol::Pid, "PID"),
                (SortCol::PrivateWs, "Private WS"),
                (SortCol::PrivateCommit, "Commit"),
                (SortCol::Cpu, "CPU"),
                (SortCol::Io, "I/O"),
                (SortCol::Gpu, "GPU"),
                (SortCol::Age, "Time"),
                (SortCol::Verdict, "Guidance"),
            ];
            let cur_sort = self.sort_col;
            let cur_desc = self.sort_desc;
            let mut next_sort = (cur_sort, cur_desc);
            let mut reset_page = false;

            u.horizontal_wrapped(|u| {
                for (col, lbl) in headers {
                    let active = cur_sort == col;
                    let arrow = if active {
                        if cur_desc {
                            " v"
                        } else {
                            " ^"
                        }
                    } else {
                        ""
                    };
                    if u.selectable_label(
                        active,
                        text_semi(
                            format!("{lbl}{arrow}"),
                            11.0,
                            if active { t.accent } else { t.text_muted },
                        ),
                    )
                    .clicked()
                    {
                        if cur_sort == col {
                            next_sort.1 = !cur_desc;
                        } else {
                            next_sort = (col, true);
                        }
                        reset_page = true;
                    }
                }
            });
            self.sort_col = next_sort.0;
            self.sort_desc = next_sort.1;
            if reset_page {
                self.page_idx = 0;
            }
            u.separator();

            if self.group_mode {
                let mut groups: Vec<&AppGroupRow> = snap
                    .groups
                    .iter()
                    .filter(|g| {
                        g.member_pids
                            .iter()
                            .filter_map(|pid| by_pid.get(pid))
                            .any(|r| matches_filter(r))
                    })
                    .collect();

                groups.sort_by(|a, b| {
                    let ord = match self.sort_col {
                        SortCol::PrivateWs => a.sum_private_ws_bytes.cmp(&b.sum_private_ws_bytes),
                        SortCol::TotalWs => a.max_total_ws_bytes.cmp(&b.max_total_ws_bytes),
                        SortCol::PrivateCommit => {
                            a.sum_private_commit_bytes.cmp(&b.sum_private_commit_bytes)
                        }
                        SortCol::Cpu => a.sum_cpu_pct.total_cmp(&b.sum_cpu_pct),
                        SortCol::Io => a.sum_io_bytes_per_sec.total_cmp(&b.sum_io_bytes_per_sec),
                        SortCol::Gpu => a
                            .sum_gpu_pct
                            .unwrap_or(-1.0)
                            .total_cmp(&b.sum_gpu_pct.unwrap_or(-1.0)),
                        SortCol::Delta => a
                            .net_private_ws_delta_bytes
                            .cmp(&b.net_private_ws_delta_bytes),
                        SortCol::Name => a.group_key.cmp(&b.group_key),
                        SortCol::Pid => a.root_pid.cmp(&b.root_pid),
                        SortCol::Age => a.process_count.cmp(&b.process_count),
                        SortCol::Verdict => verdict_rank(a.recommendation_verdict)
                            .cmp(&verdict_rank(b.recommendation_verdict)),
                    };
                    if self.sort_desc {
                        ord.reverse()
                    } else {
                        ord
                    }
                });

                let pages = (groups.len().max(1) + page_size - 1) / page_size;
                self.page_idx = self.page_idx.min(pages.saturating_sub(1));
                let cur_page = self.page_idx;
                let mut next_page = cur_page;
                split_row(
                    u,
                    480.0,
                    |u| {
                        u.label(text_mono(
                            format!(
                                "{} app groups ({} processes) | Page {} / {}",
                                groups.len(),
                                snap.processes.len(),
                                cur_page + 1,
                                pages
                            ),
                            11.5,
                            t.text_muted,
                        ));
                    },
                    |u| {
                        if cur_page + 1 < pages && compact_button(u, "Next", BtnKind::Secondary) {
                            next_page = cur_page + 1;
                        }
                        if cur_page > 0 && compact_button(u, "Previous", BtnKind::Secondary) {
                            next_page = cur_page - 1;
                        }
                    },
                );
                self.page_idx = next_page;
                u.add_space(4.0);

                for g in groups
                    .into_iter()
                    .skip(self.page_idx * page_size)
                    .take(page_size)
                {
                    if let Some(rp) = g.root_pid {
                        visible_pid_order.push(rp);
                    }
                    let expanded = self.expanded_groups.contains(&g.group_key);
                    let mut toggle_expand = false;
                    let mut select_root = false;
                    u.allocate_ui_with_layout(
                        vec2(u.available_width(), row_h),
                        e::Layout::left_to_right(e::Align::Center),
                        |u| {
                            if chevron_button(
                                u,
                                expanded,
                                if expanded {
                                    "Collapse group"
                                } else {
                                    "Expand group"
                                },
                            ) {
                                toggle_expand = true;
                            }
                            if u.selectable_label(
                                g.root_pid.is_some() && self.selected_pid == g.root_pid,
                                text_semi(&g.display_name, 12.0, t.text_primary),
                            )
                            .clicked()
                            {
                                select_root = true;
                            }
                            pill(
                                u,
                                &format!("{}x", g.process_count),
                                t.text_secondary,
                                t.bg_elevated,
                            );
                            if let Some(ref pub_n) = g.publisher {
                                u.label(text_reg(pub_n, 10.5, t.text_muted));
                            }
                            if let Some(v) = g.recommendation_verdict {
                                let (fg, bg) = verdict_colors(v, &t);
                                pill(u, v.label(), fg, bg);
                            }
                            u.with_layout(e::Layout::right_to_left(e::Align::Center), |u| {
                                let gpu_s = g
                                    .sum_gpu_pct
                                    .map(|x| format!("{x:.1}%"))
                                    .unwrap_or_else(|| "N/A".into());
                                u.label(text_mono(
                                    format!(
                                        "Priv {} | Com {} | CPU {:.1}% | I/O {} | GPU {}",
                                        format_bytes_human(g.sum_private_ws_bytes),
                                        format_bytes_human(g.sum_private_commit_bytes),
                                        g.sum_cpu_pct,
                                        format_rate(Some(g.sum_io_bytes_per_sec)),
                                        gpu_s,
                                    ),
                                    11.0,
                                    t.text_primary,
                                ));
                            });
                        },
                    );
                    if toggle_expand {
                        if expanded {
                            self.expanded_groups.remove(&g.group_key);
                        } else {
                            self.expanded_groups.insert(g.group_key.clone());
                        }
                    }
                    if select_root {
                        self.selected_pid = g.root_pid;
                    }
                    if self.expanded_groups.contains(&g.group_key) {
                        u.indent(format!("grp_{}", g.group_key), |u| {
                            for pid in &g.member_pids {
                                if let Some(row) = by_pid.get(pid) {
                                    if matches_filter(row) {
                                        visible_pid_order.push(row.pid);
                                        self.render_single_process_row(u, row, row_h);
                                    }
                                }
                            }
                        });
                    }
                    u.separator();
                }
            } else {
                let mut rows: Vec<&FlatProcessRow> = snap
                    .processes
                    .iter()
                    .filter(|r| matches_filter(r))
                    .collect();

                rows.sort_by(|a, b| {
                    let ord = match self.sort_col {
                        SortCol::PrivateWs => a
                            .private_ws_bytes
                            .unwrap_or(0)
                            .cmp(&b.private_ws_bytes.unwrap_or(0)),
                        SortCol::TotalWs => a
                            .total_ws_bytes
                            .unwrap_or(0)
                            .cmp(&b.total_ws_bytes.unwrap_or(0)),
                        SortCol::PrivateCommit => a
                            .private_commit_bytes
                            .unwrap_or(0)
                            .cmp(&b.private_commit_bytes.unwrap_or(0)),
                        SortCol::Cpu => a
                            .cpu_pct
                            .unwrap_or(0.0)
                            .total_cmp(&b.cpu_pct.unwrap_or(0.0)),
                        SortCol::Io => a
                            .io_bytes_per_sec
                            .unwrap_or(0.0)
                            .total_cmp(&b.io_bytes_per_sec.unwrap_or(0.0)),
                        SortCol::Gpu => a
                            .gpu_pct
                            .unwrap_or(-1.0)
                            .total_cmp(&b.gpu_pct.unwrap_or(-1.0)),
                        SortCol::Delta => a
                            .private_ws_delta_bytes
                            .unwrap_or(0)
                            .cmp(&b.private_ws_delta_bytes.unwrap_or(0)),
                        SortCol::Name => a
                            .name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                        SortCol::Pid => a.pid.cmp(&b.pid),
                        SortCol::Age => a.age_secs.unwrap_or(0).cmp(&b.age_secs.unwrap_or(0)),
                        SortCol::Verdict => {
                            verdict_rank(a.recommendation.as_ref().map(|x| x.verdict))
                                .cmp(&verdict_rank(b.recommendation.as_ref().map(|x| x.verdict)))
                        }
                    };
                    if self.sort_desc {
                        ord.reverse()
                    } else {
                        ord
                    }
                });

                let pages = (rows.len().max(1) + page_size - 1) / page_size;
                self.page_idx = self.page_idx.min(pages.saturating_sub(1));
                let cur_page = self.page_idx;
                let mut next_page = cur_page;
                split_row(
                    u,
                    480.0,
                    |u| {
                        u.label(text_mono(
                            format!(
                                "{} processes | Page {} / {}",
                                rows.len(),
                                cur_page + 1,
                                pages
                            ),
                            11.5,
                            t.text_muted,
                        ));
                    },
                    |u| {
                        if cur_page + 1 < pages && compact_button(u, "Next", BtnKind::Secondary) {
                            next_page = cur_page + 1;
                        }
                        if cur_page > 0 && compact_button(u, "Previous", BtnKind::Secondary) {
                            next_page = cur_page - 1;
                        }
                    },
                );
                self.page_idx = next_page;
                u.add_space(4.0);

                for r in rows
                    .into_iter()
                    .skip(self.page_idx * page_size)
                    .take(page_size)
                {
                    visible_pid_order.push(r.pid);
                    self.render_single_process_row(u, r, row_h);
                    if !r.child_pids.is_empty() && self.expanded_pids.contains(&r.pid) {
                        u.indent(format!("kids_{}", r.pid), |u| {
                            for cpid in &r.child_pids {
                                if let Some(child) = by_pid.get(cpid) {
                                    visible_pid_order.push(child.pid);
                                    self.render_single_process_row(u, child, row_h);
                                }
                            }
                        });
                    }
                    u.separator();
                }
            }
        });

        // 6. Keyboard navigation (Up/Down selection, Left/Right expand/collapse, Esc close)
        if !visible_pid_order.is_empty() && !u.ctx().wants_keyboard_input() {
            let down = u.input(|i| i.key_pressed(e::Key::ArrowDown));
            let up = u.input(|i| i.key_pressed(e::Key::ArrowUp));
            let right = u.input(|i| i.key_pressed(e::Key::ArrowRight));
            let left = u.input(|i| i.key_pressed(e::Key::ArrowLeft));
            let esc = u.input(|i| i.key_pressed(e::Key::Escape));

            if esc {
                if self.pending_force_end.is_some() {
                    self.pending_force_end = None;
                    self.force_end_acknowledged = false;
                } else {
                    self.selected_pid = None;
                }
            } else if down || up {
                let next_idx = match self
                    .selected_pid
                    .and_then(|sp| visible_pid_order.iter().position(|&p| p == sp))
                {
                    Some(idx) if down => (idx + 1).min(visible_pid_order.len() - 1),
                    Some(idx) if up => idx.saturating_sub(1),
                    _ => 0,
                };
                self.selected_pid = visible_pid_order.get(next_idx).copied();
            } else if let Some(sp) = self.selected_pid {
                if right {
                    self.expanded_pids.insert(sp);
                } else if left {
                    self.expanded_pids.remove(&sp);
                }
            }
        }

        // 7. Separate Explicit Confirmation Modal for Force-End Process
        if let Some(target) = self.pending_force_end.clone() {
            let mut cancel = false;
            let mut confirm_exec = false;
            e::Window::new("Confirm Force-End Process")
                .collapsible(false)
                .resizable(false)
                .anchor(e::Align2::CENTER_CENTER, vec2(0.0, 0.0))
                .max_width(460.0)
                .show(u.ctx(), |u| {
                    u.label(text_bold(
                        format!("Force-End '{}' (PID {})?", target.name, target.pid),
                        14.0,
                        t.danger,
                    ));
                    u.add_space(4.0);
                    u.label(text_reg(&target.affected_work_warning, 12.0, t.text_primary));
                    u.add_space(4.0);
                    u.label(text_mono(
                        format!(
                            "Verified Identity: PID {} | Start {} | Session {} | Private WS {}",
                            target.pid,
                            target.create_time_100ns,
                            target.session_id,
                            format_bytes_human(target.private_ws_bytes),
                        ),
                        11.0,
                        t.text_muted,
                    ));
                    u.add_space(6.0);
                    u.checkbox(
                        &mut self.force_end_acknowledged,
                        "I understand this immediately terminates the process without save prompts.",
                    );
                    u.add_space(8.0);
                    u.horizontal(|u| {
                        if button(u, "Cancel", BtnKind::Secondary) {
                            cancel = true;
                        }
                        if self.force_end_acknowledged
                            && button(u, "Force-End Now", BtnKind::Danger)
                        {
                            confirm_exec = true;
                        } else if !self.force_end_acknowledged {
                            u.add_enabled(
                                false,
                                e::Button::new(text_semi("Force-End Now", 12.0, t.text_muted)),
                            );
                        }
                    });
                });
            if cancel {
                self.pending_force_end = None;
                self.force_end_acknowledged = false;
            } else if confirm_exec {
                self.pending_force_end = None;
                self.force_end_acknowledged = false;
                self.force_end_job = Some(thread::spawn(move || {
                    let mut exec = WinForceEndExecutor;
                    execute_force_end_process(&mut exec, &target)
                }));
            }
        }
    }

    fn render_single_process_row(&mut self, u: &mut Ui, r: &FlatProcessRow, row_h: f32) {
        let t = theme::tokens();
        let exp = self.expanded_pids.contains(&r.pid);
        let is_selected = self.selected_pid == Some(r.pid);
        let mut toggle_exp = false;
        let mut select_row = false;

        u.allocate_ui_with_layout(
            vec2(u.available_width(), row_h),
            e::Layout::left_to_right(e::Align::Center),
            |u| {
                if !r.child_pids.is_empty()
                    && chevron_button(
                        u,
                        exp,
                        if exp {
                            "Collapse children"
                        } else {
                            "Expand children"
                        },
                    )
                {
                    toggle_exp = true;
                }
                if u.selectable_label(
                    is_selected,
                    text_semi(
                        &r.name,
                        12.0,
                        if is_selected {
                            t.accent
                        } else {
                            t.text_primary
                        },
                    ),
                )
                .clicked()
                {
                    select_row = true;
                }
                u.label(text_mono(format!("#{}", r.pid), 10.5, t.text_muted));
                if let Some(ref br) = r.browser_attribution {
                    let badge = if let Some(ref pn) = br.profile_display_name {
                        format!("{} ({pn})", br.role.label())
                    } else if br.is_shared_or_unknown {
                        format!("{} · Shared", br.role.label())
                    } else {
                        br.role.label().to_string()
                    };
                    pill(u, &badge, t.info, t.info_soft);
                }
                if r.is_rustyscan_worker {
                    pill(u, "RustyScan", t.accent, t.bg_elevated);
                } else if r.is_short_lived_build_tool {
                    pill(u, "Build", t.info, t.info_soft);
                }
                if r.access_denied {
                    pill(u, "Denied", t.warning, t.warning_soft);
                }
                if let Some(ref rec) = r.recommendation {
                    let (fg, bg) = verdict_colors(rec.verdict, &t);
                    pill(u, rec.verdict.label(), fg, bg);
                }

                u.with_layout(e::Layout::right_to_left(e::Align::Center), |u| {
                    let pws = r
                        .private_ws_bytes
                        .map(format_bytes_human)
                        .unwrap_or_else(|| "N/A".into());
                    let com = r
                        .private_commit_bytes
                        .map(format_bytes_human)
                        .unwrap_or_else(|| "N/A".into());
                    let cpu = r
                        .cpu_pct
                        .map(|c| format!("{c:.1}%"))
                        .unwrap_or_else(|| "N/A".into());
                    let io = format_rate(r.io_bytes_per_sec);
                    let gpu = r
                        .gpu_pct
                        .map(|g| format!("{g:.1}%"))
                        .unwrap_or_else(|| "N/A".into());
                    let age = r.age_secs.map(format_age).unwrap_or_else(|| "N/A".into());
                    u.label(text_mono(
                        format!("{pws} | {com} | {cpu} | {io} | {gpu} | {age}"),
                        11.0,
                        t.text_secondary,
                    ));
                });
            },
        );

        if toggle_exp {
            if exp {
                self.expanded_pids.remove(&r.pid);
            } else {
                self.expanded_pids.insert(r.pid);
            }
        }
        if select_row {
            self.selected_pid = if is_selected { None } else { Some(r.pid) };
        }
    }

    fn render_findings(&mut self, u: &mut Ui, snap: &MemorySnapshot) {
        let t = theme::tokens();
        let can_undo = self.can_undo_finding;
        let mut do_undo = false;
        card(u, |u| {
            split_row(
                u,
                560.0,
                |u| {
                    u.label(text_semi("Observed Memory Findings", 15.0, t.text_primary));
                },
                |u| {
                    if can_undo && compact_button(u, "Undo Last Dismiss/Ignore", BtnKind::Secondary)
                    {
                        do_undo = true;
                    }
                },
            );
            u.label(text_reg(
                "Findings require repeated observations, observed parent exits plus grace periods, or sustained growth. High usage or missing parents alone are never flagged as leaks or waste.",
                12.5,
                t.text_secondary,
            ));
        });
        if do_undo {
            if let Some(ref s) = self.sampler {
                s.undo_decision();
                self.can_undo_finding = false;
            }
        }

        if snap.findings.is_empty() {
            card(u, |u| {
                pill(u, "No Active Findings", t.success, t.success_soft);
                u.add_space(4.0);
                u.label(text_reg(
                    "No abandoned background workers or sustained memory growth patterns are currently detected.",
                    12.5,
                    t.text_secondary,
                ));
            });
            return;
        }

        for f in &snap.findings {
            card(u, |u| {
                split_row(
                    u,
                    660.0,
                    |u| {
                        pill(u, f.kind.label(), t.warning, t.warning_soft);
                        pill(
                            u,
                            &format!("{} Confidence", f.confidence.label()),
                            t.info,
                            t.info_soft,
                        );
                        u.label(text_semi(
                            format!("{} (PID {})", f.process_name, f.pid),
                            13.5,
                            t.text_primary,
                        ));
                    },
                    |u| {
                        u.label(text_mono(
                            format!(
                                "{} | {}s observed",
                                format_bytes_human(f.private_ws_bytes),
                                f.observed_duration_secs
                            ),
                            12.0,
                            t.text_primary,
                        ));
                    },
                );
                u.add_space(4.0);
                u.label(text_reg(&f.evidence, 12.5, t.text_primary));
                u.label(text_reg(&f.recommendation, 12.0, t.text_secondary));
                u.add_space(6.0);
                u.horizontal_wrapped(|u| {
                    if compact_button(u, "Review", BtnKind::Primary) {
                        self.sub_tab = MemorySubTab::Review;
                    }
                    if compact_button(u, "Dismiss", BtnKind::Secondary) {
                        if let Some(ref s) = self.sampler {
                            s.dismiss_finding(f.key.clone());
                            self.can_undo_finding = true;
                        }
                    }
                    if compact_button(u, "Ignore App", BtnKind::Secondary) {
                        if let Some(ref s) = self.sampler {
                            s.ignore_process_name(f.process_name.clone());
                            self.can_undo_finding = true;
                        }
                    }
                });
            });
        }
    }

    fn render_review(&mut self, u: &mut Ui, snap: &MemorySnapshot) {
        let t = theme::tokens();
        let (sid, elev) = if self.fixture_mode {
            (1, false)
        } else {
            collector::current_session_and_elevation()
        };
        let ctx = CloseContext {
            current_pid: std::process::id(),
            current_session_id: sid,
            current_is_elevated: elev,
        };

        let mut eligible: Vec<(&FlatProcessRow, String)> = Vec::new();
        let mut guidance: Vec<(&FlatProcessRow, String)> = Vec::new();
        let mut excluded_count = 0usize;

        for r in &snap.processes {
            match evaluate_close_eligibility(r, &ctx) {
                CloseEligibility::Eligible { explanation } => eligible.push((r, explanation)),
                CloseEligibility::GuidanceOnly { explanation } => guidance.push((r, explanation)),
                CloseEligibility::Excluded(_) => excluded_count += 1,
            }
        }

        card(u, |u| {
            u.label(text_bold(
                "Review Memory - Safe App Close",
                15.0,
                t.text_primary,
            ));
            u.label(text_reg(
                "Select visible user applications below to send a normal Close request (WM_CLOSE). Applications can prompt you to save unsaved work or refuse closing. RustyScan never force-kills processes, trims working sets, purges standby RAM, or modifies Windows services.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(4.0);
            u.label(text_mono(
                format!(
                    "{} eligible visible apps | {} guidance-only helpers | {} protected/system processes excluded",
                    eligible.len(),
                    guidance.len(),
                    excluded_count
                ),
                11.5,
                t.text_muted,
            ));
            u.add_space(6.0);

            let selected_targets: Vec<CloseTarget> = eligible
                .iter()
                .filter(|(r, _)| self.selected_close_pids.contains(&r.pid))
                .filter_map(|(r, _)| {
                    let id = r.identity.as_ref()?;
                    Some(CloseTarget {
                        pid: r.pid,
                        create_time_100ns: id.create_time_100ns,
                        name: r.name.clone(),
                        session_id: r.session_id?,
                        window_title: r.window_title.clone(),
                        private_ws_bytes: r.private_ws_bytes.unwrap_or(0),
                    })
                })
                .collect();

            let busy = self.close_job.is_some();
            u.horizontal_wrapped(|u| {
                let lbl = if busy {
                    "Requesting normal close...".to_string()
                } else {
                    format!("Send Normal Close to Selected ({})", selected_targets.len())
                };
                if !busy
                    && !self.fixture_mode
                    && !selected_targets.is_empty()
                    && button(u, &lbl, BtnKind::Primary)
                {
                    let targets = selected_targets.clone();
                    self.close_job = Some(thread::spawn(move || {
                        let mut exec = WinCloseExecutor;
                        execute_review_close(&mut exec, &targets)
                    }));
                } else if busy || self.fixture_mode || selected_targets.is_empty() {
                    u.add_enabled(false, e::Button::new(text_semi(&lbl, 12.5, t.text_muted)));
                }
                if !self.selected_close_pids.is_empty()
                    && button(u, "Clear Selection", BtnKind::Secondary)
                {
                    self.selected_close_pids.clear();
                }
            });
            u.add_space(4.0);
            u.label(text_reg(
                "Save unsaved documents before closing apps. Actual RAM freed depends on Windows memory management and concurrent activity.",
                11.5,
                t.warning,
            ));
        });

        if let Some(ref rep) = self.last_close_report {
            card(u, |u| {
                u.label(text_semi(
                    "Last Close Verification (Measured Before / After)",
                    14.0,
                    t.text_primary,
                ));
                u.label(text_reg(&rep.summary, 12.5, t.text_primary));
                u.add_space(4.0);
                u.label(text_mono(
                    format!(
                        "Available RAM: {} -> {} ({}) | Selected Private RAM: {} -> {} (freed {})",
                        format_bytes_human(rep.available_before_bytes),
                        format_bytes_human(rep.available_after_bytes),
                        format_signed_bytes_human(rep.available_delta_bytes),
                        format_bytes_human(rep.target_private_before_bytes),
                        format_bytes_human(rep.target_private_after_bytes),
                        format_signed_bytes_human(rep.private_delta_bytes),
                    ),
                    11.5,
                    t.text_secondary,
                ));
                u.add_space(4.0);
                for item in &rep.items {
                    u.horizontal_wrapped(|u| {
                        u.label(text_semi(
                            format!("{} (PID {})", item.target.name, item.target.pid),
                            12.0,
                            t.text_primary,
                        ));
                        pill(u, item.outcome.label(), t.info, t.info_soft);
                    });
                }
            });
        }

        card(u, |u| {
            u.label(text_semi(
                "Eligible Visible User Applications (Opt-In)",
                14.0,
                t.text_primary,
            ));
            if eligible.is_empty() {
                u.label(text_reg(
                    "No eligible visible user applications are currently open.",
                    12.5,
                    t.text_muted,
                ));
            } else {
                for (r, expl) in eligible.iter().take(40) {
                    let mut checked = self.selected_close_pids.contains(&r.pid);
                    let mut changed = false;
                    split_row(
                        u,
                        560.0,
                        |u| {
                            if u.checkbox(&mut checked, "").changed() {
                                changed = true;
                            }
                            u.label(text_semi(&r.name, 13.0, t.text_primary));
                            u.label(text_mono(format!("PID {}", r.pid), 11.5, t.text_muted));
                        },
                        |u| {
                            u.label(text_mono(
                                format!(
                                    "Private {}",
                                    r.private_ws_bytes
                                        .map(format_bytes_human)
                                        .unwrap_or_else(|| "N/A".into())
                                ),
                                12.0,
                                t.text_primary,
                            ));
                        },
                    );
                    if changed {
                        if checked {
                            self.selected_close_pids.insert(r.pid);
                        } else {
                            self.selected_close_pids.remove(&r.pid);
                        }
                    }
                    u.label(text_reg(format!("  {expl}"), 11.5, t.text_secondary));
                    u.separator();
                }
            }
        });

        if !guidance.is_empty() {
            card(u, |u| {
                u.label(text_semi(
                    "Background Helpers & Shared Hosts (Guidance Only)",
                    14.0,
                    t.text_primary,
                ));
                for (r, expl) in guidance.iter().take(12) {
                    split_row(
                        u,
                        520.0,
                        |u| {
                            u.label(text_semi(
                                format!("{} (PID {})", r.name, r.pid),
                                12.5,
                                t.text_primary,
                            ));
                        },
                        |u| {
                            u.label(text_mono(
                                r.private_ws_bytes
                                    .map(format_bytes_human)
                                    .unwrap_or_else(|| "N/A".into()),
                                11.5,
                                t.text_secondary,
                            ));
                        },
                    );
                    u.label(text_reg(format!("  {expl}"), 11.5, t.text_muted));
                }
            });
        }
    }

    fn render_alerts_export(&mut self, u: &mut Ui, snap: &MemorySnapshot) {
        let t = theme::tokens();
        let mut dirty = false;

        card(u, |u| {
            u.label(text_semi(
                "Low-Memory Tray Notifications",
                15.0,
                t.text_primary,
            ));
            u.label(text_reg(
                "Integrated with RustyScan's single background tray monitor. Respects sign-in and monitor preferences, uses hysteresis and cooldown to prevent notification storms, and stops immediately when monitoring is disabled.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(6.0);

            if u.checkbox(
                &mut self.settings.alerts.enabled,
                "Enable automatic low-memory notifications",
            )
            .changed()
            {
                dirty = true;
            }

            e::Grid::new("mem_alert_cfg")
                .num_columns(2)
                .spacing(vec2(14.0, 6.0))
                .show(u, |u| {
                    u.label(text_reg(
                        "Available RAM threshold (MiB):",
                        12.5,
                        t.text_primary,
                    ));
                    if u.add(
                        e::DragValue::new(&mut self.settings.alerts.available_mib_threshold)
                            .range(256..=16384)
                            .speed(64),
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                    u.end_row();

                    u.label(text_reg(
                        "Available RAM threshold (%):",
                        12.5,
                        t.text_primary,
                    ));
                    if u.add(
                        e::DragValue::new(&mut self.settings.alerts.available_pct_threshold)
                            .range(2.0..=40.0)
                            .speed(0.5),
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                    u.end_row();

                    u.label(text_reg(
                        "Sustain duration before alerting (seconds):",
                        12.5,
                        t.text_primary,
                    ));
                    if u.add(
                        e::DragValue::new(&mut self.settings.alerts.sustain_secs).range(10..=300),
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                    u.end_row();

                    u.label(text_reg(
                        "Cooldown between alerts (seconds):",
                        12.5,
                        t.text_primary,
                    ));
                    if u.add(
                        e::DragValue::new(&mut self.settings.alerts.cooldown_secs)
                            .range(60..=3600)
                            .speed(30),
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                    u.end_row();

                    u.label(text_reg(
                        "Require corroborating commit % or paging:",
                        12.5,
                        t.text_primary,
                    ));
                    if u.checkbox(
                        &mut self.settings.alerts.require_corroboration,
                        "Require high commit or paging",
                    )
                    .changed()
                    {
                        dirty = true;
                    }
                    u.end_row();

                    u.label(text_reg(
                        "Polling interval when visible / hidden (ms):",
                        12.5,
                        t.text_primary,
                    ));
                    u.horizontal(|u| {
                        let mut vis_ms = self.settings.effective_visible_poll_ms();
                        if u.add(
                            e::DragValue::new(&mut vis_ms)
                                .range(500..=10_000)
                                .speed(100)
                                .suffix(" ms"),
                        )
                        .changed()
                        {
                            self.settings.visible_poll_ms = Some(vis_ms);
                            self.settings.visible_poll_secs = ((vis_ms + 500) / 1000).max(1);
                            dirty = true;
                        }
                        u.label(text_reg("/", 12.5, t.text_muted));
                        let mut hid_ms = self.settings.effective_hidden_poll_ms();
                        if u.add(
                            e::DragValue::new(&mut hid_ms)
                                .range(5_000..=60_000)
                                .speed(500)
                                .suffix(" ms"),
                        )
                        .changed()
                        {
                            self.settings.hidden_poll_ms = Some(hid_ms);
                            self.settings.hidden_poll_secs = ((hid_ms + 500) / 1000).max(1);
                            dirty = true;
                        }
                    });
                    u.end_row();
                });

            u.add_space(4.0);
            u.label(text_reg(
                format!(
                    "Hysteresis recovery: +{} MiB and +{:.1}% above threshold | Post-wake suppression: {}s.",
                    self.settings.alerts.recovery_margin_mib,
                    self.settings.alerts.recovery_margin_pct,
                    self.settings.alerts.resume_grace_secs
                ),
                11.5,
                t.text_muted,
            ));

            if dirty {
                memory::save_settings(&self.settings);
                if let Some(ref s) = self.sampler {
                    s.update_settings(self.settings.clone());
                }
            }
        });

        card(u, |u| {
            u.label(text_semi(
                "Optional Sanitized Local Export",
                15.0,
                t.text_primary,
            ));
            u.label(text_reg(
                "Exports current memory breakdown, app groups, and process rows locally. User profile paths are replaced with <USER_PROFILE>, and window titles/command lines are omitted.",
                12.5,
                t.text_secondary,
            ));
            u.add_space(6.0);
            let profile = std::env::var("USERPROFILE").ok();
            u.horizontal_wrapped(|u| {
                if button(u, "Export Sanitized JSON", BtnKind::Secondary) {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("rustyscan-memory-snapshot.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        match export_json(snap, profile.as_deref())
                            .and_then(|txt| std::fs::write(&path, txt).map_err(|e| e.to_string()))
                        {
                            Ok(()) => {
                                self.status_banner =
                                    format!("Exported sanitized JSON to {}", path.display())
                            }
                            Err(e) => self.status_banner = format!("Export failed: {e}"),
                        }
                    }
                }
                if button(u, "Export Sanitized CSV", BtnKind::Secondary) {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("rustyscan-memory-snapshot.csv")
                        .add_filter("CSV", &["csv"])
                        .save_file()
                    {
                        let csv = export_csv(snap, profile.as_deref());
                        match std::fs::write(&path, csv) {
                            Ok(()) => {
                                self.status_banner =
                                    format!("Exported sanitized CSV to {}", path.display())
                            }
                            Err(e) => self.status_banner = format!("Export failed: {e}"),
                        }
                    }
                }
            });
        });
    }
}

fn legend_chip(u: &mut Ui, color: Color32, label: &str) {
    let t = theme::tokens();
    u.horizontal(|u| {
        let (r, _) = u.allocate_exact_size(vec2(10.0, 10.0), e::Sense::hover());
        u.painter().rect_filled(r, 2.5, color);
        u.add(
            e::Label::new(text_reg(label, 11.5, t.text_secondary))
                .wrap_mode(e::TextWrapMode::Extend),
        );
    });
}

fn draw_physical_memory_bar(u: &mut Ui, b: &SystemMemoryBreakdown) {
    let t = theme::tokens();
    let total = b
        .installed_physical_bytes
        .unwrap_or(b.usable_physical_bytes)
        .max(1) as f32;
    let width = u.available_width().max(120.0);
    let height = 18.0;
    let (rect, _) = u.allocate_exact_size(vec2(width, height), e::Sense::hover());
    let p = u.painter();

    p.rect_filled(rect, 4.0, t.bg_elevated);

    let in_use_w = ((b.in_use_bytes as f32 / total) * width).clamp(0.0, width);
    let standby_bytes = b.standby_bytes.unwrap_or(0);
    let free_bytes = b
        .free_and_zeroed_bytes
        .unwrap_or(b.available_bytes.saturating_sub(standby_bytes));
    let standby_w = ((standby_bytes as f32 / total) * width).clamp(0.0, width - in_use_w);
    let free_w = ((free_bytes as f32 / total) * width).clamp(0.0, width - in_use_w - standby_w);
    let hw_bytes = b.hardware_reserved_bytes.unwrap_or(0);
    let hw_w =
        ((hw_bytes as f32 / total) * width).clamp(0.0, width - in_use_w - standby_w - free_w);

    let mut x = rect.min.x;
    if in_use_w > 0.5 {
        p.rect_filled(
            Rect::from_min_size(Pos2::new(x, rect.min.y), vec2(in_use_w, height)),
            3.0,
            t.accent,
        );
        x += in_use_w;
    }
    if standby_w > 0.5 {
        p.rect_filled(
            Rect::from_min_size(Pos2::new(x, rect.min.y), vec2(standby_w, height)),
            0.0,
            t.info,
        );
        x += standby_w;
    }
    if free_w > 0.5 {
        p.rect_filled(
            Rect::from_min_size(Pos2::new(x, rect.min.y), vec2(free_w, height)),
            0.0,
            t.success,
        );
        x += free_w;
    }
    if hw_w > 0.5 {
        p.rect_filled(
            Rect::from_min_size(Pos2::new(x, rect.min.y), vec2(hw_w, height)),
            2.0,
            t.text_muted,
        );
    }
    p.rect_stroke(
        rect,
        4.0,
        Stroke::new(1.0_f32, t.border_subtle),
        e::StrokeKind::Inside,
    );
}

fn draw_history_chart(u: &mut Ui, history: &[HistoryPoint]) {
    let t = theme::tokens();
    let width = u.available_width().max(160.0);
    let height = 96.0;
    let (rect, _) = u.allocate_exact_size(vec2(width, height), e::Sense::hover());
    let p = u.painter();

    p.rect_filled(rect, 6.0, t.bg_elevated);
    p.rect_stroke(
        rect,
        6.0,
        Stroke::new(1.0_f32, t.border_subtle),
        e::StrokeKind::Inside,
    );

    if history.len() < 2 {
        p.text(
            rect.center(),
            e::Align2::CENTER_CENTER,
            "Collecting samples for time-series chart...",
            super::fonts::regular(12.0),
            t.text_muted,
        );
        return;
    }

    for (frac, lbl) in [(0.25f32, "25%"), (0.5, "50%"), (0.75, "75%")] {
        let y = rect.max.y - rect.height() * frac;
        p.line_segment(
            [
                Pos2::new(rect.min.x + 32.0, y),
                Pos2::new(rect.max.x - 4.0, y),
            ],
            Stroke::new(0.7_f32, t.border_subtle.gamma_multiply(0.65)),
        );
        p.text(
            Pos2::new(rect.min.x + 4.0, y),
            e::Align2::LEFT_CENTER,
            lbl,
            super::fonts::mono(9.5),
            t.text_muted,
        );
    }

    let n = history.len();
    let left_pad = 34.0;
    let pad = 6.0;
    let plot_w = (rect.width() - left_pad - pad).max(1.0);
    let plot_h = (rect.height() - pad * 2.0).max(1.0);

    let mut prev_in_use: Option<Pos2> = None;
    let mut prev_avail: Option<Pos2> = None;

    for (i, pt) in history.iter().enumerate() {
        let x = rect.min.x + left_pad + (i as f32 / (n - 1) as f32) * plot_w;
        let denom = pt.usable_bytes.max(1) as f32;
        let y_in_use =
            rect.max.y - pad - ((pt.in_use_bytes as f32 / denom).clamp(0.0, 1.0) * plot_h);
        let y_avail =
            rect.max.y - pad - ((pt.available_bytes as f32 / denom).clamp(0.0, 1.0) * plot_h);
        let cur_in_use = Pos2::new(x, y_in_use);
        let cur_avail = Pos2::new(x, y_avail);

        if pt.discontinuity {
            p.line_segment(
                [
                    Pos2::new(x, rect.min.y + 4.0),
                    Pos2::new(x, rect.max.y - 4.0),
                ],
                Stroke::new(1.0_f32, t.warning.gamma_multiply(0.6)),
            );
            prev_in_use = Some(cur_in_use);
            prev_avail = Some(cur_avail);
            continue;
        }
        if let Some(p0) = prev_in_use {
            p.line_segment([p0, cur_in_use], Stroke::new(1.8_f32, t.accent));
        }
        if let Some(p0) = prev_avail {
            p.line_segment([p0, cur_avail], Stroke::new(1.4_f32, t.success));
        }
        prev_in_use = Some(cur_in_use);
        prev_avail = Some(cur_avail);
    }
}

fn format_age(secs: u64) -> String {
    if secs >= 86400 {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    } else if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn format_rate(bps: Option<f64>) -> String {
    match bps {
        Some(v) if v >= (1024 * 1024) as f64 => format!("{:.1} MiB/s", v / (1024.0 * 1024.0)),
        Some(v) if v >= 1024.0 => format!("{:.0} KiB/s", v / 1024.0),
        Some(v) if v > 0.0 => format!("{:.0} B/s", v),
        Some(_) => "0 B/s".into(),
        None => "N/A".into(),
    }
}

fn verdict_rank(v: Option<RecommendationVerdict>) -> u8 {
    match v {
        Some(RecommendationVerdict::ConsiderClosing) => 3,
        Some(RecommendationVerdict::Review) => 2,
        Some(RecommendationVerdict::Keep) => 1,
        None => 0,
    }
}

fn verdict_colors(v: RecommendationVerdict, t: &theme::Tokens) -> (Color32, Color32) {
    match v {
        RecommendationVerdict::Keep => (t.success, t.success_soft),
        RecommendationVerdict::Review => (t.warning, t.warning_soft),
        RecommendationVerdict::ConsiderClosing => (t.danger, t.danger_soft),
    }
}
