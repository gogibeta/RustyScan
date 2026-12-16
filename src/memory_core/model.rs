use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MIB: u64 = 1024 * 1024;
pub const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub create_time_100ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemMemoryRaw {
    pub timestamp_unix_ms: u64,
    pub monotonic_ms: u64,
    /// Physically installed RAM from firmware/SMBIOS (`GetPhysicallyInstalledSystemMemory`).
    pub installed_physical_bytes: Option<u64>,
    /// Usable physical RAM visible to Windows (`GlobalMemoryStatusEx.ullTotalPhys` / `PerformanceInfo`).
    pub usable_physical_bytes: u64,
    /// Available physical RAM (`GlobalMemoryStatusEx.ullAvailPhys`). Standby is INSIDE this value.
    pub available_physical_bytes: u64,
    /// Current system commit charge (`PerformanceInfo.CommitTotal * PageSize`).
    pub commit_current_bytes: Option<u64>,
    /// System commit limit (usable RAM + current pagefiles, NOT installed RAM).
    pub commit_limit_bytes: Option<u64>,
    /// Peak commit charge since boot.
    pub commit_peak_bytes: Option<u64>,
    /// Windows system file cache (`PerformanceInfo.SystemCache * PageSize`).
    pub system_cache_bytes: Option<u64>,
    /// Total kernel paged pool (virtual + resident, from `PerformanceInfo.KernelPaged * PageSize`).
    pub total_paged_pool_bytes: Option<u64>,
    /// Kernel nonpaged pool (always resident, from `PerformanceInfo.KernelNonpaged * PageSize`).
    pub nonpaged_pool_bytes: Option<u64>,
    /// Optional PDH performance counters (None when unavailable or unsupported).
    pub perf: PerfCountersRaw,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PerfCountersRaw {
    /// Sum of Standby Cache Normal Priority + Core + Reserve bytes (subset of Available).
    pub standby_bytes: Option<u64>,
    /// Free & Zero Page List Bytes (subset of Available).
    pub free_and_zeroed_bytes: Option<u64>,
    /// Modified Page List Bytes (dirty pages awaiting write-out; part of In Use / not immediately free).
    pub modified_bytes: Option<u64>,
    /// Resident portion of kernel paged pool (`\Memory\Pool Paged Resident Bytes`).
    pub resident_paged_pool_bytes: Option<u64>,
    /// Windows memory compression store bytes (when reliably available).
    pub compressed_memory_bytes: Option<u64>,
    /// Cumulative page reads or rate from PDH (`\Memory\Page Reads/sec`).
    pub page_reads_per_sec: Option<f64>,
    /// Cumulative page writes or rate from PDH (`\Memory\Page Writes/sec`).
    pub page_writes_per_sec: Option<f64>,
    /// Total hard/soft paging activity (`\Memory\Pages/sec`).
    pub pages_per_sec: Option<f64>,
    /// Cumulative page fault/read counter for monotonic delta & reset detection (optional).
    pub cumulative_page_reads: Option<u64>,
    /// Source availability summary for tooltips.
    pub pdh_available: bool,
    pub pdh_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureLevel {
    Normal,
    Elevated,
    High,
    Critical,
}

impl PressureLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Elevated => "Elevated",
            Self::High => "High Pressure",
            Self::Critical => "Critical Pressure",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrendDirection {
    InsufficientData,
    Falling,
    Stable,
    Rising,
}

impl TrendDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::InsufficientData => "Collecting trend",
            Self::Falling => "Falling",
            Self::Stable => "Stable",
            Self::Rising => "Rising",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemMemoryBreakdown {
    pub timestamp_unix_ms: u64,
    pub monotonic_ms: u64,
    pub installed_physical_bytes: Option<u64>,
    pub usable_physical_bytes: u64,
    /// Installed minus usable (firmware/iGPU/MMIO hardware reserved). None if installed is unavailable.
    pub hardware_reserved_bytes: Option<u64>,
    /// Always `usable_physical_bytes.saturating_sub(available_physical_bytes)`.
    pub in_use_bytes: u64,
    /// Directly from OS; Standby + Free & Zeroed live INSIDE this figure.
    pub available_bytes: u64,
    pub available_pct: f64,
    pub in_use_pct: f64,
    pub standby_bytes: Option<u64>,
    pub free_and_zeroed_bytes: Option<u64>,
    pub modified_bytes: Option<u64>,
    /// Resident paged pool (physically in RAM). Distinct from `total_paged_pool_bytes`.
    pub resident_paged_pool_bytes: Option<u64>,
    /// Total paged pool (virtual + resident). Distinct from `resident_paged_pool_bytes`.
    pub total_paged_pool_bytes: Option<u64>,
    pub nonpaged_pool_bytes: Option<u64>,
    pub system_cache_bytes: Option<u64>,
    pub commit_current_bytes: Option<u64>,
    pub commit_limit_bytes: Option<u64>,
    pub commit_peak_bytes: Option<u64>,
    pub commit_pct: Option<f64>,
    pub compressed_memory_bytes: Option<u64>,
    pub page_reads_per_sec: Option<f64>,
    pub page_writes_per_sec: Option<f64>,
    pub pages_per_sec: Option<f64>,
    /// Sum of measured per-process Private Working Set (never summing shared pages).
    pub measured_process_private_ws_bytes: u64,
    /// True if any process used an estimate (e.g. PrivateUsage fallback) instead of exact Private WS.
    pub private_ws_contains_estimates: bool,
    /// Honest unattributed physical RAM inside `in_use_bytes` not directly owned by measured
    /// private working sets + known resident kernel pools + compressed store.
    /// Includes shared DLL/mapped pages, GPU/driver allocations, and inaccessible processes.
    pub unattributed_residual_bytes: u64,
    pub accessible_process_count: usize,
    pub inaccessible_process_count: usize,
    pub skipped_process_count: usize,
    pub pressure: PressureLevel,
    pub trend: TrendDirection,
    pub discontinuity_detected: bool,
    pub counter_reset_detected: bool,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub timestamp_unix_ms: u64,
    pub monotonic_ms: u64,
    pub usable_bytes: u64,
    pub in_use_bytes: u64,
    pub available_bytes: u64,
    pub commit_current_bytes: Option<u64>,
    pub commit_limit_bytes: Option<u64>,
    pub pages_per_sec: Option<f64>,
    pub discontinuity: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RawProcessSample {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// Process creation time in Windows FILETIME 100ns units (None if access denied).
    pub create_time_100ns: Option<u64>,
    /// Exact Private Working Set bytes if available (e.g., `PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize`).
    pub private_working_set_bytes: Option<u64>,
    /// True when `private_working_set_bytes` was estimated rather than directly queried.
    pub private_ws_is_estimate: bool,
    /// Total Working Set (includes shared pages — NEVER summed across processes).
    pub total_working_set_bytes: Option<u64>,
    /// Private committed bytes (`PrivateUsage` / pagefile usage).
    pub private_commit_bytes: Option<u64>,
    /// Cumulative kernel + user CPU time in 100ns units for delta % computation.
    pub cpu_time_100ns: Option<u64>,
    /// Windows session ID.
    pub session_id: Option<u32>,
    /// Whether this process owns at least one visible top-level window.
    pub has_visible_window: bool,
    /// Window title (only for visible user apps, never secret command lines).
    pub window_title: Option<String>,
    /// Whether the process is elevated (admin token).
    pub is_elevated: Option<bool>,
    /// Whether the process is a Windows Protected Process (PPL/PP).
    pub is_protected: bool,
    /// Whether the process is a known Windows service host or running as a service.
    pub is_service: bool,
    /// Whether the process could not be opened due to access denied.
    pub access_denied: bool,
    /// Optional image path (populated on demand only, sanitized in exports).
    pub image_path: Option<String>,
    /// Verified Authenticode publisher / signer when available (never fabricated).
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub publisher_verified: bool,
    /// Cumulative process I/O bytes (from `GetProcessIoCounters` / `/proc/<pid>/io`).
    #[serde(default)]
    pub io_read_bytes: Option<u64>,
    #[serde(default)]
    pub io_write_bytes: Option<u64>,
    #[serde(default)]
    pub io_other_bytes: Option<u64>,
    /// Optional per-process GPU engine utilization % and dedicated GPU memory when OS counters provide them.
    #[serde(default)]
    pub gpu_pct: Option<f64>,
    #[serde(default)]
    pub gpu_dedicated_bytes: Option<u64>,
    /// Whether the process owner SID/UID matches the current user (verified live for force-end guard).
    #[serde(default)]
    pub is_current_user: Option<bool>,
    /// Safe owner identifier (e.g. SID or UID string, never credentials).
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Transiently parsed browser flags (NOT serialized or persisted as raw command lines!).
    #[serde(skip)]
    pub browser_flags: Option<crate::memory_core::browser_procs::SanitizedBrowserFlags>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParentLinkStatus {
    /// Linked to an active parent whose creation time <= child creation time.
    Verified(ProcessIdentity),
    /// System root (PID 0 or 4, or self-parented root).
    Root,
    /// Parent PID was previously observed alive and has since exited.
    ExitedParent {
        parent_pid: u32,
        parent_name: String,
        exited_at_ms: u64,
    },
    /// Parent PID is absent or unreadable and was never observed alive by this session.
    UnknownMissing { parent_pid: u32 },
    /// Parent PID exists, but its creation time is NEWER than the child (PID was reused).
    PidReusedMismatch { parent_pid: u32 },
    /// Linking would create a cycle in the process graph.
    CycleBroken { parent_pid: u32 },
}

impl ParentLinkStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Verified(id) => format!("PID {}", id.pid),
            Self::Root => "System Root".into(),
            Self::ExitedParent {
                parent_pid,
                parent_name,
                ..
            } => {
                format!("Exited: {} ({})", parent_name, parent_pid)
            }
            Self::UnknownMissing { parent_pid } => format!("Unknown (PPID {})", parent_pid),
            Self::PidReusedMismatch { parent_pid } => format!("PID Reused ({})", parent_pid),
            Self::CycleBroken { parent_pid } => format!("Cycle Guard ({})", parent_pid),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlatProcessRow {
    pub identity: Option<ProcessIdentity>,
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub parent_status: ParentLinkStatus,
    pub age_secs: Option<u64>,
    pub private_ws_bytes: Option<u64>,
    pub private_ws_is_estimate: bool,
    pub total_ws_bytes: Option<u64>,
    pub private_commit_bytes: Option<u64>,
    pub cpu_pct: Option<f64>,
    pub private_ws_delta_bytes: Option<i64>,
    pub session_id: Option<u32>,
    pub has_visible_window: bool,
    pub window_title: Option<String>,
    pub is_elevated: Option<bool>,
    pub is_protected: bool,
    pub is_service: bool,
    pub access_denied: bool,
    pub image_path: Option<String>,
    pub child_pids: Vec<u32>,
    pub tree_depth: usize,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub publisher_verified: bool,
    #[serde(default)]
    pub io_read_bytes_per_sec: Option<f64>,
    #[serde(default)]
    pub io_write_bytes_per_sec: Option<f64>,
    #[serde(default)]
    pub io_bytes_per_sec: Option<f64>,
    #[serde(default)]
    pub gpu_pct: Option<f64>,
    #[serde(default)]
    pub gpu_dedicated_bytes: Option<u64>,
    #[serde(default)]
    pub sustained_cpu_pct: Option<f64>,
    #[serde(default)]
    pub sustained_private_ws_bytes: Option<u64>,
    #[serde(default)]
    pub sustained_high_secs: u64,
    #[serde(default)]
    pub peak_cpu_pct: Option<f64>,
    #[serde(default)]
    pub peak_private_ws_bytes: Option<u64>,
    #[serde(default)]
    pub is_current_user: Option<bool>,
    #[serde(default)]
    pub owner_id: Option<String>,
    #[serde(default)]
    pub is_rustyscan_worker: bool,
    #[serde(default)]
    pub is_short_lived_build_tool: bool,
    #[serde(default)]
    pub browser_attribution: Option<BrowserProcessAttribution>,
    #[serde(default)]
    pub recommendation: Option<ProcessRecommendation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppGroupRow {
    pub group_key: String,
    pub display_name: String,
    pub root_pid: Option<u32>,
    pub process_count: usize,
    /// Sum of private working sets across unique descendants (each counted once).
    pub sum_private_ws_bytes: u64,
    pub has_estimates: bool,
    /// Max single-process working set (NEVER sum shared working set across processes).
    pub max_total_ws_bytes: u64,
    pub sum_private_commit_bytes: u64,
    pub sum_cpu_pct: f64,
    pub net_private_ws_delta_bytes: i64,
    pub has_visible_window: bool,
    pub primary_window_title: Option<String>,
    pub member_pids: Vec<u32>,
    #[serde(default)]
    pub sum_io_bytes_per_sec: f64,
    #[serde(default)]
    pub sum_gpu_pct: Option<f64>,
    #[serde(default)]
    pub sum_gpu_dedicated_bytes: Option<u64>,
    #[serde(default)]
    pub sustained_cpu_pct: f64,
    #[serde(default)]
    pub peak_private_ws_bytes: u64,
    #[serde(default)]
    pub peak_cpu_pct: f64,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub publisher_verified: bool,
    #[serde(default)]
    pub browser_family: Option<String>,
    #[serde(default)]
    pub browser_profile_display_names: Vec<String>,
    #[serde(default)]
    pub recommendation_verdict: Option<RecommendationVerdict>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    PossibleAbandonedWorker,
    SustainedMemoryGrowth,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::PossibleAbandonedWorker => "Possible Abandoned Worker",
            Self::SustainedMemoryGrowth => "Sustained Memory Growth",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryFinding {
    pub key: String,
    pub kind: FindingKind,
    pub pid: u32,
    pub create_time_100ns: u64,
    pub process_name: String,
    pub confidence: Confidence,
    pub observed_duration_secs: u64,
    pub private_ws_bytes: u64,
    pub growth_bytes: Option<i64>,
    pub evidence: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingDecision {
    Dismissed { key: String },
    IgnoredName { process_name_lower: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertConfig {
    pub enabled: bool,
    /// Trigger when available RAM <= this MiB threshold (default: 1024 MiB).
    pub available_mib_threshold: u64,
    /// Trigger when available RAM % <= this percentage (default: 10.0%).
    pub available_pct_threshold: f64,
    /// Condition must persist continuously for this many seconds (default: 30s).
    pub sustain_secs: u64,
    /// Require corroborating commit pressure or paging activity (default: false; optional).
    pub require_corroboration: bool,
    /// Commit charge % considered corroborating pressure (default: 85.0%).
    pub commit_pct_threshold: f64,
    /// Pages/sec considered corroborating paging activity (default: 200.0).
    pub pages_per_sec_threshold: f64,
    /// Minimum seconds between notifications (default: 600s = 10 min).
    pub cooldown_secs: u64,
    /// Hysteresis recovery margin in MiB above threshold before re-arming (default: 512 MiB).
    pub recovery_margin_mib: u64,
    /// Hysteresis recovery margin in % above threshold before re-arming (default: 5.0%).
    pub recovery_margin_pct: f64,
    /// Suppress alerts for this many seconds after system suspend/resume (default: 60s).
    pub resume_grace_secs: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            available_mib_threshold: 1024,
            available_pct_threshold: 10.0,
            sustain_secs: 30,
            require_corroboration: false,
            commit_pct_threshold: 85.0,
            pages_per_sec_threshold: 200.0,
            cooldown_secs: 600,
            recovery_margin_mib: 512,
            recovery_margin_pct: 5.0,
            resume_grace_secs: 60,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryAlertEvent {
    pub timestamp_unix_ms: u64,
    pub available_bytes: u64,
    pub available_pct: f64,
    pub pressure: PressureLevel,
    pub top_contributors: Vec<(String, u64)>,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExcludeReason {
    SystemProcess,
    SecurityOrAntivirus,
    ServiceHost,
    ProtectedProcess,
    ElevatedProcess,
    OtherUserSession,
    SelfProcess,
    AccessDenied,
}

impl ExcludeReason {
    pub fn explanation(&self) -> &'static str {
        match self {
            Self::SystemProcess => "Critical Windows system process (excluded for stability).",
            Self::SecurityOrAntivirus => {
                "Security / antivirus component (excluded for protection)."
            }
            Self::ServiceHost => "Windows service or shared service host (manage via Services).",
            Self::ProtectedProcess => "Windows Protected Process (PPL/PP).",
            Self::ElevatedProcess => {
                "Elevated administrator process (close directly in its window)."
            }
            Self::OtherUserSession => "Belongs to another Windows user session.",
            Self::SelfProcess => "RustyScan process.",
            Self::AccessDenied => "Insufficient permissions to verify process identity.",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseEligibility {
    /// Visible top-level user app; eligible for opt-in normal WM_CLOSE request.
    Eligible { explanation: String },
    /// Ownership uncertain or background helper; guide user instead of sending WM_CLOSE.
    GuidanceOnly { explanation: String },
    /// Explicitly excluded for safety/security/privilege reasons.
    Excluded(ExcludeReason),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloseTarget {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub name: String,
    pub session_id: u32,
    pub window_title: Option<String>,
    pub private_ws_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseActionOutcome {
    ClosedGracefully,
    StillRunningUserPromptOrRefused,
    IdentityChangedAborted,
    AlreadyExited,
    Failed(String),
}

impl CloseActionOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ClosedGracefully => "Closed gracefully",
            Self::StillRunningUserPromptOrRefused => "Still running (save prompt or declined)",
            Self::IdentityChangedAborted => "Aborted (process identity changed)",
            Self::AlreadyExited => "Already exited",
            Self::Failed(_) => "Request failed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloseItemResult {
    pub target: CloseTarget,
    pub outcome: CloseActionOutcome,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloseVerificationReport {
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub available_before_bytes: u64,
    pub available_after_bytes: u64,
    pub target_private_before_bytes: u64,
    pub target_private_after_bytes: u64,
    pub available_delta_bytes: i64,
    pub private_delta_bytes: i64,
    pub items: Vec<CloseItemResult>,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemorySettings {
    pub history_window_secs: u64,
    pub visible_poll_secs: u64,
    pub hidden_poll_secs: u64,
    /// Exact millisecond polling interval when UI is visible (preserves sub-second and non-integer second intervals such as 500ms or 1500ms).
    #[serde(default)]
    pub visible_poll_ms: Option<u64>,
    /// Exact millisecond polling interval when UI is hidden/minimized.
    #[serde(default)]
    pub hidden_poll_ms: Option<u64>,
    pub alerts: AlertConfig,
    pub dismissed_keys: HashSet<String>,
    pub ignored_process_names: HashSet<String>,
    /// Explicit opt-in consent for optional local companion tab-attribution bridge (default: false).
    #[serde(default)]
    pub tab_attribution_consent: bool,
}

impl MemorySettings {
    /// Minimum safe visible polling interval (250 ms) to prevent busy-looping.
    pub const MIN_POLL_MS: u64 = 250;
    /// Maximum polling interval (60_000 ms).
    pub const MAX_POLL_MS: u64 = 60_000;

    /// Exact visible polling interval in milliseconds (falls back to `visible_poll_secs * 1000` for legacy files).
    pub fn effective_visible_poll_ms(&self) -> u64 {
        self.visible_poll_ms
            .unwrap_or_else(|| self.visible_poll_secs.max(1).saturating_mul(1000))
            .clamp(Self::MIN_POLL_MS, Self::MAX_POLL_MS)
    }

    /// Exact hidden polling interval in milliseconds (falls back to `hidden_poll_secs * 1000` for legacy files).
    pub fn effective_hidden_poll_ms(&self) -> u64 {
        self.hidden_poll_ms
            .unwrap_or_else(|| self.hidden_poll_secs.max(1).saturating_mul(1000))
            .clamp(Self::MIN_POLL_MS, Self::MAX_POLL_MS)
    }
}

impl Default for MemorySettings {
    fn default() -> Self {
        Self {
            history_window_secs: 300,
            visible_poll_secs: 2,
            hidden_poll_secs: 10,
            visible_poll_ms: Some(2000),
            hidden_poll_ms: Some(10_000),
            alerts: AlertConfig::default(),
            dismissed_keys: HashSet::new(),
            ignored_process_names: HashSet::new(),
            tab_attribution_consent: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub breakdown: SystemMemoryBreakdown,
    pub processes: Vec<FlatProcessRow>,
    pub groups: Vec<AppGroupRow>,
    pub findings: Vec<MemoryFinding>,
    pub history: Vec<HistoryPoint>,
    #[serde(default)]
    pub spike_history: Option<SpikeHistorySnapshot>,
    #[serde(default)]
    pub browser_summary: Option<BrowserRuntimeSummary>,
}

impl MemorySnapshot {
    /// Strip transient window titles and browser tab titles in place so persisted snapshots,
    /// legacy reloaded snapshots, default exports, and default agent replies never leak them.
    pub fn sanitize_transient_titles_in_place(&mut self) {
        for p in &mut self.processes {
            p.window_title = None;
            if let Some(ref mut b) = p.browser_attribution {
                b.tab_titles.clear();
            }
        }
        for g in &mut self.groups {
            g.primary_window_title = None;
        }
        if let Some(ref mut bs) = self.browser_summary {
            for tab in &mut bs.tab_integration.tabs {
                tab.title.clear();
            }
        }
    }

    /// Return a cloned snapshot with all transient window titles and browser tab titles removed.
    pub fn redacted_for_persistence(&self) -> Self {
        let mut out = self.clone();
        out.sanitize_transient_titles_in_place();
        out
    }
}

// ============================================================================
// v3.3.4 Browser Process Attribution, Spike Ring Buffer, Recommendations & Force-End Models
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserProcessRole {
    MainBrowser,
    Gpu,
    Utility,
    Renderer,
    Extension,
    Crashpad,
    PluginOrPpapi,
    SharedOrUnknown,
}

impl BrowserProcessRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::MainBrowser => "Main Browser",
            Self::Gpu => "GPU Process",
            Self::Utility => "Utility",
            Self::Renderer => "Renderer / Tab",
            Self::Extension => "Extension",
            Self::Crashpad => "Crashpad",
            Self::PluginOrPpapi => "Plugin",
            Self::SharedOrUnknown => "Shared / Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileAttributionScope {
    VerifiedSingleProfile,
    VerifiedViaTabBridge,
    SharedAcrossProfiles,
    Unknown,
}

impl ProfileAttributionScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::VerifiedSingleProfile => "Verified Profile",
            Self::VerifiedViaTabBridge => "Verified (Tab Bridge)",
            Self::SharedAcrossProfiles => "Shared across profiles",
            Self::Unknown => "Unknown / Unattributed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserProcessAttribution {
    pub browser_family: String,
    pub role: BrowserProcessRole,
    pub utility_sub_service: Option<String>,
    pub profile_dir: Option<String>,
    pub profile_display_name: Option<String>,
    pub profile_scope: ProfileAttributionScope,
    pub extension_name: Option<String>,
    pub tab_titles: Vec<String>,
    pub verified_tab_ids: Vec<String>,
    pub is_shared_or_unknown: bool,
    pub evidence_note: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabActionState {
    Queued,
    Acknowledged,
    Completed,
    Failed,
    Expired,
    Disconnected,
    Unavailable,
}

impl TabActionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Acknowledged => "acknowledged",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Disconnected => "disconnected",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Full identity binding required before executing any verified tab action.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabActionIdentity {
    pub browser_family: String,
    pub browser_instance_id: String,
    pub bridge_epoch: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub profile_display_name: Option<String>,
    pub tab_id: String,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub pid_create_time_100ns: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabBridgeEntry {
    pub tab_id: String,
    pub title: String,
    pub browser_family: String,
    pub profile_display_name: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub browser_instance_id: Option<String>,
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub pid_create_time_100ns: Option<u64>,
    pub discardable: bool,
    pub audible: bool,
    pub pinned: bool,
    pub verified_mapping: bool,
    #[serde(default)]
    pub discarded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabIntegrationCapabilities {
    pub consent_required: bool,
    pub local_companion_protocol_supported: bool,
    #[serde(default)]
    pub consumer_connected: bool,
    #[serde(default)]
    pub actions_supported: bool,
    #[serde(default)]
    pub supported_actions: Vec<String>,
    pub brave_stable_process_api_supported: bool,
    pub remote_debugging_used: bool,
    pub urls_or_secrets_collected: bool,
    pub limitation_note: String,
    pub fallback_guidance: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabIntegrationStatus {
    pub consent_enabled: bool,
    pub bridge_connected: bool,
    #[serde(default)]
    pub consumer_connected: bool,
    #[serde(default)]
    pub actions_supported: bool,
    #[serde(default)]
    pub supported_actions: Vec<String>,
    pub bridge_age_secs: Option<u64>,
    #[serde(default)]
    pub bridge_epoch: Option<String>,
    #[serde(default)]
    pub browser_family: Option<String>,
    #[serde(default)]
    pub browser_instance_id: Option<String>,
    #[serde(default)]
    pub total_tab_count: usize,
    pub verified_tab_count: usize,
    pub tabs: Vec<TabBridgeEntry>,
    pub capabilities: TabIntegrationCapabilities,
    pub status_note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunningBrowserFamilySummary {
    pub browser_family: String,
    pub installed_profile_count: usize,
    pub installed_profile_names: Vec<String>,
    pub running_process_count: usize,
    pub running_private_ws_bytes: u64,
    pub main_count: usize,
    pub gpu_count: usize,
    pub utility_count: usize,
    pub renderer_count: usize,
    pub extension_count: usize,
    pub shared_or_unknown_count: usize,
    pub attributed_profile_names: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserRuntimeSummary {
    pub installed_families: Vec<String>,
    pub installed_only_families: Vec<String>,
    pub running_families: Vec<RunningBrowserFamilySummary>,
    pub tab_integration: TabIntegrationStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpikeKind {
    CpuSpike,
    MemorySpike,
    IoSpike,
    GpuSpike,
    CombinedSpike,
}

impl SpikeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::CpuSpike => "CPU Spike",
            Self::MemorySpike => "Memory Spike",
            Self::IoSpike => "I/O Spike",
            Self::GpuSpike => "GPU Spike",
            Self::CombinedSpike => "Combined Spike",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpikeContributor {
    pub pid: u32,
    pub create_time_100ns: Option<u64>,
    pub name: String,
    pub app_group: String,
    pub browser_role: Option<String>,
    pub profile_name: Option<String>,
    pub private_ws_bytes: u64,
    pub cpu_pct: f64,
    pub io_bytes_per_sec: f64,
    pub gpu_pct: Option<f64>,
    pub still_running: bool,
    pub short_lived: bool,
    pub is_rustyscan_worker: bool,
}

/// Single metric peak strictly bound to the exact sample timestamp and point-in-time contributors
/// observed at that peak (never merged from maxima across different timestamps).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricPeakRecord {
    pub value: f64,
    pub timestamp_unix_ms: u64,
    pub contributors: Vec<SpikeContributor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpikeEvent {
    pub spike_id: String,
    pub kind: SpikeKind,
    pub started_unix_ms: u64,
    pub peak_unix_ms: u64,
    pub ended_unix_ms: u64,
    pub peak_system_in_use_pct: f64,
    pub peak_total_cpu_pct: f64,
    pub peak_io_bytes_per_sec: f64,
    pub peak_gpu_pct: Option<f64>,
    #[serde(default)]
    pub cpu_peak: Option<MetricPeakRecord>,
    #[serde(default)]
    pub memory_peak: Option<MetricPeakRecord>,
    #[serde(default)]
    pub io_peak: Option<MetricPeakRecord>,
    #[serde(default)]
    pub gpu_peak: Option<MetricPeakRecord>,
    pub contributors: Vec<SpikeContributor>,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpikeSamplePoint {
    pub timestamp_unix_ms: u64,
    pub monotonic_ms: u64,
    pub system_in_use_bytes: u64,
    pub system_in_use_pct: f64,
    pub total_cpu_pct: f64,
    pub total_io_bytes_per_sec: f64,
    pub total_gpu_pct: Option<f64>,
    pub sampler_duration_ms: f64,
    pub top_contributors: Vec<SpikeContributor>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SamplerOverheadStats {
    pub last_sample_ms: f64,
    pub avg_sample_ms: f64,
    pub p95_sample_ms: f64,
    pub max_sample_ms: f64,
    pub active_interval_secs: u64,
    #[serde(default)]
    pub active_interval_ms: u64,
    pub paused: bool,
    pub visible_mode: bool,
    pub ring_buffer_entries: usize,
    pub ring_buffer_capacity: usize,
    pub estimated_ring_bytes: u64,
    pub self_private_ws_bytes: Option<u64>,
    pub self_cpu_pct: Option<f64>,
    pub rustyscan_total_private_ws_bytes: u64,
    pub hardware_sensors_note: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SpikeHistorySnapshot {
    pub ring_capacity: usize,
    pub ring_entries: usize,
    pub recent_samples: Vec<SpikeSamplePoint>,
    pub spikes: Vec<SpikeEvent>,
    pub overhead: SamplerOverheadStats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecommendationVerdict {
    Keep,
    Review,
    ConsiderClosing,
}

impl RecommendationVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Keep => "Keep",
            Self::Review => "Review",
            Self::ConsiderClosing => "Consider closing",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkLossRisk {
    Low,
    Medium,
    High,
    Critical,
}

impl WorkLossRisk {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low Risk",
            Self::Medium => "Medium Risk",
            Self::High => "High Risk",
            Self::Critical => "Critical / Protected",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuggestedAction {
    None,
    GracefulClose,
    BrowserTaskManager,
    InspectOrRestart,
    ForceEndWithApproval,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessRecommendation {
    pub verdict: RecommendationVerdict,
    pub risk_level: WorkLossRisk,
    pub summary: String,
    pub factors: Vec<String>,
    pub suggested_action: SuggestedAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceEndRefusalReason {
    SystemOrCritical,
    SecurityOrAntivirus,
    ServiceHost,
    ProtectedProcess,
    ElevatedNoEscalation,
    OtherUserOrSession,
    SelfProcess,
    SharedOrUnknownBrowser,
    MissingOrUnverifiedIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceEndEligibility {
    Eligible {
        affected_work_warning: String,
    },
    Refused {
        reason: ForceEndRefusalReason,
        explanation: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForceEndTarget {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub name: String,
    pub session_id: u32,
    pub owner_id: String,
    pub private_ws_bytes: u64,
    pub affected_work_warning: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForceEndOutcome {
    Terminated,
    AlreadyExited,
    IdentityOrOwnerChangedAborted,
    RefusedByPolicy(String),
    Failed(String),
}

impl ForceEndOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Terminated => "Force-ended",
            Self::AlreadyExited => "Already exited",
            Self::IdentityOrOwnerChangedAborted => "Aborted (PID / start-time / owner changed)",
            Self::RefusedByPolicy(_) => "Refused by safety policy",
            Self::Failed(_) => "Force-end failed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForceEndReport {
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub available_before_bytes: u64,
    pub available_after_bytes: u64,
    pub target_private_before_bytes: u64,
    pub available_delta_bytes: i64,
    pub target: ForceEndTarget,
    pub outcome: ForceEndOutcome,
    pub summary: String,
}

pub fn format_bytes_human(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= 1024 {
        format!("{:.0} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_signed_bytes_human(delta: i64) -> String {
    let sign = if delta > 0 {
        "+"
    } else if delta < 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}", format_bytes_human(delta.unsigned_abs()))
}
