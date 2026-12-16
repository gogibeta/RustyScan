//! Evidence-based browser process role, profile display name, installed-vs-running,
//! and optional local consent-based tab attribution & companion action protocol.
//!
//! Privacy & Honesty Invariants:
//! - Raw command lines are NEVER retained, persisted, or exported; only structured
//!   sanitized flags (`--type`, `--utility-sub-type`, `--extension-process`,
//!   `--profile-directory`, `--user-data-dir`) are parsed transiently in memory.
//! - One launch flag on a main browser process NEVER stamps every child process
//!   (GPU, Utility, and multi-profile Renderers are explicitly marked `SharedOrUnknown`).
//! - Remote debugging (`--remote-debugging-port` / CDP) is NEVER enabled or queried.
//! - Browser URLs, cookies, passwords, and history are NEVER read or collected.
//! - Optional local tab attribution requires explicit user consent and feature-detects
//!   stable Brave/Chromium limitations (`chrome.processes` unavailable on stable builds).
//! - Tab actions NEVER report `executed: true` on queue write alone; completion requires
//!   an active local companion consumer, strict identity binding (family, browser instance,
//!   non-empty epoch, unique tab ID, profile, and PID create time where applicable),
//!   a fresh matching receipt, AND independent post-action snapshot verification.

use crate::browser_core::{
    file_mtime_unix_ms, inspect_chromium_metadata_lightweight, BrowserMetadataFsStats,
};
use crate::data_root::{acquire_file_lock, now_unix_ms, read_typed_in, write_typed_in};
use crate::memory_core::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const TAB_BRIDGE_SNAPSHOT_FILE: &str = "tab_bridge_snapshot.json";
pub const TAB_BRIDGE_ACTION_QUEUE_FILE: &str = "tab_bridge_actions.json";
pub const TAB_BRIDGE_RECEIPTS_FILE: &str = "tab_bridge_receipts.json";
pub const TAB_BRIDGE_LOCK_NAME: &str = "tab_bridge";
pub const TAB_BRIDGE_MAX_AGE_SECS: u64 = 15;
pub const TAB_BRIDGE_MAX_FUTURE_SKEW_MS: u64 = 5_000;
pub const TAB_ACTION_DEFAULT_WAIT_MS: u64 = 1_500;
pub const TAB_ACTION_FALLBACK_GUIDANCE: &str =
    "Press Shift+Esc inside Brave/Chrome/Edge to open the browser's built-in Task Manager for exact per-tab RAM, PID inspection, and tab closing.";

static TAB_ACTION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Transiently parsed structural browser flags (never serialized or retained as raw argv).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SanitizedBrowserFlags {
    pub process_type: Option<String>,
    pub utility_sub_type: Option<String>,
    pub is_extension_process: bool,
    pub profile_directory_flag: Option<String>,
    pub user_data_dir_flag: Option<String>,
    pub extension_id_flag: Option<String>,
}

/// Parse structural Chromium/Firefox process flags from raw argv tokens in memory,
/// immediately discarding URLs, tokens, auth arguments, and unrelated parameters.
pub fn parse_sanitized_browser_flags_from_args<I, S>(args: I) -> SanitizedBrowserFlags
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = SanitizedBrowserFlags::default();
    let mut iter = args.into_iter().peekable();
    // Skip argv[0] (executable path)
    let _ = iter.next();

    while let Some(raw) = iter.next() {
        let tok = raw.as_ref().trim();
        if tok == "--extension-process" {
            out.is_extension_process = true;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--type=") {
            out.process_type = Some(val.trim().to_ascii_lowercase());
            continue;
        }
        if tok == "--type" {
            if let Some(next) = iter.next() {
                out.process_type = Some(next.as_ref().trim().to_ascii_lowercase());
            }
            continue;
        }
        if let Some(val) = tok.strip_prefix("--utility-sub-type=") {
            out.utility_sub_type = Some(val.trim().to_string());
            continue;
        }
        if let Some(val) = tok.strip_prefix("--profile-directory=") {
            let v = val.trim_matches('"').trim().to_string();
            if !v.is_empty() && !v.contains("..") {
                out.profile_directory_flag = Some(v);
            }
            continue;
        }
        if tok == "--profile-directory" {
            if let Some(next) = iter.next() {
                let v = next.as_ref().trim_matches('"').trim().to_string();
                if !v.is_empty() && !v.contains("..") {
                    out.profile_directory_flag = Some(v);
                }
            }
            continue;
        }
        if let Some(val) = tok.strip_prefix("--user-data-dir=") {
            let v = val.trim_matches('"').trim().to_string();
            if !v.is_empty() {
                out.user_data_dir_flag = Some(v);
            }
            continue;
        }
        if tok == "--user-data-dir" {
            if let Some(next) = iter.next() {
                let v = next.as_ref().trim_matches('"').trim().to_string();
                if !v.is_empty() {
                    out.user_data_dir_flag = Some(v);
                }
            }
            continue;
        }
        if let Some(val) = tok.strip_prefix("--extension-id=") {
            let v = val.trim().to_ascii_lowercase();
            if v.len() == 32 && v.bytes().all(|b| b.is_ascii_lowercase()) {
                out.extension_id_flag = Some(v);
            }
        }
    }
    out
}

/// Split a Windows command-line string into tokens (handling double quotes) strictly in memory.
pub fn parse_sanitized_browser_flags_from_cmdline(cmdline: &str) -> SanitizedBrowserFlags {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    parse_sanitized_browser_flags_from_args(tokens)
}

/// Identify a known browser family from executable base name.
pub fn detect_browser_family_from_exe(exe_name: &str) -> Option<&'static str> {
    let low = exe_name.to_ascii_lowercase();
    let base = low.strip_suffix(".exe").unwrap_or(&low);
    match base {
        "brave" | "brave-browser" => Some("Brave"),
        "chrome" | "google-chrome" => Some("Chrome"),
        "msedge" => Some("Edge"),
        "vivaldi" => Some("Vivaldi"),
        "chromium" => Some("Chromium"),
        "firefox" => Some("Firefox"),
        "opera" => Some("Opera"),
        _ => None,
    }
}

/// Verified profile metadata discovered strictly via lightweight `Local State` / `Preferences`
/// reads (ZERO recursive cache walks during memory sampling!).
#[derive(Clone, Debug, Default)]
pub struct VerifiedBrowserCatalog {
    /// family -> (profile_dir_lower -> display_name)
    pub profile_names: HashMap<String, HashMap<String, String>>,
    /// family -> (extension_id_lower -> display_name)
    pub extension_names: HashMap<String, HashMap<String, String>>,
    /// family -> total installed profile count
    pub installed_profile_counts: HashMap<String, usize>,
    /// family -> sorted list of installed display names
    pub installed_profile_display_names: HashMap<String, Vec<String>>,
    /// Instrumentation counters proving zero cache directory walks during discovery.
    pub fs_stats: BrowserMetadataFsStats,
}

#[derive(Clone, Debug)]
struct CachedRootMetadata {
    fetched_unix_ms: u64,
    local_state_mtime_unix_ms: Option<u64>,
    profile_names: HashMap<String, String>,
    extension_names: HashMap<String, String>,
    installed_profile_count: usize,
    installed_profile_display_names: Vec<String>,
}

/// TTL + `Local State` mtime cache for lightweight browser metadata discovery.
/// Prevents repeated filesystem work during routine memory sampling (visible, hidden, paused,
/// watch monitor, and CLI) while performing ZERO cache directory walks.
#[derive(Clone, Debug, Default)]
pub struct VerifiedBrowserCatalogCache {
    ttl_ms: u64,
    entries: HashMap<String, CachedRootMetadata>,
    pub total_cache_hits: u64,
    pub total_refreshes: u64,
}

impl VerifiedBrowserCatalogCache {
    pub const DEFAULT_TTL_MS: u64 = 60_000;

    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms: ttl_ms.max(1_000),
            entries: HashMap::new(),
            total_cache_hits: 0,
            total_refreshes: 0,
        }
    }

    /// Load lightweight metadata for an explicit Chromium `User Data` root, reusing cached
    /// metadata whenever TTL has not expired AND `Local State` mtime has not changed.
    pub fn load_explicit_into(
        &mut self,
        catalog: &mut VerifiedBrowserCatalog,
        family_label: &str,
        user_data_root: &Path,
        now_ms: u64,
    ) {
        let key = format!("{}::{}", family_label, user_data_root.to_string_lossy());
        let cur_mtime = file_mtime_unix_ms(&user_data_root.join("Local State"));
        if let Some(ent) = self.entries.get(&key) {
            let within_ttl = now_ms.saturating_sub(ent.fetched_unix_ms) < self.ttl_ms;
            if within_ttl && ent.local_state_mtime_unix_ms == cur_mtime {
                self.total_cache_hits += 1;
                catalog.fs_stats.cache_hits += 1;
                catalog
                    .profile_names
                    .entry(family_label.to_string())
                    .or_default()
                    .extend(ent.profile_names.clone());
                catalog
                    .extension_names
                    .entry(family_label.to_string())
                    .or_default()
                    .extend(ent.extension_names.clone());
                catalog
                    .installed_profile_counts
                    .insert(family_label.to_string(), ent.installed_profile_count);
                catalog.installed_profile_display_names.insert(
                    family_label.to_string(),
                    ent.installed_profile_display_names.clone(),
                );
                return;
            }
        }

        self.total_refreshes += 1;
        if let Some(meta) = inspect_chromium_metadata_lightweight(family_label, user_data_root) {
            catalog.fs_stats.root_dir_reads += meta.fs_stats.root_dir_reads;
            catalog.fs_stats.local_state_reads += meta.fs_stats.local_state_reads;
            catalog.fs_stats.preferences_reads += meta.fs_stats.preferences_reads;
            catalog.fs_stats.cache_dirs_walked += meta.fs_stats.cache_dirs_walked;
            catalog.fs_stats.cache_entries_visited += meta.fs_stats.cache_entries_visited;

            catalog
                .profile_names
                .entry(family_label.to_string())
                .or_default()
                .extend(meta.profile_names.clone());
            catalog
                .extension_names
                .entry(family_label.to_string())
                .or_default()
                .extend(meta.extension_names.clone());
            catalog
                .installed_profile_counts
                .insert(family_label.to_string(), meta.installed_profile_count);
            catalog.installed_profile_display_names.insert(
                family_label.to_string(),
                meta.installed_profile_display_names.clone(),
            );

            self.entries.insert(
                key,
                CachedRootMetadata {
                    fetched_unix_ms: now_ms,
                    local_state_mtime_unix_ms: meta.local_state_mtime_unix_ms,
                    profile_names: meta.profile_names,
                    extension_names: meta.extension_names,
                    installed_profile_count: meta.installed_profile_count,
                    installed_profile_display_names: meta.installed_profile_display_names,
                },
            );
        }
    }

    pub fn load_host_installed_browsers(
        &mut self,
        isolated: bool,
        audit: Option<&crate::data_root::IsolationAuditCounters>,
    ) -> VerifiedBrowserCatalog {
        #[allow(unused_mut)]
        let mut cat = VerifiedBrowserCatalog::default();
        if isolated || crate::data_root::is_env_test_mode() {
            if let Some(a) = audit {
                a.record_isolated_guard();
            }
            return cat;
        }
        #[cfg(windows)]
        {
            let now_ms = now_unix_ms();
            if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                let roots = [
                    (
                        "Brave",
                        local
                            .join("BraveSoftware")
                            .join("Brave-Browser")
                            .join("User Data"),
                    ),
                    (
                        "Chrome",
                        local.join("Google").join("Chrome").join("User Data"),
                    ),
                    (
                        "Edge",
                        local.join("Microsoft").join("Edge").join("User Data"),
                    ),
                    ("Vivaldi", local.join("Vivaldi").join("User Data")),
                    ("Chromium", local.join("Chromium").join("User Data")),
                ];
                for (label, root) in roots {
                    let mut profiles_read = 0u64;
                    if root.is_dir() {
                        self.load_explicit_into(&mut cat, label, &root, now_ms);
                        profiles_read = cat
                            .installed_profile_counts
                            .get(label)
                            .copied()
                            .unwrap_or(0) as u64;
                    }
                    if let Some(a) = audit {
                        a.record_browser_root_probe(profiles_read);
                    }
                }
            }
        }
        cat
    }
}

static HOST_BROWSER_CATALOG_CACHE: std::sync::OnceLock<
    std::sync::Mutex<VerifiedBrowserCatalogCache>,
> = std::sync::OnceLock::new();

impl VerifiedBrowserCatalog {
    /// Load verified profile & extension display names from an explicit Chromium `User Data` root
    /// using lightweight metadata-only discovery (ZERO cache walks!).
    pub fn load_from_explicit_root(&mut self, family_label: &str, user_data_root: &Path) {
        if let Some(meta) = inspect_chromium_metadata_lightweight(family_label, user_data_root) {
            self.fs_stats.root_dir_reads += meta.fs_stats.root_dir_reads;
            self.fs_stats.local_state_reads += meta.fs_stats.local_state_reads;
            self.fs_stats.preferences_reads += meta.fs_stats.preferences_reads;
            self.fs_stats.cache_dirs_walked += meta.fs_stats.cache_dirs_walked;
            self.fs_stats.cache_entries_visited += meta.fs_stats.cache_entries_visited;

            self.profile_names
                .entry(family_label.to_string())
                .or_default()
                .extend(meta.profile_names);
            self.extension_names
                .entry(family_label.to_string())
                .or_default()
                .extend(meta.extension_names);
            self.installed_profile_counts
                .insert(family_label.to_string(), meta.installed_profile_count);
            self.installed_profile_display_names.insert(
                family_label.to_string(),
                meta.installed_profile_display_names,
            );
        }
    }

    /// Discover installed Chromium browser profiles on Windows when NOT isolated, using the
    /// process-wide TTL + mtime lightweight metadata cache (ZERO cache walks, ZERO host probes when isolated!).
    pub fn load_host_installed_browsers(
        isolated: bool,
        audit: Option<&crate::data_root::IsolationAuditCounters>,
    ) -> Self {
        if isolated || crate::data_root::is_env_test_mode() {
            if let Some(a) = audit {
                a.record_isolated_guard();
            }
            return Self::default();
        }
        let cache = HOST_BROWSER_CATALOG_CACHE.get_or_init(|| {
            std::sync::Mutex::new(VerifiedBrowserCatalogCache::new(
                VerifiedBrowserCatalogCache::DEFAULT_TTL_MS,
            ))
        });
        match cache.lock() {
            Ok(mut guard) => guard.load_host_installed_browsers(isolated, audit),
            Err(poisoned) => poisoned
                .into_inner()
                .load_host_installed_browsers(isolated, audit),
        }
    }
}

/// Optional local consent-based companion tab snapshot stored in `data_dir/tab_bridge_snapshot.json`.
/// Never contains URLs, cookies, or secrets — only tab IDs, transient titles (stripped on snapshot persistence),
/// browser family, instance identity, profile display name, optional OS PID + creation time, and safe flags.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocalTabBridgeSnapshot {
    pub updated_unix_ms: u64,
    pub bridge_epoch: String,
    pub browser_family: String,
    #[serde(default)]
    pub browser_instance_id: String,
    pub browser_channel: String,
    #[serde(default)]
    pub main_pid: Option<u32>,
    #[serde(default)]
    pub main_create_time_100ns: Option<u64>,
    pub process_api_available: bool,
    /// True ONLY when a real local companion consumer is actively polling and heartbeating.
    #[serde(default)]
    pub consumer_active: bool,
    #[serde(default)]
    pub consumer_heartbeat_unix_ms: Option<u64>,
    #[serde(default)]
    pub consumer_id: Option<String>,
    /// Actions explicitly supported by the connected local companion consumer (e.g. `["discard", "close"]`).
    #[serde(default)]
    pub supported_actions: Vec<String>,
    pub tabs: Vec<TabBridgeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabBridgeActionRequest {
    pub action_id: String,
    pub requested_unix_ms: u64,
    #[serde(default)]
    pub expires_unix_ms: u64,
    pub tab_id: String,
    pub bridge_epoch: String,
    pub browser_family: String,
    #[serde(default)]
    pub browser_instance_id: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub profile_display_name: Option<String>,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub pid_create_time_100ns: Option<u64>,
    pub action: String, // "discard" | "close"
    pub state: TabActionState,
    pub status: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabBridgeActionReceipt {
    pub action_id: String,
    pub tab_id: String,
    pub bridge_epoch: String,
    pub browser_family: String,
    pub browser_instance_id: String,
    pub consumer_id: String,
    pub state: TabActionState,
    pub updated_unix_ms: u64,
    #[serde(default)]
    pub observed_tab_absent: bool,
    #[serde(default)]
    pub observed_tab_discarded: bool,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabActionExecutionResult {
    /// True ONLY when the companion returned `Completed` AND independent post-action snapshot verification passed.
    pub executed: bool,
    pub state: TabActionState,
    pub independently_verified: bool,
    pub request: Option<TabBridgeActionRequest>,
    pub receipt: Option<TabBridgeActionReceipt>,
    pub message: String,
    pub fallback_guidance: String,
}

#[derive(Clone, Debug)]
pub enum TabCompanionHandlerOutcome {
    /// Companion discarded the tab (updated live state).
    Discarded { message: String },
    /// Companion closed the tab (removed from live state).
    Closed { message: String },
    /// Companion acknowledged but has not finished yet.
    Acknowledged { message: String },
    /// Companion rejected or failed to execute the action.
    Failed { message: String },
}

fn is_timestamp_fresh(ts_ms: u64, now_ms: u64, max_age_secs: u64) -> Result<u64, &'static str> {
    if ts_ms == 0 {
        return Err("missing_timestamp");
    }
    if ts_ms > now_ms.saturating_add(TAB_BRIDGE_MAX_FUTURE_SKEW_MS) {
        return Err("future_dated");
    }
    let age_secs = now_ms.saturating_sub(ts_ms) / 1000;
    if age_secs > max_age_secs {
        return Err("stale");
    }
    Ok(age_secs)
}

fn effective_instance_id<'a>(snap: &'a LocalTabBridgeSnapshot, tab: &'a TabBridgeEntry) -> &'a str {
    tab.browser_instance_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(snap.browser_instance_id.as_str())
}

fn tab_identity_key(
    snap: &LocalTabBridgeSnapshot,
    tab: &TabBridgeEntry,
) -> (String, String, String) {
    (
        tab.browser_family.to_ascii_lowercase(),
        effective_instance_id(snap, tab).to_ascii_lowercase(),
        tab.tab_id.trim().to_string(),
    )
}

fn duplicate_tab_ids(tabs: &[TabBridgeEntry]) -> BTreeSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for t in tabs {
        let key = t.tab_id.trim().to_string();
        if !key.is_empty() {
            *counts.entry(key).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .filter_map(|(k, c)| if c > 1 { Some(k) } else { None })
        .collect()
}

fn is_consumer_live(snap: &LocalTabBridgeSnapshot, now_ms: u64) -> bool {
    if !snap.consumer_active {
        return false;
    }
    let Some(hb) = snap.consumer_heartbeat_unix_ms else {
        return false;
    };
    is_timestamp_fresh(hb, now_ms, TAB_BRIDGE_MAX_AGE_SECS).is_ok()
}

fn normalized_supported_actions(snap: &LocalTabBridgeSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for a in &snap.supported_actions {
        let low = a.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "discard" | "close") && !out.contains(&low) {
            out.push(low);
        }
    }
    out
}

/// Detect real tab integration capabilities and status for the local host.
/// Strictly distinguishes total tabs vs genuinely verified non-ambiguous tabs,
/// rejects future-dated or epoch-less snapshots, and reports companion action
/// availability honestly.
pub fn inspect_tab_integration(data_dir: &Path, consent_enabled: bool) -> TabIntegrationStatus {
    let now_ms = now_unix_ms();
    let base_caps = TabIntegrationCapabilities {
        consent_required: true,
        local_companion_protocol_supported: true,
        consumer_connected: false,
        actions_supported: false,
        supported_actions: Vec::new(),
        brave_stable_process_api_supported: false,
        remote_debugging_used: false,
        urls_or_secrets_collected: false,
        limitation_note: "Stable Brave/Chromium does not expose chrome.processes (dev-channel only), so exact per-tab OS PID mapping is unavailable without an opted-in browser channel/API. RustyScan never enables remote debugging (--remote-debugging-port) and never collects URLs, cookies, or secrets.".into(),
        fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
    };

    if !consent_enabled {
        return TabIntegrationStatus {
            consent_enabled: false,
            bridge_connected: false,
            consumer_connected: false,
            actions_supported: false,
            supported_actions: Vec::new(),
            bridge_age_secs: None,
            bridge_epoch: None,
            browser_family: None,
            browser_instance_id: None,
            total_tab_count: 0,
            verified_tab_count: 0,
            tabs: Vec::new(),
            capabilities: base_caps,
            status_note: "Optional local tab bridge is disabled (opt-in consent required). Showing verified OS process roles only.".into(),
        };
    }

    if let Some(snap) = read_typed_in::<LocalTabBridgeSnapshot>(data_dir, TAB_BRIDGE_SNAPSHOT_FILE)
    {
        // Validate epoch, family, and timestamp (reject future-dated or empty-epoch snapshots!).
        if snap.bridge_epoch.trim().is_empty() || snap.browser_family.trim().is_empty() {
            return TabIntegrationStatus {
                consent_enabled: true,
                bridge_connected: false,
                consumer_connected: false,
                actions_supported: false,
                supported_actions: Vec::new(),
                bridge_age_secs: None,
                bridge_epoch: None,
                browser_family: None,
                browser_instance_id: None,
                total_tab_count: 0,
                verified_tab_count: 0,
                tabs: Vec::new(),
                capabilities: base_caps,
                status_note: "Local tab bridge snapshot rejected (missing bridge_epoch or browser_family). Use Shift+Esc inside the browser.".into(),
            };
        }

        match is_timestamp_fresh(snap.updated_unix_ms, now_ms, TAB_BRIDGE_MAX_AGE_SECS) {
            Err("future_dated") => {
                return TabIntegrationStatus {
                    consent_enabled: true,
                    bridge_connected: false,
                    consumer_connected: false,
                    actions_supported: false,
                    supported_actions: Vec::new(),
                    bridge_age_secs: None,
                    bridge_epoch: None,
                    browser_family: None,
                    browser_instance_id: None,
                    total_tab_count: 0,
                    verified_tab_count: 0,
                    tabs: Vec::new(),
                    capabilities: base_caps,
                    status_note: "Local tab bridge snapshot rejected (future-dated timestamp exceeds allowed clock skew). Use Shift+Esc inside the browser.".into(),
                };
            }
            Err(_) => {
                let age_secs = now_ms.saturating_sub(snap.updated_unix_ms) / 1000;
                return TabIntegrationStatus {
                    consent_enabled: true,
                    bridge_connected: false,
                    consumer_connected: false,
                    actions_supported: false,
                    supported_actions: Vec::new(),
                    bridge_age_secs: Some(age_secs),
                    bridge_epoch: None,
                    browser_family: Some(snap.browser_family),
                    browser_instance_id: None,
                    total_tab_count: 0,
                    verified_tab_count: 0,
                    tabs: Vec::new(),
                    capabilities: base_caps,
                    status_note: format!(
                        "Consent enabled, but local tab bridge snapshot is stale ({age_secs}s old > {TAB_BRIDGE_MAX_AGE_SECS}s TTL). Use Shift+Esc in the browser or refresh the companion bridge."
                    ),
                };
            }
            Ok(age_secs) => {
                let dups = duplicate_tab_ids(&snap.tabs);
                let total_tab_count = snap.tabs.len();
                // Count ONLY tabs with verified_mapping=true, non-empty unique tab_id, and matching browser family.
                let mut seen_keys = BTreeSet::new();
                let mut verified_tab_count = 0usize;
                for t in &snap.tabs {
                    let tid = t.tab_id.trim();
                    if t.verified_mapping
                        && !tid.is_empty()
                        && !dups.contains(tid)
                        && t.browser_family.eq_ignore_ascii_case(&snap.browser_family)
                        && seen_keys.insert(tab_identity_key(&snap, t))
                    {
                        verified_tab_count += 1;
                    }
                }
                let pid_mapped = snap
                    .tabs
                    .iter()
                    .filter(|t| {
                        t.verified_mapping
                            && t.os_pid.is_some()
                            && t.pid_create_time_100ns.is_some()
                    })
                    .count();
                let consumer_connected = is_consumer_live(&snap, now_ms);
                let supported_actions = if consumer_connected {
                    normalized_supported_actions(&snap)
                } else {
                    Vec::new()
                };
                let actions_supported = consumer_connected && !supported_actions.is_empty();
                let mut caps = base_caps;
                caps.consumer_connected = consumer_connected;
                caps.actions_supported = actions_supported;
                caps.supported_actions = supported_actions.clone();
                caps.brave_stable_process_api_supported = snap.process_api_available;

                let status_note = if actions_supported {
                    format!(
                        "Connected to local consented {} companion bridge ({verified_tab_count}/{total_tab_count} verified tabs, {pid_mapped} with verified PID+create_time; active consumer supports {}).",
                        snap.browser_family,
                        supported_actions.join(", ")
                    )
                } else {
                    format!(
                        "Read-only {} tab snapshot ({verified_tab_count}/{total_tab_count} verified tabs). No active local companion consumer is connected; tab discard/close actions are disabled — use Shift+Esc in the browser.",
                        snap.browser_family
                    )
                };

                return TabIntegrationStatus {
                    consent_enabled: true,
                    bridge_connected: true,
                    consumer_connected,
                    actions_supported,
                    supported_actions,
                    bridge_age_secs: Some(age_secs),
                    bridge_epoch: Some(snap.bridge_epoch),
                    browser_family: Some(snap.browser_family),
                    browser_instance_id: if snap.browser_instance_id.trim().is_empty() {
                        None
                    } else {
                        Some(snap.browser_instance_id)
                    },
                    total_tab_count,
                    verified_tab_count,
                    tabs: snap.tabs,
                    capabilities: caps,
                    status_note,
                };
            }
        }
    }

    TabIntegrationStatus {
        consent_enabled: true,
        bridge_connected: false,
        consumer_connected: false,
        actions_supported: false,
        supported_actions: Vec::new(),
        bridge_age_secs: None,
        bridge_epoch: None,
        browser_family: None,
        browser_instance_id: None,
        total_tab_count: 0,
        verified_tab_count: 0,
        tabs: Vec::new(),
        capabilities: base_caps,
        status_note: "Consent enabled, waiting for optional local companion bridge. Tab actions are unavailable until a local companion consumer connects; use Shift+Esc inside the browser.".into(),
    }
}

/// Build a `TabActionIdentity` from an active `TabIntegrationStatus` and a specific `TabBridgeEntry`.
pub fn build_tab_action_identity(
    status: &TabIntegrationStatus,
    tab: &TabBridgeEntry,
) -> Option<TabActionIdentity> {
    let epoch = status.bridge_epoch.as_deref()?.trim();
    if epoch.is_empty() {
        return None;
    }
    let inst = tab
        .browser_instance_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            status
                .browser_instance_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })?;
    if tab.tab_id.trim().is_empty() || tab.browser_family.trim().is_empty() {
        return None;
    }
    Some(TabActionIdentity {
        browser_family: tab.browser_family.clone(),
        browser_instance_id: inst.to_string(),
        bridge_epoch: epoch.to_string(),
        profile_id: tab.profile_id.clone(),
        profile_display_name: tab.profile_display_name.clone(),
        tab_id: tab.tab_id.clone(),
        os_pid: tab.os_pid,
        pid_create_time_100ns: tab.pid_create_time_100ns,
    })
}

/// Strictly validate identity & execute a verified tab action via an active local companion consumer,
/// waiting up to `wait_timeout_ms` for an authentic companion receipt AND independently verifying
/// the post-action state change in `tab_bridge_snapshot.json`.
///
/// Guarantees:
/// - Rejects empty `bridge_epoch`, empty `browser_instance_id`, empty `browser_family`, or empty `tab_id`.
/// - Rejects missing/stale/future-dated snapshots, absent/disconnected companion consumers, and unsupported actions.
/// - Rejects browser restarts (changed `browser_instance_id` or `bridge_epoch`), ambiguous duplicate `tab_id`,
///   mismatched profile, or mismatched `os_pid` / `pid_create_time_100ns`.
/// - NEVER returns `executed: true` unless the companion returns `TabActionState::Completed` AND
///   the post-action snapshot independently confirms the tab was discarded or closed!
pub fn execute_verified_tab_action_strict(
    data_dir: &Path,
    consent_enabled: bool,
    identity: &TabActionIdentity,
    action: &str,
    wait_timeout_ms: u64,
) -> Result<TabActionExecutionResult, String> {
    let fail = |state: TabActionState, msg: String| -> Result<TabActionExecutionResult, String> {
        Err(format!("[{}] {}", state.as_str(), msg))
    };

    if !matches!(action, "discard" | "close") {
        return fail(
            TabActionState::Unavailable,
            format!("Unsupported tab action '{action}' (expected 'discard' or 'close')."),
        );
    }
    if !consent_enabled {
        return fail(
            TabActionState::Unavailable,
            format!("Local tab integration consent is disabled. {TAB_ACTION_FALLBACK_GUIDANCE}"),
        );
    }
    if identity.bridge_epoch.trim().is_empty() {
        return fail(
            TabActionState::Failed,
            "Refusing tab action: non-empty bridge_epoch is required (never bypass epoch binding)."
                .into(),
        );
    }
    if identity.browser_instance_id.trim().is_empty() {
        return fail(
            TabActionState::Failed,
            "Refusing tab action: non-empty browser_instance_id is required to detect browser restarts.".into(),
        );
    }
    if identity.browser_family.trim().is_empty() || identity.tab_id.trim().is_empty() {
        return fail(
            TabActionState::Failed,
            "Refusing tab action: browser_family and tab_id are required.".into(),
        );
    }

    // Live pre-action recheck of snapshot & consumer heartbeat
    let now_ms = now_unix_ms();
    let Some(snap) = read_typed_in::<LocalTabBridgeSnapshot>(data_dir, TAB_BRIDGE_SNAPSHOT_FILE)
    else {
        return Ok(TabActionExecutionResult {
            executed: false,
            state: TabActionState::Unavailable,
            independently_verified: false,
            request: None,
            receipt: None,
            message: "No local companion tab bridge snapshot is connected.".into(),
            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
        });
    };

    match is_timestamp_fresh(snap.updated_unix_ms, now_ms, TAB_BRIDGE_MAX_AGE_SECS) {
        Err("future_dated") => {
            return fail(
                TabActionState::Disconnected,
                "Tab bridge snapshot has a future-dated timestamp; refusing untrusted tab action."
                    .into(),
            );
        }
        Err(_) => {
            let age_secs = now_ms.saturating_sub(snap.updated_unix_ms) / 1000;
            return fail(
                TabActionState::Expired,
                format!("Tab bridge snapshot is stale ({age_secs}s old); refusing unverified tab action."),
            );
        }
        Ok(_) => {}
    }

    if !is_consumer_live(&snap, now_ms) {
        return Ok(TabActionExecutionResult {
            executed: false,
            state: TabActionState::Unavailable,
            independently_verified: false,
            request: None,
            receipt: None,
            message: "No active local companion consumer is running (read-only snapshot only). Tab actions are disabled until a local companion consumer connects.".into(),
            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
        });
    }
    let supported = normalized_supported_actions(&snap);
    if !supported.iter().any(|a| a == action) {
        return Ok(TabActionExecutionResult {
            executed: false,
            state: TabActionState::Unavailable,
            independently_verified: false,
            request: None,
            receipt: None,
            message: format!(
                "Connected companion consumer does not advertise support for action '{action}'."
            ),
            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
        });
    }

    // Strict browser family, instance ID, and epoch verification (catches restarts!)
    if !snap
        .browser_family
        .eq_ignore_ascii_case(&identity.browser_family)
    {
        return fail(
            TabActionState::Failed,
            format!(
                "Browser family mismatch: expected '{}', live bridge reports '{}'.",
                identity.browser_family, snap.browser_family
            ),
        );
    }
    if snap.bridge_epoch != identity.bridge_epoch {
        return fail(
            TabActionState::Expired,
            "Tab bridge epoch changed since plan/preview; re-plan before approving.".into(),
        );
    }
    if snap.browser_instance_id.trim().is_empty()
        || snap.browser_instance_id != identity.browser_instance_id
    {
        return fail(
            TabActionState::Disconnected,
            "Browser instance changed (browser restarted between preview and action); refusing stale tab action.".into(),
        );
    }

    // Reject duplicate / ambiguous tab IDs
    let matching_tabs: Vec<&TabBridgeEntry> = snap
        .tabs
        .iter()
        .filter(|t| t.tab_id == identity.tab_id)
        .collect();
    if matching_tabs.is_empty() {
        return fail(
            TabActionState::Expired,
            format!(
                "Tab ID '{}' is no longer present in the live companion bridge.",
                identity.tab_id
            ),
        );
    }
    if matching_tabs.len() > 1 {
        return fail(
            TabActionState::Failed,
            format!(
                "Ambiguous tab identity: '{}' appeared {} times in the bridge snapshot; refusing action.",
                identity.tab_id,
                matching_tabs.len()
            ),
        );
    }
    let tab = matching_tabs[0];
    if !tab.verified_mapping {
        return fail(
            TabActionState::Failed,
            format!(
                "Tab '{}' lacks a verified companion mapping.",
                identity.tab_id
            ),
        );
    }
    if !tab
        .browser_family
        .eq_ignore_ascii_case(&identity.browser_family)
    {
        return fail(
            TabActionState::Failed,
            "Tab browser_family disagrees with live snapshot family.".into(),
        );
    }
    let tab_inst = effective_instance_id(&snap, tab);
    if tab_inst != identity.browser_instance_id {
        return fail(
            TabActionState::Disconnected,
            "Tab browser_instance_id changed since preview.".into(),
        );
    }
    if let Some(ref exp_prof_id) = identity.profile_id {
        if tab.profile_id.as_deref() != Some(exp_prof_id.as_str()) {
            return fail(
                TabActionState::Failed,
                "Tab profile_id changed since preview; refusing action.".into(),
            );
        }
    }
    if let Some(ref exp_prof_name) = identity.profile_display_name {
        if tab.profile_display_name.as_deref() != Some(exp_prof_name.as_str()) {
            return fail(
                TabActionState::Failed,
                "Tab profile_display_name changed since preview; refusing action.".into(),
            );
        }
    }
    if let Some(exp_pid) = identity.os_pid {
        if tab.os_pid != Some(exp_pid) {
            return fail(
                TabActionState::Failed,
                format!(
                    "Tab OS PID changed (expected {exp_pid}, got {:?}); refusing action.",
                    tab.os_pid
                ),
            );
        }
        if let Some(exp_ct) = identity.pid_create_time_100ns {
            if tab.pid_create_time_100ns != Some(exp_ct) {
                return fail(
                    TabActionState::Failed,
                    "Tab PID creation time changed (PID reused); refusing action.".into(),
                );
            }
        }
    }
    if action == "discard" && (!tab.discardable || tab.discarded) {
        return fail(
            TabActionState::Failed,
            format!(
                "Tab '{}' is currently non-discardable or already discarded.",
                identity.tab_id
            ),
        );
    }

    // Queue the action request under file lock
    let req_ts = now_unix_ms();
    let seq = TAB_ACTION_SEQ.fetch_add(1, Ordering::Relaxed);
    let action_id = format!("tabact-{req_ts}-{}-{seq}", std::process::id());
    let req = TabBridgeActionRequest {
        action_id: action_id.clone(),
        requested_unix_ms: req_ts,
        expires_unix_ms: req_ts.saturating_add(wait_timeout_ms.max(250)),
        tab_id: tab.tab_id.clone(),
        bridge_epoch: snap.bridge_epoch.clone(),
        browser_family: snap.browser_family.clone(),
        browser_instance_id: snap.browser_instance_id.clone(),
        profile_id: tab.profile_id.clone(),
        profile_display_name: tab.profile_display_name.clone(),
        os_pid: tab.os_pid,
        pid_create_time_100ns: tab.pid_create_time_100ns,
        action: action.to_string(),
        state: TabActionState::Queued,
        status: TabActionState::Queued.as_str().into(),
        detail: "Queued for active local companion consumer; awaiting receipt and post-action verification.".into(),
    };

    {
        let _lock = acquire_file_lock(data_dir, TAB_BRIDGE_LOCK_NAME, 1_500)
            .ok_or_else(|| "Timed out acquiring tab bridge lock for queuing action.".to_string())?;
        let mut queue: Vec<TabBridgeActionRequest> =
            read_typed_in(data_dir, TAB_BRIDGE_ACTION_QUEUE_FILE).unwrap_or_default();
        queue.push(req.clone());
        if queue.len() > 64 {
            let drop_n = queue.len() - 64;
            queue.drain(0..drop_n);
        }
        write_typed_in(data_dir, TAB_BRIDGE_ACTION_QUEUE_FILE, &queue)
            .map_err(|e| format!("Failed writing tab bridge queue: {e}"))?;
    }

    // Wait up to `wait_timeout_ms` for an authentic companion receipt + independent state verification
    let deadline = Instant::now() + Duration::from_millis(wait_timeout_ms);
    let mut last_ack: Option<TabBridgeActionReceipt> = None;

    loop {
        let loop_now = now_unix_ms();
        let receipts: Vec<TabBridgeActionReceipt> =
            read_typed_in(data_dir, TAB_BRIDGE_RECEIPTS_FILE).unwrap_or_default();
        if let Some(rcpt) = receipts.iter().rev().find(|r| {
            r.action_id == action_id
                && r.tab_id == identity.tab_id
                && r.bridge_epoch == identity.bridge_epoch
                && r.browser_family
                    .eq_ignore_ascii_case(&identity.browser_family)
                && r.browser_instance_id == identity.browser_instance_id
                && r.updated_unix_ms >= req_ts
                && r.updated_unix_ms <= loop_now.saturating_add(TAB_BRIDGE_MAX_FUTURE_SKEW_MS)
        }) {
            match rcpt.state {
                TabActionState::Completed => {
                    // INDEPENDENT VERIFICATION: reload live snapshot and verify observable effect!
                    let post_snap =
                        read_typed_in::<LocalTabBridgeSnapshot>(data_dir, TAB_BRIDGE_SNAPSHOT_FILE);
                    let verified = match post_snap {
                        Some(ref ps)
                            if ps.updated_unix_ms >= req_ts
                                && ps.updated_unix_ms
                                    <= loop_now.saturating_add(TAB_BRIDGE_MAX_FUTURE_SKEW_MS)
                                && ps.browser_instance_id == identity.browser_instance_id
                                && ps
                                    .browser_family
                                    .eq_ignore_ascii_case(&identity.browser_family) =>
                        {
                            let post_tab = ps.tabs.iter().find(|t| t.tab_id == identity.tab_id);
                            match action {
                                "close" => post_tab.is_none(),
                                "discard" => match post_tab {
                                    None => true,
                                    Some(pt) => pt.discarded || !pt.discardable,
                                },
                                _ => false,
                            }
                        }
                        _ => false,
                    };

                    if verified {
                        let mut final_req = req;
                        final_req.state = TabActionState::Completed;
                        final_req.status = TabActionState::Completed.as_str().into();
                        final_req.detail = rcpt.message.clone();
                        return Ok(TabActionExecutionResult {
                            executed: true,
                            state: TabActionState::Completed,
                            independently_verified: true,
                            request: Some(final_req),
                            receipt: Some(rcpt.clone()),
                            message: format!(
                                "Companion completed '{}' for tab '{}' and post-action snapshot independently verified the state change.",
                                action, identity.tab_id
                            ),
                            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
                        });
                    } else {
                        let msg = "Companion reported Completed, but post-action snapshot did not independently confirm the state change.".to_string();
                        let mut final_req = req;
                        final_req.state = TabActionState::Failed;
                        final_req.status = TabActionState::Failed.as_str().into();
                        final_req.detail = msg.clone();
                        return Ok(TabActionExecutionResult {
                            executed: false,
                            state: TabActionState::Failed,
                            independently_verified: false,
                            request: Some(final_req),
                            receipt: Some(rcpt.clone()),
                            message: msg,
                            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
                        });
                    }
                }
                TabActionState::Failed | TabActionState::Expired | TabActionState::Disconnected => {
                    let mut final_req = req;
                    final_req.state = rcpt.state;
                    final_req.status = rcpt.state.as_str().into();
                    final_req.detail = rcpt.message.clone();
                    return Ok(TabActionExecutionResult {
                        executed: false,
                        state: rcpt.state,
                        independently_verified: false,
                        request: Some(final_req),
                        receipt: Some(rcpt.clone()),
                        message: rcpt.message.clone(),
                        fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
                    });
                }
                TabActionState::Acknowledged => {
                    last_ack = Some(rcpt.clone());
                }
                TabActionState::Queued | TabActionState::Unavailable => {}
            }
        }

        // Check if companion disconnected while waiting
        if let Some(live_snap) =
            read_typed_in::<LocalTabBridgeSnapshot>(data_dir, TAB_BRIDGE_SNAPSHOT_FILE)
        {
            if !is_consumer_live(&live_snap, loop_now)
                || live_snap.browser_instance_id != identity.browser_instance_id
            {
                let msg =
                    "Local companion consumer disconnected or browser restarted before completion."
                        .to_string();
                let mut final_req = req;
                final_req.state = TabActionState::Disconnected;
                final_req.status = TabActionState::Disconnected.as_str().into();
                final_req.detail = msg.clone();
                return Ok(TabActionExecutionResult {
                    executed: false,
                    state: TabActionState::Disconnected,
                    independently_verified: false,
                    request: Some(final_req),
                    receipt: last_ack,
                    message: msg,
                    fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
                });
            }
        }

        if Instant::now() >= deadline {
            let final_state = TabActionState::Expired;
            let msg = if last_ack.is_some() {
                "Companion acknowledged the request but did not complete before timeout."
                    .to_string()
            } else {
                "Timed out waiting for local companion consumer receipt; action was NOT confirmed."
                    .to_string()
            };
            let mut final_req = req;
            final_req.state = final_state;
            final_req.status = final_state.as_str().into();
            final_req.detail = msg.clone();
            return Ok(TabActionExecutionResult {
                executed: false,
                state: final_state,
                independently_verified: false,
                request: Some(final_req),
                receipt: last_ack,
                message: msg,
                fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
            });
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Convenience wrapper enforcing non-empty `expected_epoch` and full identity resolution from the
/// live snapshot when called with `(tab_id, action, expected_epoch)`.
pub fn execute_verified_tab_action(
    data_dir: &Path,
    consent_enabled: bool,
    tab_id: &str,
    action: &str,
    expected_epoch: &str,
) -> Result<TabActionExecutionResult, String> {
    if expected_epoch.trim().is_empty() {
        return Err("[failed] Refusing tab action: expected_epoch must not be empty.".into());
    }
    let Some(snap) = read_typed_in::<LocalTabBridgeSnapshot>(data_dir, TAB_BRIDGE_SNAPSHOT_FILE)
    else {
        return Ok(TabActionExecutionResult {
            executed: false,
            state: TabActionState::Unavailable,
            independently_verified: false,
            request: None,
            receipt: None,
            message: "No local companion tab bridge snapshot is connected.".into(),
            fallback_guidance: TAB_ACTION_FALLBACK_GUIDANCE.into(),
        });
    };
    let Some(tab) = snap.tabs.iter().find(|t| t.tab_id == tab_id) else {
        return Err(format!(
            "[expired] Tab ID '{tab_id}' is not present in the local companion bridge snapshot."
        ));
    };
    let identity = TabActionIdentity {
        browser_family: snap.browser_family.clone(),
        browser_instance_id: effective_instance_id(&snap, tab).to_string(),
        bridge_epoch: expected_epoch.to_string(),
        profile_id: tab.profile_id.clone(),
        profile_display_name: tab.profile_display_name.clone(),
        tab_id: tab_id.to_string(),
        os_pid: tab.os_pid,
        pid_create_time_100ns: tab.pid_create_time_100ns,
    };
    execute_verified_tab_action_strict(
        data_dir,
        consent_enabled,
        &identity,
        action,
        TAB_ACTION_DEFAULT_WAIT_MS,
    )
}

/// Real local companion protocol consumer processor.
///
/// Consumes queued `TabBridgeActionRequest` items matching `expected_browser_instance_id`,
/// invokes `handler` to perform the browser-side discard/close, updates `tab_bridge_snapshot.json`
/// with the independently observable state change (tab marked `discarded = true` or removed),
/// and appends a matching `TabBridgeActionReceipt` to `tab_bridge_receipts.json` — all under lock.
pub fn process_pending_tab_actions_with_handler<F>(
    data_dir: &Path,
    consumer_id: &str,
    expected_browser_instance_id: &str,
    mut handler: F,
) -> Result<Vec<TabBridgeActionReceipt>, String>
where
    F: FnMut(&TabBridgeActionRequest, &TabBridgeEntry) -> TabCompanionHandlerOutcome,
{
    let _lock = acquire_file_lock(data_dir, TAB_BRIDGE_LOCK_NAME, 1_500)
        .ok_or_else(|| "Timed out acquiring tab bridge lock in companion consumer.".to_string())?;

    let mut snap: LocalTabBridgeSnapshot = read_typed_in(data_dir, TAB_BRIDGE_SNAPSHOT_FILE)
        .ok_or_else(|| "No tab bridge snapshot present for companion consumer.".to_string())?;
    let now_ms = now_unix_ms();
    if snap.browser_instance_id != expected_browser_instance_id {
        return Err("Companion browser_instance_id does not match live snapshot.".into());
    }

    // Refresh companion heartbeat
    snap.consumer_active = true;
    snap.consumer_heartbeat_unix_ms = Some(now_ms);
    snap.consumer_id = Some(consumer_id.to_string());

    let mut queue: Vec<TabBridgeActionRequest> =
        read_typed_in(data_dir, TAB_BRIDGE_ACTION_QUEUE_FILE).unwrap_or_default();
    let mut receipts: Vec<TabBridgeActionReceipt> =
        read_typed_in(data_dir, TAB_BRIDGE_RECEIPTS_FILE).unwrap_or_default();
    let mut newly_emitted = Vec::new();

    for req in &mut queue {
        if req.state != TabActionState::Queued {
            continue;
        }
        let step_ts = now_unix_ms().max(req.requested_unix_ms);
        if req.expires_unix_ms > 0 && step_ts > req.expires_unix_ms {
            req.state = TabActionState::Expired;
            req.status = TabActionState::Expired.as_str().into();
            let rcpt = TabBridgeActionReceipt {
                action_id: req.action_id.clone(),
                tab_id: req.tab_id.clone(),
                bridge_epoch: req.bridge_epoch.clone(),
                browser_family: req.browser_family.clone(),
                browser_instance_id: req.browser_instance_id.clone(),
                consumer_id: consumer_id.to_string(),
                state: TabActionState::Expired,
                updated_unix_ms: step_ts,
                observed_tab_absent: false,
                observed_tab_discarded: false,
                message: "Action expired before companion could process it.".into(),
            };
            receipts.push(rcpt.clone());
            newly_emitted.push(rcpt);
            continue;
        }
        if req.browser_instance_id != snap.browser_instance_id
            || req.bridge_epoch != snap.bridge_epoch
            || !req
                .browser_family
                .eq_ignore_ascii_case(&snap.browser_family)
        {
            req.state = TabActionState::Disconnected;
            req.status = TabActionState::Disconnected.as_str().into();
            let rcpt = TabBridgeActionReceipt {
                action_id: req.action_id.clone(),
                tab_id: req.tab_id.clone(),
                bridge_epoch: req.bridge_epoch.clone(),
                browser_family: req.browser_family.clone(),
                browser_instance_id: req.browser_instance_id.clone(),
                consumer_id: consumer_id.to_string(),
                state: TabActionState::Disconnected,
                updated_unix_ms: step_ts,
                observed_tab_absent: false,
                observed_tab_discarded: false,
                message: "Browser instance or epoch changed before execution.".into(),
            };
            receipts.push(rcpt.clone());
            newly_emitted.push(rcpt);
            continue;
        }

        let Some(pos) = snap.tabs.iter().position(|t| t.tab_id == req.tab_id) else {
            req.state = TabActionState::Failed;
            req.status = TabActionState::Failed.as_str().into();
            let rcpt = TabBridgeActionReceipt {
                action_id: req.action_id.clone(),
                tab_id: req.tab_id.clone(),
                bridge_epoch: req.bridge_epoch.clone(),
                browser_family: req.browser_family.clone(),
                browser_instance_id: req.browser_instance_id.clone(),
                consumer_id: consumer_id.to_string(),
                state: TabActionState::Failed,
                updated_unix_ms: step_ts,
                observed_tab_absent: true,
                observed_tab_discarded: false,
                message: format!("Tab '{}' no longer exists in browser.", req.tab_id),
            };
            receipts.push(rcpt.clone());
            newly_emitted.push(rcpt);
            continue;
        };

        let target_tab = snap.tabs[pos].clone();
        let outcome = handler(req, &target_tab);
        let done_ts = now_unix_ms().max(step_ts);
        let rcpt = match outcome {
            TabCompanionHandlerOutcome::Discarded { message } => {
                snap.tabs[pos].discarded = true;
                snap.tabs[pos].discardable = false;
                snap.updated_unix_ms = done_ts;
                snap.consumer_heartbeat_unix_ms = Some(done_ts);
                req.state = TabActionState::Completed;
                req.status = TabActionState::Completed.as_str().into();
                req.detail = message.clone();
                TabBridgeActionReceipt {
                    action_id: req.action_id.clone(),
                    tab_id: req.tab_id.clone(),
                    bridge_epoch: req.bridge_epoch.clone(),
                    browser_family: req.browser_family.clone(),
                    browser_instance_id: req.browser_instance_id.clone(),
                    consumer_id: consumer_id.to_string(),
                    state: TabActionState::Completed,
                    updated_unix_ms: done_ts,
                    observed_tab_absent: false,
                    observed_tab_discarded: true,
                    message,
                }
            }
            TabCompanionHandlerOutcome::Closed { message } => {
                snap.tabs.remove(pos);
                snap.updated_unix_ms = done_ts;
                snap.consumer_heartbeat_unix_ms = Some(done_ts);
                req.state = TabActionState::Completed;
                req.status = TabActionState::Completed.as_str().into();
                req.detail = message.clone();
                TabBridgeActionReceipt {
                    action_id: req.action_id.clone(),
                    tab_id: req.tab_id.clone(),
                    bridge_epoch: req.bridge_epoch.clone(),
                    browser_family: req.browser_family.clone(),
                    browser_instance_id: req.browser_instance_id.clone(),
                    consumer_id: consumer_id.to_string(),
                    state: TabActionState::Completed,
                    updated_unix_ms: done_ts,
                    observed_tab_absent: true,
                    observed_tab_discarded: false,
                    message,
                }
            }
            TabCompanionHandlerOutcome::Acknowledged { message } => {
                req.state = TabActionState::Acknowledged;
                req.status = TabActionState::Acknowledged.as_str().into();
                req.detail = message.clone();
                TabBridgeActionReceipt {
                    action_id: req.action_id.clone(),
                    tab_id: req.tab_id.clone(),
                    bridge_epoch: req.bridge_epoch.clone(),
                    browser_family: req.browser_family.clone(),
                    browser_instance_id: req.browser_instance_id.clone(),
                    consumer_id: consumer_id.to_string(),
                    state: TabActionState::Acknowledged,
                    updated_unix_ms: done_ts,
                    observed_tab_absent: false,
                    observed_tab_discarded: false,
                    message,
                }
            }
            TabCompanionHandlerOutcome::Failed { message } => {
                req.state = TabActionState::Failed;
                req.status = TabActionState::Failed.as_str().into();
                req.detail = message.clone();
                TabBridgeActionReceipt {
                    action_id: req.action_id.clone(),
                    tab_id: req.tab_id.clone(),
                    bridge_epoch: req.bridge_epoch.clone(),
                    browser_family: req.browser_family.clone(),
                    browser_instance_id: req.browser_instance_id.clone(),
                    consumer_id: consumer_id.to_string(),
                    state: TabActionState::Failed,
                    updated_unix_ms: done_ts,
                    observed_tab_absent: false,
                    observed_tab_discarded: false,
                    message,
                }
            }
        };
        receipts.push(rcpt.clone());
        newly_emitted.push(rcpt);
    }

    if receipts.len() > 128 {
        let drop_n = receipts.len() - 128;
        receipts.drain(0..drop_n);
    }
    write_typed_in(data_dir, TAB_BRIDGE_SNAPSHOT_FILE, &snap)
        .map_err(|e| format!("Failed updating companion snapshot: {e}"))?;
    write_typed_in(data_dir, TAB_BRIDGE_ACTION_QUEUE_FILE, &queue)
        .map_err(|e| format!("Failed updating companion queue: {e}"))?;
    write_typed_in(data_dir, TAB_BRIDGE_RECEIPTS_FILE, &receipts)
        .map_err(|e| format!("Failed writing companion receipts: {e}"))?;

    Ok(newly_emitted)
}

/// Classify a single browser process using ONLY verified flags, verified profile metadata,
/// and optional consented tab bridge mappings.
///
/// Key invariants:
/// - A `--profile-directory` launch flag on the main browser process NEVER stamps
///   child GPU / Utility / Renderer processes as belonging to that single profile.
/// - Tab titles/profiles are attached ONLY when browser family, OS PID, AND process creation time
///   (`pid_create_time_100ns`) all match and the tab ID is non-ambiguous! PID alone is NEVER sufficient.
pub fn classify_browser_process(
    row: &FlatProcessRow,
    flags: Option<&SanitizedBrowserFlags>,
    catalog: &VerifiedBrowserCatalog,
    tab_status: &TabIntegrationStatus,
) -> Option<BrowserProcessAttribution> {
    let family = detect_browser_family_from_exe(&row.name)?;
    let installed_count = catalog
        .installed_profile_counts
        .get(family)
        .copied()
        .unwrap_or(0);

    let (role, sub_service) = match flags {
        Some(f) => match f.process_type.as_deref() {
            None => (BrowserProcessRole::MainBrowser, None),
            Some("gpu-process") => (BrowserProcessRole::Gpu, None),
            Some("utility") => (BrowserProcessRole::Utility, f.utility_sub_type.clone()),
            Some("renderer") if f.is_extension_process => (BrowserProcessRole::Extension, None),
            Some("renderer") => (BrowserProcessRole::Renderer, None),
            Some("crashpad-handler") => (BrowserProcessRole::Crashpad, None),
            Some("ppapi") | Some("plugin") | Some("broker") => {
                (BrowserProcessRole::PluginOrPpapi, None)
            }
            Some(_) => (BrowserProcessRole::SharedOrUnknown, None),
        },
        None => {
            if row.has_visible_window && row.tree_depth <= 1 {
                (BrowserProcessRole::MainBrowser, None)
            } else {
                (BrowserProcessRole::SharedOrUnknown, None)
            }
        }
    };

    let mut profile_display_name: Option<String> = None;
    let mut profile_dir: Option<String> = None;
    let mut profile_scope = ProfileAttributionScope::Unknown;
    let mut evidence_note: String;

    match role {
        BrowserProcessRole::Gpu | BrowserProcessRole::Utility | BrowserProcessRole::Crashpad => {
            profile_scope = ProfileAttributionScope::SharedAcrossProfiles;
            evidence_note = match &sub_service {
                Some(sub) => format!(
                    "{} ({sub}) is shared across browser profiles in the same browser instance.",
                    role.label()
                ),
                None => format!(
                    "{} is shared across browser profiles; terminating it disrupts all open profiles/tabs.",
                    role.label()
                ),
            };
        }
        BrowserProcessRole::MainBrowser => {
            if let Some(f) = flags {
                if let Some(ref pdir) = f.profile_directory_flag {
                    if let Some(real_name) = catalog
                        .profile_names
                        .get(family)
                        .and_then(|m| m.get(&pdir.to_ascii_lowercase()))
                    {
                        if installed_count <= 1 {
                            profile_dir = Some(pdir.clone());
                            profile_display_name = Some(real_name.clone());
                            profile_scope = ProfileAttributionScope::VerifiedSingleProfile;
                            evidence_note = format!(
                                "Main browser launched with verified profile '{}' ({pdir}); single profile installed.",
                                real_name
                            );
                        } else {
                            profile_scope = ProfileAttributionScope::SharedAcrossProfiles;
                            evidence_note = format!(
                                "Main browser launch flag referenced '{}' ({pdir}), but {installed_count} profiles exist — Chromium shares one main process across open profiles.",
                                real_name
                            );
                        }
                    } else {
                        profile_scope = ProfileAttributionScope::SharedAcrossProfiles;
                        evidence_note = format!(
                            "Main browser process ({family}); profile directory '{pdir}' could not be verified against Local State."
                        );
                    }
                } else if installed_count == 1 {
                    if let Some((dir_k, disp)) = catalog
                        .profile_names
                        .get(family)
                        .and_then(|m| m.iter().next())
                    {
                        profile_dir = Some(dir_k.clone());
                        profile_display_name = Some(disp.clone());
                        profile_scope = ProfileAttributionScope::VerifiedSingleProfile;
                        evidence_note = format!(
                            "Main browser process; single verified profile '{}' installed.",
                            disp
                        );
                    } else {
                        profile_scope = ProfileAttributionScope::Unknown;
                        evidence_note =
                            "Main browser process; profile metadata unavailable.".into();
                    }
                } else if installed_count > 1 {
                    profile_scope = ProfileAttributionScope::SharedAcrossProfiles;
                    evidence_note = format!(
                        "Main browser process shared across up to {installed_count} installed profiles."
                    );
                } else {
                    profile_scope = ProfileAttributionScope::Unknown;
                    evidence_note = "Main browser process; no verified profile metadata.".into();
                }
            } else {
                profile_scope = if installed_count > 1 {
                    ProfileAttributionScope::SharedAcrossProfiles
                } else {
                    ProfileAttributionScope::Unknown
                };
                evidence_note = "Main browser process; command-line flags unavailable.".into();
            }
        }
        BrowserProcessRole::Extension => {
            if let Some(f) = flags {
                if let Some(ref pdir) = f.profile_directory_flag {
                    if let Some(real_name) = catalog
                        .profile_names
                        .get(family)
                        .and_then(|m| m.get(&pdir.to_ascii_lowercase()))
                    {
                        profile_dir = Some(pdir.clone());
                        profile_display_name = Some(real_name.clone());
                        profile_scope = ProfileAttributionScope::VerifiedSingleProfile;
                    }
                }
            }
            if profile_display_name.is_none() {
                profile_scope = ProfileAttributionScope::Unknown;
            }
            evidence_note = "Extension process (--extension-process). Exact extension name requires verified ID/mapping; otherwise shown as unattributed.".into();
        }
        BrowserProcessRole::Renderer => {
            if let Some(f) = flags {
                if let Some(ref pdir) = f.profile_directory_flag {
                    if let Some(real_name) = catalog
                        .profile_names
                        .get(family)
                        .and_then(|m| m.get(&pdir.to_ascii_lowercase()))
                    {
                        profile_dir = Some(pdir.clone());
                        profile_display_name = Some(real_name.clone());
                        profile_scope = ProfileAttributionScope::VerifiedSingleProfile;
                    }
                }
            }
            evidence_note = "Renderer process; Chromium may share renderers across multiple tabs. Use Shift+Esc in browser for exact tab mapping.".into();
        }
        BrowserProcessRole::PluginOrPpapi | BrowserProcessRole::SharedOrUnknown => {
            profile_scope = ProfileAttributionScope::Unknown;
            evidence_note =
                "Browser subprocess with shared or unverified role/profile ownership.".into();
        }
    }

    let mut extension_name: Option<String> = None;
    if role == BrowserProcessRole::Extension {
        if let Some(ext_id) = flags.and_then(|f| f.extension_id_flag.as_deref()) {
            if let Some(name) = catalog
                .extension_names
                .get(family)
                .and_then(|m| m.get(ext_id))
            {
                extension_name = Some(name.clone());
                evidence_note = format!("Verified extension process for '{name}' ({ext_id}).");
            }
        }
    }

    // Attach transient tab titles/profile ONLY when browser family, OS PID, AND process creation time
    // all match cleanly (never PID alone — prevents PID reuse and cross-browser misattribution!).
    let mut tab_titles: Vec<String> = Vec::new();
    let mut verified_tab_ids: Vec<String> = Vec::new();
    if tab_status.consent_enabled
        && tab_status.bridge_connected
        && tab_status
            .browser_family
            .as_deref()
            .is_some_and(|bf| bf.eq_ignore_ascii_case(family))
    {
        let dups = duplicate_tab_ids(&tab_status.tabs);
        let row_ct = row.identity.as_ref().map(|i| i.create_time_100ns);
        let mut matched_profiles = BTreeSet::new();
        for tab in &tab_status.tabs {
            let tid = tab.tab_id.trim();
            if !tab.verified_mapping
                || tid.is_empty()
                || dups.contains(tid)
                || !tab.browser_family.eq_ignore_ascii_case(family)
                || tab.os_pid != Some(row.pid)
            {
                continue;
            }
            // Require matching non-zero process creation time on BOTH sides!
            match (tab.pid_create_time_100ns, row_ct) {
                (Some(t_ct), Some(r_ct)) if t_ct > 0 && t_ct == r_ct => {}
                _ => continue,
            }
            if !tab.title.is_empty() {
                tab_titles.push(tab.title.clone());
            }
            verified_tab_ids.push(tab.tab_id.clone());
            if let Some(ref pn) = tab.profile_display_name {
                matched_profiles.insert(pn.clone());
            }
        }
        if !verified_tab_ids.is_empty() {
            if profile_display_name.is_none() {
                if matched_profiles.len() == 1 {
                    profile_display_name = matched_profiles.into_iter().next();
                    profile_scope = ProfileAttributionScope::VerifiedViaTabBridge;
                } else if matched_profiles.len() > 1 {
                    profile_scope = ProfileAttributionScope::SharedAcrossProfiles;
                }
            }
            evidence_note = format!(
                "Verified via opted-in local tab bridge ({} mapped tab(s) matched by family + PID + create_time; zero URLs retained).",
                verified_tab_ids.len()
            );
        }
    }

    let is_shared_or_unknown = matches!(
        role,
        BrowserProcessRole::Gpu
            | BrowserProcessRole::Utility
            | BrowserProcessRole::Crashpad
            | BrowserProcessRole::PluginOrPpapi
            | BrowserProcessRole::SharedOrUnknown
    ) || matches!(
        profile_scope,
        ProfileAttributionScope::SharedAcrossProfiles | ProfileAttributionScope::Unknown
    );

    Some(BrowserProcessAttribution {
        browser_family: family.to_string(),
        role,
        utility_sub_service: sub_service,
        profile_dir,
        profile_display_name,
        profile_scope,
        extension_name,
        tab_titles,
        verified_tab_ids,
        is_shared_or_unknown,
        evidence_note,
    })
}

/// Summarize installed vs running browser families, profile counts, role counts, and tab integration.
pub fn build_browser_runtime_summary(
    rows: &[FlatProcessRow],
    catalog: &VerifiedBrowserCatalog,
    tab_integration: TabIntegrationStatus,
) -> BrowserRuntimeSummary {
    let mut installed_families: BTreeSet<String> = BTreeSet::new();
    for (fam, &cnt) in &catalog.installed_profile_counts {
        if cnt > 0 {
            installed_families.insert(fam.clone());
        }
    }

    let mut running_by_family: BTreeMap<String, RunningBrowserFamilySummary> = BTreeMap::new();
    for r in rows {
        let Some(ref attr) = r.browser_attribution else {
            continue;
        };
        let ent = running_by_family
            .entry(attr.browser_family.clone())
            .or_insert_with(|| RunningBrowserFamilySummary {
                browser_family: attr.browser_family.clone(),
                installed_profile_count: catalog
                    .installed_profile_counts
                    .get(&attr.browser_family)
                    .copied()
                    .unwrap_or(0),
                installed_profile_names: catalog
                    .installed_profile_display_names
                    .get(&attr.browser_family)
                    .cloned()
                    .unwrap_or_default(),
                running_process_count: 0,
                running_private_ws_bytes: 0,
                main_count: 0,
                gpu_count: 0,
                utility_count: 0,
                renderer_count: 0,
                extension_count: 0,
                shared_or_unknown_count: 0,
                attributed_profile_names: Vec::new(),
            });
        ent.running_process_count += 1;
        ent.running_private_ws_bytes = ent
            .running_private_ws_bytes
            .saturating_add(r.private_ws_bytes.unwrap_or(0));
        match attr.role {
            BrowserProcessRole::MainBrowser => ent.main_count += 1,
            BrowserProcessRole::Gpu => ent.gpu_count += 1,
            BrowserProcessRole::Utility => ent.utility_count += 1,
            BrowserProcessRole::Renderer => ent.renderer_count += 1,
            BrowserProcessRole::Extension => ent.extension_count += 1,
            _ => {}
        }
        if attr.is_shared_or_unknown {
            ent.shared_or_unknown_count += 1;
        }
        if let Some(ref pname) = attr.profile_display_name {
            if !ent.attributed_profile_names.contains(pname) {
                ent.attributed_profile_names.push(pname.clone());
            }
        }
    }

    let installed_only_families: Vec<String> = installed_families
        .iter()
        .filter(|f| !running_by_family.contains_key(*f))
        .cloned()
        .collect();

    BrowserRuntimeSummary {
        installed_families: installed_families.into_iter().collect(),
        installed_only_families,
        running_families: running_by_family.into_values().collect(),
        tab_integration,
    }
}
