//! Typed single source of truth for ALL RustyScan product preferences.
//!
//! Covers appearance, density, navigation/tables, language, startup preference,
//! tray & monitor, watched folders, exclusions, notifications, scan limits,
//! rules & clean cache, memory thresholds/timing/history/retention, cleanup
//! selection, and reports/privacy.
//!
//! Design guarantees:
//! - Transactional all-or-nothing validation: unknown keys, invalid enums,
//!   out-of-range values, wrong types, or mixed invalid patches ALWAYS fail cleanly.
//! - Monotonic revision (`rev`) checks prevent silent concurrent clobbering.
//! - Distinguishes ordinary app preferences (`safe_app_pref`, directly applicable
//!   under `scoped_write`) from system/protection/data-affecting changes
//!   (`system_or_protection_plan`, requiring an independent human-approved ActionPlan).
//! - Agents can NEVER modify `agent_policy.json`, approval rules, or safety locks.
//! - Mirrors legacy files (`light.json`, `monitor.json`, `folders.json`,
//!   `allowlist.json`, `memory_settings.json`) for seamless v3.0–v3.3 compatibility.

use crate::{
    data_root::{now_iso_utc, read_json_in, read_typed_in, write_json_in, write_typed_in},
    memory_core::model::{AlertConfig, MemorySettings},
    routes::resolve_route,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, io, path::Path};

pub const SETTINGS_FILE: &str = "settings.json";
pub const SETTINGS_HISTORY_FILE: &str = "settings_history.json";
pub const SETTINGS_TX_FILE: &str = "settings_tx.json";
pub const SETTINGS_SCHEMA_VERSION: &str = "1.0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AppearanceSettings {
    pub theme: String,     // "dark" | "light"
    pub density: String,   // "compact" | "comfortable"
    pub ui_scale_pct: u32, // 100..=150
    pub language: String,  // "en"
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            density: "compact".into(),
            ui_scale_pct: 100,
            language: "en".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NavigationSettings {
    pub default_page: String, // canonical route ID
    pub table_page_size: u32, // 10..=200
    pub show_advanced_columns: bool,
}

impl Default for NavigationSettings {
    fn default() -> Self {
        Self {
            default_page: "overview".into(),
            table_page_size: 50,
            show_advanced_columns: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StartupSettings {
    pub launch_at_signin: bool,
    pub start_minimized_to_tray: bool,
    pub allowlist: Vec<String>,
}

impl Default for StartupSettings {
    fn default() -> Self {
        Self {
            launch_at_signin: false,
            start_minimized_to_tray: true,
            allowlist: vec!["SecurityHealth".into(), "RustyScan".into()],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MonitorSettings {
    pub desired_enabled: bool,
    pub watched_folders: Vec<String>,
    pub exclusions: Vec<String>,
    pub debounce_ms: u64,       // 100..=10000
    pub max_event_backlog: u32, // 64..=10000
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            desired_enabled: false,
            watched_folders: Vec::new(),
            exclusions: Vec::new(),
            debounce_ms: 400,
            max_event_backlog: 2048,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NotificationSettings {
    pub desktop_alerts: bool,
    pub low_memory_alerts: bool,
    pub canary_alerts: bool,
    pub quiet_hours_enabled: bool,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            desktop_alerts: true,
            low_memory_alerts: true,
            canary_alerts: true,
            quiet_hours_enabled: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScanSettings {
    pub archives_enabled: bool,
    pub heuristics_enabled: bool,
    pub max_file_mb: u64,             // 1..=512
    pub max_archive_entries: u32,     // 16..=2048
    pub max_archive_expanded_mb: u64, // 4..=512
    pub max_depth: u32,               // 4..=64
    pub worker_threads: u32,          // 0..=32 (0 = auto)
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            archives_enabled: true,
            heuristics_enabled: true,
            max_file_mb: 128,
            max_archive_entries: 256,
            max_archive_expanded_mb: 64,
            max_depth: 24,
            worker_threads: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RulesCacheSettings {
    pub clean_cache_enabled: bool,
    pub clean_cache_max_entries: u32, // 1000..=500000
    pub auto_retire_obsolete_cache: bool,
}

impl Default for RulesCacheSettings {
    fn default() -> Self {
        Self {
            clean_cache_enabled: true,
            clean_cache_max_entries: 200_000,
            auto_retire_obsolete_cache: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MemoryPrefSettings {
    pub sample_interval_ms: u64,      // 500..=10000
    pub history_window_secs: u64,     // 60..=3600
    pub retention_samples: u32,       // 60..=7200
    pub available_mib_threshold: u64, // 256..=16384
    pub available_pct_threshold: f64, // 3.0..=50.0
    pub commit_pct_threshold: f64,    // 50.0..=99.0
    pub pages_per_sec_threshold: f64, // 5.0..=5000.0
    pub sustain_secs: u64,            // 5..=600
    pub cooldown_secs: u64,           // 30..=3600
    pub recovery_margin_mib: u64,     // 128..=4096
    pub recovery_margin_pct: f64,     // 1.0..=25.0
    pub require_corroboration: bool,
    pub abandoned_grace_secs: u64, // 60..=3600
    pub growth_window_secs: u64,   // 60..=3600
    pub growth_delta_mib: u64,     // 32..=4096
}

impl Default for MemoryPrefSettings {
    fn default() -> Self {
        let m = MemorySettings::default();
        Self {
            sample_interval_ms: m.effective_visible_poll_ms().clamp(500, 10_000),
            history_window_secs: m.history_window_secs,
            retention_samples: 900,
            available_mib_threshold: m.alerts.available_mib_threshold,
            available_pct_threshold: m.alerts.available_pct_threshold,
            commit_pct_threshold: m.alerts.commit_pct_threshold,
            pages_per_sec_threshold: m.alerts.pages_per_sec_threshold,
            sustain_secs: m.alerts.sustain_secs,
            cooldown_secs: m.alerts.cooldown_secs,
            recovery_margin_mib: m.alerts.recovery_margin_mib,
            recovery_margin_pct: m.alerts.recovery_margin_pct,
            require_corroboration: m.alerts.require_corroboration,
            abandoned_grace_secs: 600,
            growth_window_secs: 600,
            growth_delta_mib: 128,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CleanupPrefSettings {
    pub recoverable_by_default: bool,
    pub undo_retention_days: u32, // 1..=90
    pub selected_categories: Vec<String>,
    pub excluded_paths: Vec<String>,
}

impl Default for CleanupPrefSettings {
    fn default() -> Self {
        Self {
            recoverable_by_default: true,
            undo_retention_days: 14,
            selected_categories: vec![
                "shader_cache".into(),
                "thumbnail_cache".into(),
                "app_cache".into(),
            ],
            excluded_paths: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ReportsPrivacySettings {
    pub report_format: String,      // "html_and_json" | "json" | "html"
    pub report_retention_days: u32, // 1..=365
    pub redact_paths_in_exports: bool,
    pub include_window_titles_in_exports: bool,
}

impl Default for ReportsPrivacySettings {
    fn default() -> Self {
        Self {
            report_format: "html_and_json".into(),
            report_retention_days: 30,
            redact_paths_in_exports: true,
            include_window_titles_in_exports: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AppSettings {
    pub appearance: AppearanceSettings,
    pub navigation: NavigationSettings,
    pub startup: StartupSettings,
    pub monitor: MonitorSettings,
    pub notifications: NotificationSettings,
    pub scan: ScanSettings,
    pub rules_cache: RulesCacheSettings,
    pub memory: MemoryPrefSettings,
    pub cleanup: CleanupPrefSettings,
    pub reports_privacy: ReportsPrivacySettings,
}

impl AppSettings {
    /// Convert general settings into `MemorySettings` while preserving user-managed memory
    /// state (`dismissed_keys`, `ignored_process_names`, `tab_attribution_consent`, and
    /// hidden polling interval) from an existing `MemorySettings` record.
    /// Never silently grants `tab_attribution_consent` (defaults to `false` when absent).
    pub fn to_memory_settings_preserving(
        &self,
        existing: Option<&MemorySettings>,
    ) -> MemorySettings {
        let vis_ms = self.memory.sample_interval_ms.clamp(500, 10_000);
        let hid_ms = existing
            .map(|e| e.effective_hidden_poll_ms())
            .unwrap_or(15_000)
            .clamp(500, 60_000);
        MemorySettings {
            visible_poll_secs: ((vis_ms + 500) / 1000).max(1),
            hidden_poll_secs: ((hid_ms + 500) / 1000).max(1),
            visible_poll_ms: Some(vis_ms),
            hidden_poll_ms: Some(hid_ms),
            history_window_secs: self.memory.history_window_secs,
            alerts: AlertConfig {
                enabled: self.notifications.low_memory_alerts,
                available_mib_threshold: self.memory.available_mib_threshold,
                available_pct_threshold: self.memory.available_pct_threshold,
                commit_pct_threshold: self.memory.commit_pct_threshold,
                pages_per_sec_threshold: self.memory.pages_per_sec_threshold,
                sustain_secs: self.memory.sustain_secs,
                cooldown_secs: self.memory.cooldown_secs,
                recovery_margin_mib: self.memory.recovery_margin_mib,
                recovery_margin_pct: self.memory.recovery_margin_pct,
                require_corroboration: self.memory.require_corroboration,
                resume_grace_secs: existing.map(|e| e.alerts.resume_grace_secs).unwrap_or(60),
            },
            dismissed_keys: existing
                .map(|e| e.dismissed_keys.clone())
                .unwrap_or_default(),
            ignored_process_names: existing
                .map(|e| e.ignored_process_names.clone())
                .unwrap_or_default(),
            tab_attribution_consent: existing.map(|e| e.tab_attribution_consent).unwrap_or(false),
        }
    }

    pub fn to_memory_settings(&self) -> MemorySettings {
        self.to_memory_settings_preserving(None)
    }

    pub fn to_flat_map(&self) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("appearance.theme".into(), json!(self.appearance.theme));
        m.insert("appearance.density".into(), json!(self.appearance.density));
        m.insert(
            "appearance.ui_scale_pct".into(),
            json!(self.appearance.ui_scale_pct),
        );
        m.insert(
            "appearance.language".into(),
            json!(self.appearance.language),
        );
        m.insert(
            "navigation.default_page".into(),
            json!(self.navigation.default_page),
        );
        m.insert(
            "navigation.table_page_size".into(),
            json!(self.navigation.table_page_size),
        );
        m.insert(
            "navigation.show_advanced_columns".into(),
            json!(self.navigation.show_advanced_columns),
        );
        m.insert(
            "startup.launch_at_signin".into(),
            json!(self.startup.launch_at_signin),
        );
        m.insert(
            "startup.start_minimized_to_tray".into(),
            json!(self.startup.start_minimized_to_tray),
        );
        m.insert("startup.allowlist".into(), json!(self.startup.allowlist));
        m.insert(
            "monitor.desired_enabled".into(),
            json!(self.monitor.desired_enabled),
        );
        m.insert(
            "monitor.watched_folders".into(),
            json!(self.monitor.watched_folders),
        );
        m.insert("monitor.exclusions".into(), json!(self.monitor.exclusions));
        m.insert(
            "monitor.debounce_ms".into(),
            json!(self.monitor.debounce_ms),
        );
        m.insert(
            "monitor.max_event_backlog".into(),
            json!(self.monitor.max_event_backlog),
        );
        m.insert(
            "notifications.desktop_alerts".into(),
            json!(self.notifications.desktop_alerts),
        );
        m.insert(
            "notifications.low_memory_alerts".into(),
            json!(self.notifications.low_memory_alerts),
        );
        m.insert(
            "notifications.canary_alerts".into(),
            json!(self.notifications.canary_alerts),
        );
        m.insert(
            "notifications.quiet_hours_enabled".into(),
            json!(self.notifications.quiet_hours_enabled),
        );
        m.insert(
            "scan.archives_enabled".into(),
            json!(self.scan.archives_enabled),
        );
        m.insert(
            "scan.heuristics_enabled".into(),
            json!(self.scan.heuristics_enabled),
        );
        m.insert("scan.max_file_mb".into(), json!(self.scan.max_file_mb));
        m.insert(
            "scan.max_archive_entries".into(),
            json!(self.scan.max_archive_entries),
        );
        m.insert(
            "scan.max_archive_expanded_mb".into(),
            json!(self.scan.max_archive_expanded_mb),
        );
        m.insert("scan.max_depth".into(), json!(self.scan.max_depth));
        m.insert(
            "scan.worker_threads".into(),
            json!(self.scan.worker_threads),
        );
        m.insert(
            "rules_cache.clean_cache_enabled".into(),
            json!(self.rules_cache.clean_cache_enabled),
        );
        m.insert(
            "rules_cache.clean_cache_max_entries".into(),
            json!(self.rules_cache.clean_cache_max_entries),
        );
        m.insert(
            "rules_cache.auto_retire_obsolete_cache".into(),
            json!(self.rules_cache.auto_retire_obsolete_cache),
        );
        m.insert(
            "memory.sample_interval_ms".into(),
            json!(self.memory.sample_interval_ms),
        );
        m.insert(
            "memory.history_window_secs".into(),
            json!(self.memory.history_window_secs),
        );
        m.insert(
            "memory.retention_samples".into(),
            json!(self.memory.retention_samples),
        );
        m.insert(
            "memory.available_mib_threshold".into(),
            json!(self.memory.available_mib_threshold),
        );
        m.insert(
            "memory.available_pct_threshold".into(),
            json!(self.memory.available_pct_threshold),
        );
        m.insert(
            "memory.commit_pct_threshold".into(),
            json!(self.memory.commit_pct_threshold),
        );
        m.insert(
            "memory.pages_per_sec_threshold".into(),
            json!(self.memory.pages_per_sec_threshold),
        );
        m.insert(
            "memory.sustain_secs".into(),
            json!(self.memory.sustain_secs),
        );
        m.insert(
            "memory.cooldown_secs".into(),
            json!(self.memory.cooldown_secs),
        );
        m.insert(
            "memory.recovery_margin_mib".into(),
            json!(self.memory.recovery_margin_mib),
        );
        m.insert(
            "memory.recovery_margin_pct".into(),
            json!(self.memory.recovery_margin_pct),
        );
        m.insert(
            "memory.require_corroboration".into(),
            json!(self.memory.require_corroboration),
        );
        m.insert(
            "memory.abandoned_grace_secs".into(),
            json!(self.memory.abandoned_grace_secs),
        );
        m.insert(
            "memory.growth_window_secs".into(),
            json!(self.memory.growth_window_secs),
        );
        m.insert(
            "memory.growth_delta_mib".into(),
            json!(self.memory.growth_delta_mib),
        );
        m.insert(
            "cleanup.recoverable_by_default".into(),
            json!(self.cleanup.recoverable_by_default),
        );
        m.insert(
            "cleanup.undo_retention_days".into(),
            json!(self.cleanup.undo_retention_days),
        );
        m.insert(
            "cleanup.selected_categories".into(),
            json!(self.cleanup.selected_categories),
        );
        m.insert(
            "cleanup.excluded_paths".into(),
            json!(self.cleanup.excluded_paths),
        );
        m.insert(
            "reports_privacy.report_format".into(),
            json!(self.reports_privacy.report_format),
        );
        m.insert(
            "reports_privacy.report_retention_days".into(),
            json!(self.reports_privacy.report_retention_days),
        );
        m.insert(
            "reports_privacy.redact_paths_in_exports".into(),
            json!(self.reports_privacy.redact_paths_in_exports),
        );
        m.insert(
            "reports_privacy.include_window_titles_in_exports".into(),
            json!(self.reports_privacy.include_window_titles_in_exports),
        );
        m
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsEnvelope {
    pub schema_version: String,
    pub rev: u64,
    pub updated_at: String,
    pub settings: AppSettings,
}

impl Default for SettingsEnvelope {
    fn default() -> Self {
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION.into(),
            rev: 1,
            updated_at: now_iso_utc(),
            settings: AppSettings::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingSchemaEntry {
    pub key: &'static str,
    pub gui_section: &'static str,
    pub cli_flag: &'static str,
    pub mcp_tool: &'static str,
    pub value_type: &'static str,
    pub units: &'static str,
    pub allowed: &'static str,
    pub default_value: Value,
    /// `"safe_app_pref"` (directly applicable under `scoped_write`) or
    /// `"system_or_protection_plan"` (requires independent human approval plan).
    pub permission_class: &'static str,
    pub side_effects: &'static str,
    pub persistence: &'static str,
    pub runtime_consumer: &'static str,
    pub effective_timing: &'static str,
    pub restart_required: bool,
    pub regression_test: &'static str,
}

fn runtime_consumer_for_key(key: &str) -> (&'static str, &'static str, &'static str) {
    match key {
        "appearance.theme" | "appearance.density" | "appearance.ui_scale_pct" | "appearance.language" => (
            "ui/mod.rs + ui/theme.rs + layout_audit.rs",
            "desktop_ui_immediate",
            "layout_audit::tests::offscreen_layout_audit_honors_app_settings",
        ),
        "navigation.default_page" | "navigation.table_page_size" | "navigation.show_advanced_columns" => (
            "ui/mod.rs + ui/memory_view.rs + agent_core.rs + layout_audit.rs",
            "immediate",
            "layout_audit::tests::offscreen_layout_audit_honors_app_settings",
        ),
        "startup.launch_at_signin" | "startup.start_minimized_to_tray" | "startup.allowlist" => (
            "install.rs + tray.rs + native_collectors.rs::collect_startup_inventory",
            "next_operation",
            "settings_core::tests::full_settings_validation_apply_plan_and_rollback",
        ),
        "monitor.desired_enabled" | "monitor.watched_folders" | "monitor.exclusions" | "monitor.debounce_ms" | "monitor.max_event_backlog" => (
            "monitor_core.rs + scan_core.rs + cleanup_core.rs",
            "next_monitor_cycle",
            "v331_regressions::settings_exclusions_and_scan_limits_affect_runtime",
        ),
        "notifications.desktop_alerts" | "notifications.low_memory_alerts" | "notifications.canary_alerts" | "notifications.quiet_hours_enabled" => (
            "tray.rs + memory_core/alerts.rs + canary_core.rs",
            "immediate",
            "settings_core::tests::full_settings_validation_apply_plan_and_rollback",
        ),
        "scan.archives_enabled" | "scan.heuristics_enabled" | "scan.max_file_mb" | "scan.max_archive_entries" | "scan.max_archive_expanded_mb" | "scan.max_depth" | "scan.worker_threads" => (
            "scan_core.rs::RuleSnapshotSettings + agent_core.rs::scan.start",
            "next_scan",
            "v331_regressions::settings_exclusions_and_scan_limits_affect_runtime",
        ),
        "rules_cache.clean_cache_enabled" | "rules_cache.clean_cache_max_entries" | "rules_cache.auto_retire_obsolete_cache" => (
            "scan_core.rs::CleanCacheV2 + scan_path_with_cache_and_cancel_file",
            "next_scan",
            "v331_regressions::settings_exclusions_and_scan_limits_affect_runtime",
        ),
        k if k.starts_with("memory.") => (
            "native_collectors.rs::collect_or_refresh_memory + memory_core/alerts.rs + memory_core/policy.rs",
            "next_memory_sample",
            "settings_core::tests::full_settings_validation_apply_plan_and_rollback",
        ),
        k if k.starts_with("cleanup.") => (
            "cleanup_core.rs::CleanupPolicyContext + cleaner.rs + agent_core.rs",
            "next_cleanup",
            "cleanup_core::tests::p0_verified_app_cache_honors_category_exclusion_ancestor_guard_and_reversible_undo",
        ),
        k if k.starts_with("reports_privacy.") => (
            "agent_core.rs::report.export + scan_core.rs",
            "next_export",
            "v331_regressions::report_privacy_and_retention_settings_take_effect",
        ),
        _ => (
            "settings_core.rs",
            "immediate",
            "settings_core::tests::full_settings_validation_apply_plan_and_rollback",
        ),
    }
}

/// Complete machine-readable schema for all 52 typed RustyScan settings.
pub fn settings_schema() -> Vec<SettingSchemaEntry> {
    let d = AppSettings::default();
    let e = |key: &'static str,
             gui_section,
             value_type,
             units,
             allowed,
             default_value,
             permission_class,
             side_effects,
             persistence,
             restart_required| {
        let (runtime_consumer, effective_timing, regression_test) = runtime_consumer_for_key(key);
        SettingSchemaEntry {
            key,
            gui_section,
            cli_flag: "rustyscanctl settings apply|plan --changes '{\"<key>\":<val>}' --json",
            mcp_tool: if permission_class == "safe_app_pref" {
                "settings_apply"
            } else {
                "settings_plan"
            },
            value_type,
            units,
            allowed,
            default_value,
            permission_class,
            side_effects,
            persistence,
            runtime_consumer,
            effective_timing,
            restart_required,
            regression_test,
        }
    };

    vec![
        e("appearance.theme", "Settings > General > Appearance", "enum(string)", "none", "dark | light", json!(d.appearance.theme), "safe_app_pref", "Updates UI theme immediately", "settings.json + light.json", false),
        e("appearance.density", "Settings > General > Appearance", "enum(string)", "none", "compact | comfortable", json!(d.appearance.density), "safe_app_pref", "Adjusts UI row/card spacing", "settings.json", false),
        e("appearance.ui_scale_pct", "Settings > General > Appearance", "integer", "percent", "100..=150", json!(d.appearance.ui_scale_pct), "safe_app_pref", "Updates egui pixels_per_point scaling", "settings.json", false),
        e("appearance.language", "Settings > General > Appearance", "enum(string)", "ISO-639-1", "en", json!(d.appearance.language), "safe_app_pref", "Selects display locale", "settings.json", false),

        e("navigation.default_page", "Settings > General > Navigation", "enum(route)", "route_id", "overview|scan|alerts|canaries|vault|startup|network|browsers|cleanup|activity|memory|settings", json!(d.navigation.default_page), "safe_app_pref", "Sets initial desktop route on launch", "settings.json", false),
        e("navigation.table_page_size", "Settings > General > Tables", "integer", "rows", "10..=200", json!(d.navigation.table_page_size), "safe_app_pref", "Changes process/alert table pagination size", "settings.json", false),
        e("navigation.show_advanced_columns", "Settings > General > Tables", "boolean", "none", "true | false", json!(d.navigation.show_advanced_columns), "safe_app_pref", "Toggles extended columns in process/scan tables", "settings.json", false),

        e("startup.launch_at_signin", "Settings > General > Startup", "boolean", "none", "true | false", json!(d.startup.launch_at_signin), "system_or_protection_plan", "Changes per-user Windows sign-in task/Run entry", "settings.json + OS Task/Run", false),
        e("startup.start_minimized_to_tray", "Settings > General > Tray", "boolean", "none", "true | false", json!(d.startup.start_minimized_to_tray), "safe_app_pref", "Starts background monitor without window", "settings.json", false),
        e("startup.allowlist", "Settings > General > Startup Allowlist", "array(string)", "names", "0..=128 non-empty strings", json!(d.startup.allowlist), "system_or_protection_plan", "Protects named startup items from disabling", "settings.json + allowlist.json", false),

        e("monitor.desired_enabled", "Settings > General > Monitor", "boolean", "none", "true | false", json!(d.monitor.desired_enabled), "system_or_protection_plan", "Changes desired background monitor state", "settings.json + monitor.json", false),
        e("monitor.watched_folders", "Settings > General > Extra Monitored Folders", "array(path)", "paths", "0..=64 valid path strings", json!(d.monitor.watched_folders), "system_or_protection_plan", "Adds/removes live watched directories", "settings.json + folders.json", false),
        e("monitor.exclusions", "Settings > General > Exclusions", "array(path)", "paths", "0..=128 non-empty strings", json!(d.monitor.exclusions), "system_or_protection_plan", "Excludes paths from live monitoring/scans", "settings.json", false),
        e("monitor.debounce_ms", "Settings > General > Monitor", "integer", "milliseconds", "100..=10000", json!(d.monitor.debounce_ms), "safe_app_pref", "Sets watcher event coalescing window", "settings.json", false),
        e("monitor.max_event_backlog", "Settings > General > Monitor", "integer", "events", "64..=10000", json!(d.monitor.max_event_backlog), "safe_app_pref", "Caps queued watcher events before loss counter", "settings.json", false),

        e("notifications.desktop_alerts", "Settings > General > Notifications", "boolean", "none", "true | false", json!(d.notifications.desktop_alerts), "safe_app_pref", "Toggles tray alert banners", "settings.json", false),
        e("notifications.low_memory_alerts", "Memory > Alerts", "boolean", "none", "true | false", json!(d.notifications.low_memory_alerts), "safe_app_pref", "Toggles low-RAM pressure notifications", "settings.json + memory_settings.json", false),
        e("notifications.canary_alerts", "Canaries", "boolean", "none", "true | false", json!(d.notifications.canary_alerts), "system_or_protection_plan", "Toggles canary trip notifications", "settings.json", false),
        e("notifications.quiet_hours_enabled", "Settings > General > Notifications", "boolean", "none", "true | false", json!(d.notifications.quiet_hours_enabled), "safe_app_pref", "Suppresses non-critical banners during quiet hours", "settings.json", false),

        e("scan.archives_enabled", "Settings > Signatures & Scan", "boolean", "none", "true | false", json!(d.scan.archives_enabled), "system_or_protection_plan", "Changes rule_digest and ZIP inspection behavior", "settings.json", false),
        e("scan.heuristics_enabled", "Settings > Signatures & Scan", "boolean", "none", "true | false", json!(d.scan.heuristics_enabled), "system_or_protection_plan", "Changes rule_digest and heuristic detection", "settings.json", false),
        e("scan.max_file_mb", "Settings > Signatures & Scan", "integer", "MiB", "1..=512", json!(d.scan.max_file_mb), "system_or_protection_plan", "Changes rule_digest and max scanned file size", "settings.json", false),
        e("scan.max_archive_entries", "Settings > Signatures & Scan", "integer", "entries", "16..=2048", json!(d.scan.max_archive_entries), "system_or_protection_plan", "Changes rule_digest and ZIP entry cap", "settings.json", false),
        e("scan.max_archive_expanded_mb", "Settings > Signatures & Scan", "integer", "MiB", "4..=512", json!(d.scan.max_archive_expanded_mb), "system_or_protection_plan", "Changes rule_digest and ZIP expansion cap", "settings.json", false),
        e("scan.max_depth", "Settings > Signatures & Scan", "integer", "levels", "4..=64", json!(d.scan.max_depth), "safe_app_pref", "Caps recursive folder walk depth", "settings.json", false),
        e("scan.worker_threads", "Settings > Signatures & Scan", "integer", "threads", "0..=32 (0=auto)", json!(d.scan.worker_threads), "safe_app_pref", "Limits parallel hashing workers", "settings.json", false),

        e("rules_cache.clean_cache_enabled", "Settings > Signatures & Cache", "boolean", "none", "true | false", json!(d.rules_cache.clean_cache_enabled), "system_or_protection_plan", "Enables/disables CleanCacheV2 reuse", "settings.json", false),
        e("rules_cache.clean_cache_max_entries", "Settings > Signatures & Cache", "integer", "entries", "1000..=500000", json!(d.rules_cache.clean_cache_max_entries), "safe_app_pref", "Caps persisted CleanCacheV2 size", "settings.json", false),
        e("rules_cache.auto_retire_obsolete_cache", "Settings > Signatures & Cache", "boolean", "none", "true | false", json!(d.rules_cache.auto_retire_obsolete_cache), "safe_app_pref", "Prunes stale rule_digest entries on save", "settings.json", false),

        e("memory.sample_interval_ms", "Memory > Alerts & Timing", "integer", "milliseconds", "500..=10000", json!(d.memory.sample_interval_ms), "safe_app_pref", "Adjusts live sampler cadence", "settings.json + memory_settings.json", false),
        e("memory.history_window_secs", "Memory > Overview", "integer", "seconds", "60..=3600", json!(d.memory.history_window_secs), "safe_app_pref", "Adjusts time-series chart window", "settings.json + memory_settings.json", false),
        e("memory.retention_samples", "Memory > Overview", "integer", "samples", "60..=7200", json!(d.memory.retention_samples), "safe_app_pref", "Caps in-memory sample ring buffer", "settings.json", false),
        e("memory.available_mib_threshold", "Memory > Alerts", "integer", "MiB", "256..=16384", json!(d.memory.available_mib_threshold), "safe_app_pref", "Low-RAM alert MiB trigger", "settings.json + memory_settings.json", false),
        e("memory.available_pct_threshold", "Memory > Alerts", "number", "percent", "3.0..=50.0", json!(d.memory.available_pct_threshold), "safe_app_pref", "Low-RAM alert percentage trigger", "settings.json + memory_settings.json", false),
        e("memory.commit_pct_threshold", "Memory > Alerts", "number", "percent", "50.0..=99.0", json!(d.memory.commit_pct_threshold), "safe_app_pref", "Commit corroboration threshold", "settings.json + memory_settings.json", false),
        e("memory.pages_per_sec_threshold", "Memory > Alerts", "number", "pages/sec", "5.0..=5000.0", json!(d.memory.pages_per_sec_threshold), "safe_app_pref", "Paging corroboration threshold", "settings.json + memory_settings.json", false),
        e("memory.sustain_secs", "Memory > Alerts", "integer", "seconds", "5..=600", json!(d.memory.sustain_secs), "safe_app_pref", "Required pressure duration before alert", "settings.json + memory_settings.json", false),
        e("memory.cooldown_secs", "Memory > Alerts", "integer", "seconds", "30..=3600", json!(d.memory.cooldown_secs), "safe_app_pref", "Minimum interval between repeat alerts", "settings.json + memory_settings.json", false),
        e("memory.recovery_margin_mib", "Memory > Alerts", "integer", "MiB", "128..=4096", json!(d.memory.recovery_margin_mib), "safe_app_pref", "Hysteresis MiB recovery buffer", "settings.json + memory_settings.json", false),
        e("memory.recovery_margin_pct", "Memory > Alerts", "number", "percent", "1.0..=25.0", json!(d.memory.recovery_margin_pct), "safe_app_pref", "Hysteresis % recovery buffer", "settings.json + memory_settings.json", false),
        e("memory.require_corroboration", "Memory > Alerts", "boolean", "none", "true | false", json!(d.memory.require_corroboration), "safe_app_pref", "Requires commit or paging pressure with low RAM", "settings.json + memory_settings.json", false),
        e("memory.abandoned_grace_secs", "Memory > Findings", "integer", "seconds", "60..=3600", json!(d.memory.abandoned_grace_secs), "safe_app_pref", "Grace period before flagging abandoned worker", "settings.json + memory_settings.json", false),
        e("memory.growth_window_secs", "Memory > Findings", "integer", "seconds", "60..=3600", json!(d.memory.growth_window_secs), "safe_app_pref", "Observation window for sustained RAM growth", "settings.json + memory_settings.json", false),
        e("memory.growth_delta_mib", "Memory > Findings", "integer", "MiB", "32..=4096", json!(d.memory.growth_delta_mib), "safe_app_pref", "Minimum MiB rise to flag sustained growth", "settings.json + memory_settings.json", false),

        e("cleanup.recoverable_by_default", "Cleanup", "boolean", "none", "true | false", json!(d.cleanup.recoverable_by_default), "system_or_protection_plan", "Controls reversible staging vs permanent delete default", "settings.json", false),
        e("cleanup.undo_retention_days", "Cleanup", "integer", "days", "1..=90", json!(d.cleanup.undo_retention_days), "safe_app_pref", "Retention window for CleanupUndo staging", "settings.json", false),
        e("cleanup.selected_categories", "Cleanup", "array(string)", "categories", "subset of temp_files|crash_dumps|shader_cache|thumbnail_cache|app_cache|logs", json!(d.cleanup.selected_categories), "safe_app_pref", "Default selected cleanup categories", "settings.json", false),
        e("cleanup.excluded_paths", "Cleanup", "array(path)", "paths", "0..=128 non-empty strings", json!(d.cleanup.excluded_paths), "system_or_protection_plan", "Protects paths from cleanup preview/apply", "settings.json", false),

        e("reports_privacy.report_format", "Settings > Reports & Privacy", "enum(string)", "none", "html_and_json | json | html", json!(d.reports_privacy.report_format), "safe_app_pref", "Chooses generated scan report files", "settings.json", false),
        e("reports_privacy.report_retention_days", "Settings > Reports & Privacy", "integer", "days", "1..=365", json!(d.reports_privacy.report_retention_days), "safe_app_pref", "Retention duration for local scan reports", "settings.json", false),
        e("reports_privacy.redact_paths_in_exports", "Settings > Reports & Privacy", "boolean", "none", "true | false", json!(d.reports_privacy.redact_paths_in_exports), "system_or_protection_plan", "Redacts user profile paths in exported reports", "settings.json", false),
        e("reports_privacy.include_window_titles_in_exports", "Settings > Reports & Privacy", "boolean", "none", "true | false", json!(d.reports_privacy.include_window_titles_in_exports), "system_or_protection_plan", "Controls whether window titles appear in memory exports", "settings.json", false),
    ]
}

pub fn load_settings_in(data_dir: &Path) -> AppSettings {
    load_envelope(data_dir).settings
}

/// Write-ahead transaction journal persisted in `settings_tx.json` so crashes or partial I/O
/// failures across `settings.json`, `settings_history.json`, and legacy mirror files always
/// recover deterministically to one single consistent revision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsTransactionJournal {
    pub tx_id: String,
    pub prev_envelope: Option<SettingsEnvelope>,
    pub prev_history: Option<Vec<SettingsEnvelope>>,
    pub prev_memory_settings: Option<MemorySettings>,
    pub prev_light_existed: bool,
    pub prev_monitor_existed: bool,
    pub prev_folders_existed: bool,
    pub prev_allowlist_existed: bool,
    pub prev_memory_existed: bool,
    pub prev_settings_existed: bool,
    pub prev_history_existed: bool,
    pub next_envelope: SettingsEnvelope,
    pub next_history: Option<Vec<SettingsEnvelope>>,
    pub next_memory_settings: MemorySettings,
}

/// Deterministic fault-injection points for verifying crash recovery after every write step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveFailPoint {
    None,
    AfterJournal,
    AfterHistory,
    AfterPrimarySettings,
    AfterLightMirror,
    AfterMonitorMirror,
    AfterFoldersMirror,
    AfterAllowlistMirror,
    AfterMemoryMirror,
}

fn write_mirrors_for(
    data_dir: &Path,
    env: &SettingsEnvelope,
    mem: &MemorySettings,
    failpoint: SaveFailPoint,
) -> io::Result<()> {
    write_json_in(
        data_dir,
        "light.json",
        &json!(env.settings.appearance.theme == "light"),
    )?;
    if failpoint == SaveFailPoint::AfterLightMirror {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after light.json mirror",
        ));
    }
    write_json_in(
        data_dir,
        "monitor.json",
        &json!(env.settings.monitor.desired_enabled),
    )?;
    if failpoint == SaveFailPoint::AfterMonitorMirror {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after monitor.json mirror",
        ));
    }
    write_typed_in(
        data_dir,
        "folders.json",
        &env.settings.monitor.watched_folders,
    )?;
    if failpoint == SaveFailPoint::AfterFoldersMirror {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after folders.json mirror",
        ));
    }
    write_typed_in(data_dir, "allowlist.json", &env.settings.startup.allowlist)?;
    if failpoint == SaveFailPoint::AfterAllowlistMirror {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after allowlist.json mirror",
        ));
    }
    write_typed_in(data_dir, "memory_settings.json", mem)?;
    if failpoint == SaveFailPoint::AfterMemoryMirror {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after memory_settings.json mirror",
        ));
    }
    Ok(())
}

fn rollback_tx_to_prev(data_dir: &Path, tx: &SettingsTransactionJournal) -> io::Result<()> {
    if let Some(ref prev_env) = tx.prev_envelope {
        if tx.prev_settings_existed {
            write_typed_in(data_dir, SETTINGS_FILE, prev_env)?;
        } else {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_FILE));
        }
        if tx.prev_history_existed {
            if let Some(ref ph) = tx.prev_history {
                write_typed_in(data_dir, SETTINGS_HISTORY_FILE, ph)?;
            }
        } else {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_HISTORY_FILE));
        }
        if tx.prev_light_existed {
            write_json_in(
                data_dir,
                "light.json",
                &json!(prev_env.settings.appearance.theme == "light"),
            )?;
        } else {
            let _ = std::fs::remove_file(data_dir.join("light.json"));
        }
        if tx.prev_monitor_existed {
            write_json_in(
                data_dir,
                "monitor.json",
                &json!(prev_env.settings.monitor.desired_enabled),
            )?;
        } else {
            let _ = std::fs::remove_file(data_dir.join("monitor.json"));
        }
        if tx.prev_folders_existed {
            write_typed_in(
                data_dir,
                "folders.json",
                &prev_env.settings.monitor.watched_folders,
            )?;
        } else {
            let _ = std::fs::remove_file(data_dir.join("folders.json"));
        }
        if tx.prev_allowlist_existed {
            write_typed_in(
                data_dir,
                "allowlist.json",
                &prev_env.settings.startup.allowlist,
            )?;
        } else {
            let _ = std::fs::remove_file(data_dir.join("allowlist.json"));
        }
        if tx.prev_memory_existed {
            if let Some(ref pm) = tx.prev_memory_settings {
                let _ = write_typed_in(data_dir, "memory_settings.json", pm);
            }
        } else {
            let _ = std::fs::remove_file(data_dir.join("memory_settings.json"));
        }
    } else {
        // No previous envelope existed before this transaction
        if !tx.prev_settings_existed {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_FILE));
        }
        if !tx.prev_history_existed {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_HISTORY_FILE));
        }
        if !tx.prev_light_existed {
            let _ = std::fs::remove_file(data_dir.join("light.json"));
        }
        if !tx.prev_monitor_existed {
            let _ = std::fs::remove_file(data_dir.join("monitor.json"));
        }
        if !tx.prev_folders_existed {
            let _ = std::fs::remove_file(data_dir.join("folders.json"));
        }
        if !tx.prev_allowlist_existed {
            let _ = std::fs::remove_file(data_dir.join("allowlist.json"));
        }
        if tx.prev_memory_existed {
            if let Some(ref pm) = tx.prev_memory_settings {
                let _ = write_typed_in(data_dir, "memory_settings.json", pm);
            }
        } else {
            let _ = std::fs::remove_file(data_dir.join("memory_settings.json"));
        }
    }
    Ok(())
}

fn recover_settings_tx_locked(data_dir: &Path) -> io::Result<bool> {
    let tx_path = data_dir.join(SETTINGS_TX_FILE);
    if !tx_path.exists() {
        return Ok(false);
    }
    let Some(tx) = read_typed_in::<SettingsTransactionJournal>(data_dir, SETTINGS_TX_FILE) else {
        // Corrupt or unreadable journal: remove safely so we do not wedge startup
        let _ = std::fs::remove_file(&tx_path);
        return Ok(false);
    };

    // Determine commit point: did `settings.json` already atomically commit `next_envelope.rev`?
    let primary_committed =
        read_typed_in::<SettingsEnvelope>(data_dir, SETTINGS_FILE).is_some_and(|env| {
            env.rev == tx.next_envelope.rev && env.updated_at == tx.next_envelope.updated_at
        });

    if primary_committed {
        // Roll forward: finish writing history & all 5 mirrors so every file matches `next_envelope`.
        if let Some(ref nh) = tx.next_history {
            write_typed_in(data_dir, SETTINGS_HISTORY_FILE, nh)?;
        }
        write_mirrors_for(
            data_dir,
            &tx.next_envelope,
            &tx.next_memory_settings,
            SaveFailPoint::None,
        )?;
    } else {
        // Primary `settings.json` never committed `next_envelope` — roll back cleanly to `prev_envelope`.
        rollback_tx_to_prev(data_dir, &tx)?;
    }

    let _ = std::fs::remove_file(&tx_path);
    Ok(true)
}

/// Recover any pending interrupted settings transaction journal left by an earlier crash.
pub fn recover_pending_settings_tx(data_dir: &Path) -> io::Result<bool> {
    if !data_dir.join(SETTINGS_TX_FILE).exists() {
        return Ok(false);
    }
    let _fl =
        crate::data_root::acquire_file_lock(data_dir, "settings_io", 5_000).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "Timed out acquiring settings_io lock",
            )
        })?;
    recover_settings_tx_locked(data_dir)
}

pub fn load_envelope(data_dir: &Path) -> SettingsEnvelope {
    let _ = recover_pending_settings_tx(data_dir);
    if let Some(env) = read_typed_in::<SettingsEnvelope>(data_dir, SETTINGS_FILE) {
        return env;
    }
    // Seamless migration from v3.0/v3.1/v3.2 legacy files if settings.json does not exist yet.
    let mut s = AppSettings::default();
    if let Some(light) = read_json_in(data_dir, "light.json").as_bool() {
        s.appearance.theme = if light { "light".into() } else { "dark".into() };
    }
    if let Some(mon) = read_json_in(data_dir, "monitor.json").as_bool() {
        s.monitor.desired_enabled = mon;
    }
    if let Some(folders) = read_typed_in::<Vec<String>>(data_dir, "folders.json") {
        s.monitor.watched_folders = folders;
    }
    if let Some(allow) = read_typed_in::<Vec<String>>(data_dir, "allowlist.json") {
        s.startup.allowlist = allow;
    }
    if let Some(mem) = read_typed_in::<MemorySettings>(data_dir, "memory_settings.json") {
        s.memory.sample_interval_ms = mem.effective_visible_poll_ms().clamp(500, 10_000);
        s.memory.history_window_secs = mem.history_window_secs.clamp(60, 3600);
        s.notifications.low_memory_alerts = mem.alerts.enabled;
        s.memory.available_mib_threshold = mem.alerts.available_mib_threshold.clamp(256, 16384);
        s.memory.available_pct_threshold = mem.alerts.available_pct_threshold.clamp(3.0, 50.0);
        s.memory.commit_pct_threshold = mem.alerts.commit_pct_threshold.clamp(50.0, 99.0);
        s.memory.pages_per_sec_threshold = mem.alerts.pages_per_sec_threshold.clamp(5.0, 5000.0);
        s.memory.sustain_secs = mem.alerts.sustain_secs.clamp(5, 600);
        s.memory.cooldown_secs = mem.alerts.cooldown_secs.clamp(30, 3600);
        s.memory.recovery_margin_mib = mem.alerts.recovery_margin_mib.clamp(128, 4096);
        s.memory.recovery_margin_pct = mem.alerts.recovery_margin_pct.clamp(1.0, 25.0);
        s.memory.require_corroboration = mem.alerts.require_corroboration;
    }
    SettingsEnvelope {
        schema_version: SETTINGS_SCHEMA_VERSION.into(),
        rev: 1,
        updated_at: now_iso_utc(),
        settings: s,
    }
}

fn save_envelope_internal(
    data_dir: &Path,
    prev: Option<&SettingsEnvelope>,
    next: &SettingsEnvelope,
    failpoint: SaveFailPoint,
    rollback_on_error: bool,
) -> io::Result<()> {
    let _fl =
        crate::data_root::acquire_file_lock(data_dir, "settings_io", 5_000).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "Timed out acquiring settings_io lock; refusing unlocked settings write",
            )
        })?;

    // Complete/heal any prior crashed transaction before starting a new one.
    recover_settings_tx_locked(data_dir)?;

    let prev_settings_existed = data_dir.join(SETTINGS_FILE).is_file();
    let prev_history_existed = data_dir.join(SETTINGS_HISTORY_FILE).is_file();
    let prev_light_existed = data_dir.join("light.json").is_file();
    let prev_monitor_existed = data_dir.join("monitor.json").is_file();
    let prev_folders_existed = data_dir.join("folders.json").is_file();
    let prev_allowlist_existed = data_dir.join("allowlist.json").is_file();
    let prev_memory_existed = data_dir.join("memory_settings.json").is_file();

    let prev_envelope = prev
        .cloned()
        .or_else(|| read_typed_in::<SettingsEnvelope>(data_dir, SETTINGS_FILE));
    let prev_history: Option<Vec<SettingsEnvelope>> = if prev_history_existed {
        read_typed_in(data_dir, SETTINGS_HISTORY_FILE)
    } else {
        None
    };
    let existing_mem: Option<MemorySettings> = read_typed_in(data_dir, "memory_settings.json");

    let next_history = prev.map(|p| {
        let mut hist = prev_history.clone().unwrap_or_default();
        hist.push(p.clone());
        if hist.len() > 25 {
            let drain = hist.len() - 25;
            hist.drain(0..drain);
        }
        hist
    });
    let next_memory_settings = next
        .settings
        .to_memory_settings_preserving(existing_mem.as_ref());

    let tx = SettingsTransactionJournal {
        tx_id: format!("stx-{}-{}", crate::data_root::now_unix_ms(), next.rev),
        prev_envelope,
        prev_history,
        prev_memory_settings: existing_mem,
        prev_light_existed,
        prev_monitor_existed,
        prev_folders_existed,
        prev_allowlist_existed,
        prev_memory_existed,
        prev_settings_existed,
        prev_history_existed,
        next_envelope: next.clone(),
        next_history: next_history.clone(),
        next_memory_settings: next_memory_settings.clone(),
    };

    // Step 0: Write durable write-ahead journal first.
    write_typed_in(data_dir, SETTINGS_TX_FILE, &tx)?;
    if failpoint == SaveFailPoint::AfterJournal {
        if rollback_on_error {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_TX_FILE));
        }
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated crash after settings_tx.json journal",
        ));
    }

    let apply_res: io::Result<()> = (|| {
        // Step 1: Write history
        if let Some(ref nh) = next_history {
            write_typed_in(data_dir, SETTINGS_HISTORY_FILE, nh)?;
            if failpoint == SaveFailPoint::AfterHistory {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated crash after settings_history.json",
                ));
            }
        }

        // Step 2: Atomically commit primary settings.json
        write_typed_in(data_dir, SETTINGS_FILE, next)?;
        if failpoint == SaveFailPoint::AfterPrimarySettings {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated crash after settings.json",
            ));
        }

        // Steps 3-7: Write all 5 backward-compatible mirror files
        write_mirrors_for(data_dir, next, &next_memory_settings, failpoint)?;
        Ok(())
    })();

    match apply_res {
        Ok(()) => {
            let _ = std::fs::remove_file(data_dir.join(SETTINGS_TX_FILE));
            Ok(())
        }
        Err(e) => {
            if rollback_on_error {
                if rollback_tx_to_prev(data_dir, &tx).is_ok() {
                    let _ = std::fs::remove_file(data_dir.join(SETTINGS_TX_FILE));
                }
            }
            Err(e)
        }
    }
}

pub fn save_envelope(
    data_dir: &Path,
    prev: Option<&SettingsEnvelope>,
    next: &SettingsEnvelope,
) -> io::Result<()> {
    save_envelope_internal(data_dir, prev, next, SaveFailPoint::None, true)
}

/// Test/diagnostic helper that simulates an abrupt process crash immediately after `failpoint`
/// without running live rollback, leaving `settings_tx.json` on disk for crash-recovery testing.
pub fn save_envelope_simulate_crash_at(
    data_dir: &Path,
    prev: Option<&SettingsEnvelope>,
    next: &SettingsEnvelope,
    failpoint: SaveFailPoint,
) -> io::Result<()> {
    save_envelope_internal(data_dir, prev, next, failpoint, false)
}

/// Persist user-managed `MemorySettings` (dismissed findings, ignored processes, opt-in tab
/// consent, alert thresholds, exact millisecond polling intervals) atomically under the shared
/// `settings_io` lock while keeping `settings.json` synchronized without clobbering unrelated prefs.
pub fn save_memory_settings_synced(data_dir: &Path, mem: &MemorySettings) -> io::Result<()> {
    let _fl =
        crate::data_root::acquire_file_lock(data_dir, "settings_io", 5_000).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "Timed out acquiring settings_io lock",
            )
        })?;
    recover_settings_tx_locked(data_dir)?;
    write_typed_in(data_dir, "memory_settings.json", mem)?;
    if let Some(mut env) = read_typed_in::<SettingsEnvelope>(data_dir, SETTINGS_FILE) {
        let vis_ms = mem.effective_visible_poll_ms().clamp(500, 10_000);
        let changed = env.settings.memory.sample_interval_ms != vis_ms
            || env.settings.memory.history_window_secs != mem.history_window_secs
            || env.settings.notifications.low_memory_alerts != mem.alerts.enabled
            || env.settings.memory.available_mib_threshold != mem.alerts.available_mib_threshold
            || (env.settings.memory.available_pct_threshold - mem.alerts.available_pct_threshold)
                .abs()
                > f64::EPSILON
            || (env.settings.memory.commit_pct_threshold - mem.alerts.commit_pct_threshold).abs()
                > f64::EPSILON
            || (env.settings.memory.pages_per_sec_threshold - mem.alerts.pages_per_sec_threshold)
                .abs()
                > f64::EPSILON
            || env.settings.memory.sustain_secs != mem.alerts.sustain_secs
            || env.settings.memory.cooldown_secs != mem.alerts.cooldown_secs
            || env.settings.memory.recovery_margin_mib != mem.alerts.recovery_margin_mib
            || (env.settings.memory.recovery_margin_pct - mem.alerts.recovery_margin_pct).abs()
                > f64::EPSILON
            || env.settings.memory.require_corroboration != mem.alerts.require_corroboration;
        if changed {
            env.settings.memory.sample_interval_ms = vis_ms;
            env.settings.memory.history_window_secs = mem.history_window_secs.clamp(60, 3600);
            env.settings.notifications.low_memory_alerts = mem.alerts.enabled;
            env.settings.memory.available_mib_threshold =
                mem.alerts.available_mib_threshold.clamp(256, 16384);
            env.settings.memory.available_pct_threshold =
                mem.alerts.available_pct_threshold.clamp(3.0, 50.0);
            env.settings.memory.commit_pct_threshold =
                mem.alerts.commit_pct_threshold.clamp(50.0, 99.0);
            env.settings.memory.pages_per_sec_threshold =
                mem.alerts.pages_per_sec_threshold.clamp(5.0, 5000.0);
            env.settings.memory.sustain_secs = mem.alerts.sustain_secs.clamp(5, 600);
            env.settings.memory.cooldown_secs = mem.alerts.cooldown_secs.clamp(30, 3600);
            env.settings.memory.recovery_margin_mib =
                mem.alerts.recovery_margin_mib.clamp(128, 4096);
            env.settings.memory.recovery_margin_pct =
                mem.alerts.recovery_margin_pct.clamp(1.0, 25.0);
            env.settings.memory.require_corroboration = mem.alerts.require_corroboration;
            env.rev = env.rev.saturating_add(1);
            env.updated_at = now_iso_utc();
            write_typed_in(data_dir, SETTINGS_FILE, &env)?;
        }
    }
    Ok(())
}

/// Flatten either dotted keys (`{"appearance.theme": "light"}`) or nested section objects
/// (`{"appearance": {"theme": "light"}}`) into canonical dotted keys.
/// Also accepts legacy short aliases (`theme` -> `appearance.theme`, `monitor_enabled` -> `monitor.desired_enabled`).
pub fn flatten_patch(raw: &Value) -> Result<BTreeMap<String, Value>, Vec<String>> {
    let Some(obj) = raw.as_object() else {
        return Err(vec!["Settings patch must be a JSON object".into()]);
    };
    let mut out = BTreeMap::new();
    let mut errors = Vec::new();
    for (k, v) in obj {
        // Explicit hard block against touching agent policy or safety locks through settings
        if k.starts_with("agent")
            || k.contains("approval")
            || k.contains("permission")
            || k == "follow_symlinks"
        {
            errors.push(format!(
                "Forbidden key '{k}': agent permissions, approval policy, and safety locks cannot be modified via settings"
            ));
            continue;
        }
        if let Some(sub) = v.as_object() {
            for (sk, sv) in sub {
                out.insert(format!("{k}.{sk}"), sv.clone());
            }
        } else {
            let mapped = match k.as_str() {
                "theme" => "appearance.theme".to_string(),
                "monitor_enabled" => "monitor.desired_enabled".to_string(),
                _ => k.clone(),
            };
            out.insert(mapped, v.clone());
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub requires_human_plan: bool,
    pub plan_keys: Vec<String>,
    pub safe_keys: Vec<String>,
    pub normalized_patch: BTreeMap<String, Value>,
    pub preview_settings: Option<AppSettings>,
}

fn as_u64_in(v: &Value, key: &str, min: u64, max: u64) -> Result<u64, String> {
    let n = v
        .as_u64()
        .ok_or_else(|| format!("'{key}' must be an integer between {min} and {max}"))?;
    if n < min || n > max {
        return Err(format!(
            "'{key}' value {n} out of allowed range {min}..={max}"
        ));
    }
    Ok(n)
}

fn as_f64_in(v: &Value, key: &str, min: f64, max: f64) -> Result<f64, String> {
    let n = v
        .as_f64()
        .ok_or_else(|| format!("'{key}' must be a finite number between {min} and {max}"))?;
    if !n.is_finite() || n < min || n > max {
        return Err(format!(
            "'{key}' value {n} out of allowed range {min}..={max}"
        ));
    }
    Ok(n)
}

fn as_bool_key(v: &Value, key: &str) -> Result<bool, String> {
    v.as_bool()
        .ok_or_else(|| format!("'{key}' must be a boolean (true or false)"))
}

fn as_string_vec(v: &Value, key: &str, max_items: usize) -> Result<Vec<String>, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("'{key}' must be an array of strings"))?;
    if arr.len() > max_items {
        return Err(format!("'{key}' exceeds maximum {max_items} items"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("'{key}' elements must be strings"))?
            .trim();
        if s.is_empty() || s.len() > 512 || s.chars().any(char::is_control) {
            return Err(format!("'{key}' contains an empty or invalid entry"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn validate_patch(current: &AppSettings, raw_patch: &Value) -> ValidationResult {
    let flat = match flatten_patch(raw_patch) {
        Ok(f) => f,
        Err(errors) => {
            return ValidationResult {
                valid: false,
                errors,
                requires_human_plan: false,
                plan_keys: vec![],
                safe_keys: vec![],
                normalized_patch: BTreeMap::new(),
                preview_settings: None,
            };
        }
    };

    if flat.is_empty() {
        return ValidationResult {
            valid: false,
            errors: vec!["Settings patch cannot be empty".into()],
            requires_human_plan: false,
            plan_keys: vec![],
            safe_keys: vec![],
            normalized_patch: BTreeMap::new(),
            preview_settings: None,
        };
    }

    let schema = settings_schema();
    let mut next = current.clone();
    let mut errors = Vec::new();
    let mut plan_keys = Vec::new();
    let mut safe_keys = Vec::new();
    let mut normalized_patch = BTreeMap::new();

    for (k, v) in &flat {
        let Some(spec) = schema.iter().find(|s| s.key == k) else {
            errors.push(format!("Unknown setting key: '{k}'"));
            continue;
        };
        if spec.permission_class == "system_or_protection_plan" {
            plan_keys.push(k.clone());
        } else {
            safe_keys.push(k.clone());
        }

        let r: Result<Value, String> = match k.as_str() {
            "appearance.theme" => match v.as_str() {
                Some("dark") => {
                    next.appearance.theme = "dark".into();
                    Ok(json!("dark"))
                }
                Some("light") => {
                    next.appearance.theme = "light".into();
                    Ok(json!("light"))
                }
                _ => Err("'appearance.theme' must be 'dark' or 'light'".into()),
            },
            "appearance.density" => match v.as_str() {
                Some("compact") => {
                    next.appearance.density = "compact".into();
                    Ok(json!("compact"))
                }
                Some("comfortable") => {
                    next.appearance.density = "comfortable".into();
                    Ok(json!("comfortable"))
                }
                _ => Err("'appearance.density' must be 'compact' or 'comfortable'".into()),
            },
            "appearance.ui_scale_pct" => as_u64_in(v, k, 100, 150).map(|n| {
                next.appearance.ui_scale_pct = n as u32;
                json!(n)
            }),
            "appearance.language" => match v.as_str() {
                Some("en") => {
                    next.appearance.language = "en".into();
                    Ok(json!("en"))
                }
                _ => Err("'appearance.language' currently supports only 'en'".into()),
            },
            "navigation.default_page" => match v.as_str().and_then(resolve_route) {
                Some(r) => {
                    next.navigation.default_page = r.canonical_id.into();
                    Ok(json!(r.canonical_id))
                }
                None => Err("'navigation.default_page' must be a valid canonical route ID".into()),
            },
            "navigation.table_page_size" => as_u64_in(v, k, 10, 200).map(|n| {
                next.navigation.table_page_size = n as u32;
                json!(n)
            }),
            "navigation.show_advanced_columns" => as_bool_key(v, k).map(|b| {
                next.navigation.show_advanced_columns = b;
                json!(b)
            }),

            "startup.launch_at_signin" => as_bool_key(v, k).map(|b| {
                next.startup.launch_at_signin = b;
                json!(b)
            }),
            "startup.start_minimized_to_tray" => as_bool_key(v, k).map(|b| {
                next.startup.start_minimized_to_tray = b;
                json!(b)
            }),
            "startup.allowlist" => as_string_vec(v, k, 128).map(|a| {
                next.startup.allowlist = a.clone();
                json!(a)
            }),

            "monitor.desired_enabled" => as_bool_key(v, k).map(|b| {
                next.monitor.desired_enabled = b;
                json!(b)
            }),
            "monitor.watched_folders" => as_string_vec(v, k, 64).map(|a| {
                next.monitor.watched_folders = a.clone();
                json!(a)
            }),
            "monitor.exclusions" => as_string_vec(v, k, 128).map(|a| {
                next.monitor.exclusions = a.clone();
                json!(a)
            }),
            "monitor.debounce_ms" => as_u64_in(v, k, 100, 10_000).map(|n| {
                next.monitor.debounce_ms = n;
                json!(n)
            }),
            "monitor.max_event_backlog" => as_u64_in(v, k, 64, 10_000).map(|n| {
                next.monitor.max_event_backlog = n as u32;
                json!(n)
            }),

            "notifications.desktop_alerts" => as_bool_key(v, k).map(|b| {
                next.notifications.desktop_alerts = b;
                json!(b)
            }),
            "notifications.low_memory_alerts" => as_bool_key(v, k).map(|b| {
                next.notifications.low_memory_alerts = b;
                json!(b)
            }),
            "notifications.canary_alerts" => as_bool_key(v, k).map(|b| {
                next.notifications.canary_alerts = b;
                json!(b)
            }),
            "notifications.quiet_hours_enabled" => as_bool_key(v, k).map(|b| {
                next.notifications.quiet_hours_enabled = b;
                json!(b)
            }),

            "scan.archives_enabled" => as_bool_key(v, k).map(|b| {
                next.scan.archives_enabled = b;
                json!(b)
            }),
            "scan.heuristics_enabled" => as_bool_key(v, k).map(|b| {
                next.scan.heuristics_enabled = b;
                json!(b)
            }),
            "scan.max_file_mb" => as_u64_in(v, k, 1, 512).map(|n| {
                next.scan.max_file_mb = n;
                json!(n)
            }),
            "scan.max_archive_entries" => as_u64_in(v, k, 16, 2048).map(|n| {
                next.scan.max_archive_entries = n as u32;
                json!(n)
            }),
            "scan.max_archive_expanded_mb" => as_u64_in(v, k, 4, 512).map(|n| {
                next.scan.max_archive_expanded_mb = n;
                json!(n)
            }),
            "scan.max_depth" => as_u64_in(v, k, 4, 64).map(|n| {
                next.scan.max_depth = n as u32;
                json!(n)
            }),
            "scan.worker_threads" => as_u64_in(v, k, 0, 32).map(|n| {
                next.scan.worker_threads = n as u32;
                json!(n)
            }),

            "rules_cache.clean_cache_enabled" => as_bool_key(v, k).map(|b| {
                next.rules_cache.clean_cache_enabled = b;
                json!(b)
            }),
            "rules_cache.clean_cache_max_entries" => as_u64_in(v, k, 1000, 500_000).map(|n| {
                next.rules_cache.clean_cache_max_entries = n as u32;
                json!(n)
            }),
            "rules_cache.auto_retire_obsolete_cache" => as_bool_key(v, k).map(|b| {
                next.rules_cache.auto_retire_obsolete_cache = b;
                json!(b)
            }),

            "memory.sample_interval_ms" => as_u64_in(v, k, 500, 10_000).map(|n| {
                next.memory.sample_interval_ms = n;
                json!(n)
            }),
            "memory.history_window_secs" => as_u64_in(v, k, 60, 3600).map(|n| {
                next.memory.history_window_secs = n;
                json!(n)
            }),
            "memory.retention_samples" => as_u64_in(v, k, 60, 7200).map(|n| {
                next.memory.retention_samples = n as u32;
                json!(n)
            }),
            "memory.available_mib_threshold" => as_u64_in(v, k, 256, 16384).map(|n| {
                next.memory.available_mib_threshold = n;
                json!(n)
            }),
            "memory.available_pct_threshold" => as_f64_in(v, k, 3.0, 50.0).map(|n| {
                next.memory.available_pct_threshold = n;
                json!(n)
            }),
            "memory.commit_pct_threshold" => as_f64_in(v, k, 50.0, 99.0).map(|n| {
                next.memory.commit_pct_threshold = n;
                json!(n)
            }),
            "memory.pages_per_sec_threshold" => as_f64_in(v, k, 5.0, 5000.0).map(|n| {
                next.memory.pages_per_sec_threshold = n;
                json!(n)
            }),
            "memory.sustain_secs" => as_u64_in(v, k, 5, 600).map(|n| {
                next.memory.sustain_secs = n;
                json!(n)
            }),
            "memory.cooldown_secs" => as_u64_in(v, k, 30, 3600).map(|n| {
                next.memory.cooldown_secs = n;
                json!(n)
            }),
            "memory.recovery_margin_mib" => as_u64_in(v, k, 128, 4096).map(|n| {
                next.memory.recovery_margin_mib = n;
                json!(n)
            }),
            "memory.recovery_margin_pct" => as_f64_in(v, k, 1.0, 25.0).map(|n| {
                next.memory.recovery_margin_pct = n;
                json!(n)
            }),
            "memory.require_corroboration" => as_bool_key(v, k).map(|b| {
                next.memory.require_corroboration = b;
                json!(b)
            }),
            "memory.abandoned_grace_secs" => as_u64_in(v, k, 60, 3600).map(|n| {
                next.memory.abandoned_grace_secs = n;
                json!(n)
            }),
            "memory.growth_window_secs" => as_u64_in(v, k, 60, 3600).map(|n| {
                next.memory.growth_window_secs = n;
                json!(n)
            }),
            "memory.growth_delta_mib" => as_u64_in(v, k, 32, 4096).map(|n| {
                next.memory.growth_delta_mib = n;
                json!(n)
            }),

            "cleanup.recoverable_by_default" => as_bool_key(v, k).map(|b| {
                next.cleanup.recoverable_by_default = b;
                json!(b)
            }),
            "cleanup.undo_retention_days" => as_u64_in(v, k, 1, 90).map(|n| {
                next.cleanup.undo_retention_days = n as u32;
                json!(n)
            }),
            "cleanup.selected_categories" => as_string_vec(v, k, 16).and_then(|cats| {
                const ALLOWED: &[&str] = &[
                    "temp_files",
                    "temp",
                    "crash_dumps",
                    "crash_reports",
                    "shader_cache",
                    "thumbnail_cache",
                    "thumbnails",
                    "app_cache",
                    "cache",
                    "dev_cache",
                    "logs",
                ];
                for c in &cats {
                    if !ALLOWED.contains(&c.as_str()) {
                        return Err(format!(
                            "Invalid cleanup category '{c}'. Allowed: {}",
                            ALLOWED.join(", ")
                        ));
                    }
                }
                next.cleanup.selected_categories = cats.clone();
                Ok(json!(cats))
            }),
            "cleanup.excluded_paths" => as_string_vec(v, k, 128).map(|a| {
                next.cleanup.excluded_paths = a.clone();
                json!(a)
            }),

            "reports_privacy.report_format" => match v.as_str() {
                Some("html_and_json" | "json" | "html") => {
                    let s = v.as_str().unwrap().to_string();
                    next.reports_privacy.report_format = s.clone();
                    Ok(json!(s))
                }
                _ => Err(
                    "'reports_privacy.report_format' must be 'html_and_json', 'json', or 'html'"
                        .into(),
                ),
            },
            "reports_privacy.report_retention_days" => as_u64_in(v, k, 1, 365).map(|n| {
                next.reports_privacy.report_retention_days = n as u32;
                json!(n)
            }),
            "reports_privacy.redact_paths_in_exports" => as_bool_key(v, k).map(|b| {
                next.reports_privacy.redact_paths_in_exports = b;
                json!(b)
            }),
            "reports_privacy.include_window_titles_in_exports" => as_bool_key(v, k).map(|b| {
                next.reports_privacy.include_window_titles_in_exports = b;
                json!(b)
            }),

            _ => Err(format!("Unhandled setting key: '{k}'")),
        };

        match r {
            Ok(nv) => {
                normalized_patch.insert(k.clone(), nv);
            }
            Err(e) => errors.push(e),
        }
    }

    let valid = errors.is_empty();
    ValidationResult {
        valid,
        errors,
        requires_human_plan: !plan_keys.is_empty(),
        plan_keys,
        safe_keys,
        normalized_patch,
        preview_settings: valid.then_some(next),
    }
}

pub fn diff_settings(old: &AppSettings, new_s: &AppSettings) -> Vec<Value> {
    let om = old.to_flat_map();
    let nm = new_s.to_flat_map();
    let mut diffs = Vec::new();
    for (k, ov) in &om {
        if let Some(nv) = nm.get(k) {
            if ov != nv {
                diffs.push(json!({"key": k, "old": ov, "new": nv}));
            }
        }
    }
    diffs
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettingsApplyReceipt {
    pub old: Map<String, Value>,
    pub requested: Map<String, Value>,
    pub persisted: Map<String, Value>,
    pub effective: Map<String, Value>,
    pub old_rev: u64,
    pub new_rev: u64,
    pub changed_keys: Vec<String>,
}

/// Transactionally apply a validated patch (checking `expected_rev` if provided),
/// persisting to disk and returning old, requested, persisted, and effective values.
pub fn apply_validated_patch(
    data_dir: &Path,
    raw_patch: &Value,
    expected_rev: Option<u64>,
    allow_plan_keys: bool,
) -> Result<SettingsApplyReceipt, (String, Vec<String>)> {
    let cur = load_envelope(data_dir);
    if let Some(exp) = expected_rev {
        if exp != cur.rev {
            return Err((
                "ERR_REVISION_CONFLICT".into(),
                vec![format!(
                    "Settings revision mismatch: expected rev {exp}, current rev is {}",
                    cur.rev
                )],
            ));
        }
    }

    let val = validate_patch(&cur.settings, raw_patch);
    if !val.valid {
        return Err(("ERR_INVALID_SETTINGS".into(), val.errors));
    }
    if val.requires_human_plan && !allow_plan_keys {
        return Err((
            "ERR_PLAN_REQUIRED".into(),
            vec![format!(
                "System/protection settings require an independent human-approved plan: {}",
                val.plan_keys.join(", ")
            )],
        ));
    }

    let next_settings = val.preview_settings.unwrap();
    let next_env = SettingsEnvelope {
        schema_version: SETTINGS_SCHEMA_VERSION.into(),
        rev: cur.rev + 1,
        updated_at: now_iso_utc(),
        settings: next_settings,
    };

    if let Err(e) = save_envelope(data_dir, Some(&cur), &next_env) {
        return Err((
            "ERR_PERSISTENCE_FAILED".into(),
            vec![format!("Failed to persist settings transactionally: {e}")],
        ));
    }

    // Read back from disk to guarantee persisted == effective
    let persisted_env = load_envelope(data_dir);
    let old_flat = cur.settings.to_flat_map();
    let persisted_flat = persisted_env.settings.to_flat_map();

    let mut old_map = Map::new();
    let mut req_map = Map::new();
    let mut per_map = Map::new();
    let mut eff_map = Map::new();
    let mut changed_keys = Vec::new();

    for (k, rv) in &val.normalized_patch {
        let ov = old_flat.get(k).cloned().unwrap_or(Value::Null);
        let pv = persisted_flat.get(k).cloned().unwrap_or(Value::Null);
        if ov != pv {
            changed_keys.push(k.clone());
        }
        old_map.insert(k.clone(), ov);
        req_map.insert(k.clone(), rv.clone());
        per_map.insert(k.clone(), pv.clone());
        eff_map.insert(k.clone(), pv);
    }

    Ok(SettingsApplyReceipt {
        old: old_map,
        requested: req_map,
        persisted: per_map,
        effective: eff_map,
        old_rev: cur.rev,
        new_rev: persisted_env.rev,
        changed_keys,
    })
}

pub fn reset_to_defaults(
    data_dir: &Path,
    expected_rev: Option<u64>,
) -> Result<SettingsEnvelope, String> {
    let cur = load_envelope(data_dir);
    if let Some(exp) = expected_rev {
        if exp != cur.rev {
            return Err(format!(
                "Revision mismatch: expected {exp}, current {}",
                cur.rev
            ));
        }
    }
    let next = SettingsEnvelope {
        schema_version: SETTINGS_SCHEMA_VERSION.into(),
        rev: cur.rev + 1,
        updated_at: now_iso_utc(),
        settings: AppSettings::default(),
    };
    save_envelope(data_dir, Some(&cur), &next).map_err(|e| e.to_string())?;
    Ok(next)
}

pub fn rollback_settings(
    data_dir: &Path,
    target_rev: Option<u64>,
) -> Result<SettingsEnvelope, String> {
    let cur = load_envelope(data_dir);
    let hist: Vec<SettingsEnvelope> =
        read_typed_in(data_dir, SETTINGS_HISTORY_FILE).unwrap_or_default();
    let prev = match target_rev {
        Some(r) => hist.iter().rev().find(|h| h.rev == r).cloned(),
        None => hist.last().cloned(),
    }
    .ok_or_else(|| "No matching settings history snapshot available for rollback".to_string())?;

    let restored = SettingsEnvelope {
        schema_version: SETTINGS_SCHEMA_VERSION.into(),
        rev: cur.rev + 1,
        updated_at: now_iso_utc(),
        settings: prev.settings,
    };
    save_envelope(data_dir, Some(&cur), &restored).map_err(|e| e.to_string())?;
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs};

    #[test]
    fn full_settings_validation_apply_plan_and_rollback() {
        let dir = env::temp_dir().join(format!(
            "rustyscan_settings_test_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Schema covers every key in AppSettings
        let defaults = AppSettings::default().to_flat_map();
        let schema = settings_schema();
        assert_eq!(schema.len(), defaults.len());

        // Unknown keys and invalid enums fail atomically (mixed patch must not write anything)
        let bad = json!({
            "appearance.theme": "light",
            "unknown.nonexistent_key": 123,
            "appearance.density": "ultra_mega"
        });
        let err = apply_validated_patch(&dir, &bad, None, false).unwrap_err();
        assert_eq!(err.0, "ERR_INVALID_SETTINGS");
        assert_eq!(load_envelope(&dir).settings.appearance.theme, "dark");

        // Agent permission keys are strictly forbidden
        let forbid = json!({"agent_policy.enabled": true});
        let err_f = apply_validated_patch(&dir, &forbid, None, true).unwrap_err();
        assert_eq!(err_f.0, "ERR_INVALID_SETTINGS");

        // System/protection keys cannot be applied directly without plan
        let prot = json!({"scan.heuristics_enabled": false});
        let err_p = apply_validated_patch(&dir, &prot, None, false).unwrap_err();
        assert_eq!(err_p.0, "ERR_PLAN_REQUIRED");

        // Safe app preferences apply directly with revision bump & disk readback
        let safe = json!({
            "appearance.theme": "light",
            "appearance.ui_scale_pct": 125,
            "navigation.default_page": "honeypot",
            "memory.history_window_secs": 900
        });
        let rec = apply_validated_patch(&dir, &safe, Some(1), false).expect("apply safe");
        assert_eq!(rec.old_rev, 1);
        assert_eq!(rec.new_rev, 2);
        assert_eq!(rec.persisted["appearance.theme"], "light");
        assert_eq!(rec.effective["navigation.default_page"], "canaries"); // canonicalized!
        assert_eq!(rec.effective["memory.history_window_secs"], 900);

        // Stale revision rejected
        let stale = apply_validated_patch(
            &dir,
            &json!({"appearance.density": "comfortable"}),
            Some(1),
            false,
        );
        assert_eq!(stale.unwrap_err().0, "ERR_REVISION_CONFLICT");

        // Rollback restores prior settings cleanly
        let rb = rollback_settings(&dir, Some(1)).expect("rollback");
        assert_eq!(rb.settings.appearance.theme, "dark");
        assert_eq!(rb.settings.appearance.ui_scale_pct, 100);

        // Reset restores defaults cleanly
        let rs = reset_to_defaults(&dir, None).expect("reset");
        assert_eq!(rs.settings, AppSettings::default());

        let _ = fs::remove_dir_all(&dir);
    }
}
