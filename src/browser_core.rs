//! Shared read-only browser profile, extension, and cache-class inventory engine.
//!
//! Used by both the headless CLI/MCP collector (`native_collectors`) and the desktop
//! audit (`browser.rs`) so Brave/Chrome/Edge/Firefox profiles, display names,
//! localized extension names, authoritative enabled/disabled states, separated
//! permission classes, and read-only cache-class inventories stay identical across
//! all surfaces.
//!
//! Security & privacy invariants:
//! - Strictly read-only: never modifies profiles, never force-closes browsers,
//!   never reads passwords, cookies, session tokens, or browsing history rows.
//! - Never drops profiles that lack an `Extensions/` directory.
//! - Never infers an extension is active/enabled from disk presence alone.
//! - Separates `inventory_bytes` (observed) from `reclaimable_bytes` (safe cache only)
//!   and protects offline stores (`Service Worker`, `IndexedDB`, `Local Storage`,
//!   `Session Storage`, `Crashpad`).
//! - Reports locked/sharing-violation files honestly as `partial` coverage with an
//!   opt-in retry hint.

use crate::data_root::is_regular_path;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static GLOBAL_CACHE_DIRS_WALKED: AtomicU64 = AtomicU64::new(0);
static GLOBAL_CACHE_ENTRIES_VISITED: AtomicU64 = AtomicU64::new(0);

/// Reset global cache-walk instrumentation counters (used by performance/isolation regression tests).
pub fn reset_cache_walk_counters() {
    GLOBAL_CACHE_DIRS_WALKED.store(0, Ordering::SeqCst);
    GLOBAL_CACHE_ENTRIES_VISITED.store(0, Ordering::SeqCst);
}

/// Read `(cache_dirs_walked, cache_entries_visited)` recorded by `measure_tree_readonly`.
pub fn read_cache_walk_counters() -> (u64, u64) {
    (
        GLOBAL_CACHE_DIRS_WALKED.load(Ordering::SeqCst),
        GLOBAL_CACHE_ENTRIES_VISITED.load(Ordering::SeqCst),
    )
}

/// Filesystem work counters for lightweight browser metadata discovery.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserMetadataFsStats {
    pub root_dir_reads: u64,
    pub local_state_reads: u64,
    pub preferences_reads: u64,
    pub cache_dirs_walked: u64,
    pub cache_entries_visited: u64,
    pub cache_hits: u64,
}

/// Lightweight profile/extension display metadata discovered WITHOUT walking browser cache trees.
#[derive(Clone, Debug, Default)]
pub struct LightweightBrowserMetadata {
    pub browser: String,
    pub profile_names: HashMap<String, String>,
    pub extension_names: HashMap<String, String>,
    pub installed_profile_count: usize,
    pub installed_profile_display_names: Vec<String>,
    pub local_state_mtime_unix_ms: Option<u64>,
    pub fs_stats: BrowserMetadataFsStats,
}

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_PREFS_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserCacheClassStat {
    pub scope: String, // "user_data_shared" | "profile"
    pub profile_id: Option<String>,
    pub class_name: String,
    pub relative_path: String,
    pub path: String,
    pub exists: bool,
    pub protected: bool,
    pub reclaimable: bool,
    pub policy_reason: String,
    pub file_count: u64,
    pub inventory_bytes: u64,
    pub reclaimable_bytes: u64,
    pub locked_or_unreadable: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserProfileRow {
    pub browser: String,
    pub profile_id: String,
    pub display_name: String,
    pub display_name_source: String, // "local_state" | "preferences" | "directory_id_fallback"
    pub profile_path: String,
    pub has_extensions_dir: bool,
    pub extension_count: usize,
    pub enabled_extension_count: usize,
    pub disabled_extension_count: usize,
    pub unknown_state_extension_count: usize,
    pub inventory_bytes: u64,
    pub reclaimable_bytes: u64,
    pub protected_bytes: u64,
    pub cache_classes: Vec<BrowserCacheClassStat>,
    pub coverage_status: String, // "complete" | "partial"
    pub locked_or_unreadable_files: u64,
    pub retry_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserExtensionRow {
    pub browser: String,
    pub profile: String,
    pub profile_id: String,
    pub profile_display_name: String,
    pub extension_id: String,
    pub name: String,
    pub raw_manifest_name: String,
    pub name_source: String, // "manifest" | "locale:<lang>" | "extension_id_fallback"
    pub version: String,
    pub version_source: String, // "preferences_active" | "disk_all_versions_unverified" | "firefox_extensions_json"
    pub enabled_state: String,  // "enabled" | "disabled" | "unknown"
    pub state_source: String, // "preferences" | "secure_preferences" | "unavailable_unverified" | "firefox_extensions_json"
    pub required_permissions: Vec<String>,
    pub optional_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub optional_host_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    pub capability_notes: Vec<String>,
    /// Legacy alias retained for backwards compatibility with v3.3.0 consumers.
    pub risk_notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserRootSummary {
    pub browser: String,
    pub user_data_root: String,
    pub local_state_readable: bool,
    pub profiles_found: usize,
    pub extensions_found: usize,
    pub shared_cache_classes: Vec<BrowserCacheClassStat>,
    pub total_inventory_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_protected_bytes: u64,
    pub locked_or_unreadable_files: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserAuditResult {
    pub roots: Vec<BrowserRootSummary>,
    pub profiles: Vec<BrowserProfileRow>,
    pub extensions: Vec<BrowserExtensionRow>,
    pub shared_cache_classes: Vec<BrowserCacheClassStat>,
    pub total_inventory_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_protected_bytes: u64,
    pub locked_or_unreadable_files: u64,
    pub coverage_status: String, // "complete" | "partial" | "empty"
    pub retry_hint: Option<String>,
}

fn sanitize_label(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_bounded_checked(path: &Path, max_bytes: usize) -> Result<Vec<u8>, io::Error> {
    let m = fs::symlink_metadata(path)?;
    if !is_regular_path(&m) || !m.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    if m.len() as usize > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded inspection size",
        ));
    }
    fs::read(path)
}

fn read_json_bounded(path: &Path, max_bytes: usize) -> Result<Value, String> {
    let raw = read_bounded_checked(path, max_bytes).map_err(|e| e.to_string())?;
    // Strip optional UTF-8 BOM
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    serde_json::from_slice(slice).map_err(|e| e.to_string())
}

fn is_sharing_or_permission_err(err: &io::Error) -> bool {
    if matches!(err.kind(), io::ErrorKind::PermissionDenied) {
        return true;
    }
    #[cfg(windows)]
    {
        if matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
            return true;
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("denied")
        || msg.contains("sharing")
        || msg.contains("being used by another process")
        || msg.contains("locked")
}

/// Resolve Chromium `__MSG_<key>__` localized strings from `_locales/<lang>/messages.json`.
pub fn resolve_manifest_name(
    version_dir: &Path,
    manifest: &Value,
    fallback_id: &str,
) -> (String, String, String) {
    let raw = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if raw.is_empty() {
        return (
            fallback_id.to_string(),
            raw,
            "extension_id_fallback".to_string(),
        );
    }
    if let Some(msg_key) = raw
        .strip_prefix("__MSG_")
        .and_then(|v| v.strip_suffix("__"))
    {
        let mut langs: Vec<String> = Vec::new();
        if let Some(dl) = manifest.get("default_locale").and_then(Value::as_str) {
            if !dl.is_empty() {
                langs.push(dl.to_string());
            }
        }
        for default_lang in ["en", "en_US", "en_GB"] {
            if !langs.iter().any(|l| l.eq_ignore_ascii_case(default_lang)) {
                langs.push(default_lang.to_string());
            }
        }
        // Discover any other locale directory deterministically as last resort
        let locales_dir = version_dir.join("_locales");
        if let Ok(rd) = fs::read_dir(&locales_dir) {
            let mut extras: Vec<String> = rd
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            extras.sort();
            for l in extras {
                if !langs.iter().any(|x| x.eq_ignore_ascii_case(&l)) {
                    langs.push(l);
                }
            }
        }
        for lang in langs {
            if !lang
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                continue;
            }
            let msg_file = locales_dir.join(&lang).join("messages.json");
            if let Ok(Value::Object(map)) = read_json_bounded(&msg_file, MAX_MANIFEST_BYTES) {
                for (k, v) in map {
                    if k.eq_ignore_ascii_case(msg_key) {
                        if let Some(m) = v.get("message").and_then(Value::as_str) {
                            let clean = sanitize_label(m);
                            if !clean.is_empty() {
                                return (clean, raw, format!("locale:{lang}"));
                            }
                        }
                    }
                }
            }
        }
    }
    let clean = sanitize_label(&raw);
    if clean.is_empty() {
        (
            fallback_id.to_string(),
            raw,
            "extension_id_fallback".to_string(),
        )
    } else {
        (clean, raw, "manifest".to_string())
    }
}

fn is_host_pattern(perm: &str) -> bool {
    perm == "<all_urls>"
        || perm.contains("://")
        || perm.starts_with("*://")
        || perm.starts_with("http://")
        || perm.starts_with("https://")
        || perm.starts_with("file://")
}

/// Separate required, optional, host, and optional host permissions cleanly.
pub fn extract_manifest_permissions(
    manifest: &Value,
) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let mut required = Vec::new();
    let mut optional = Vec::new();
    let mut host = Vec::new();
    let mut optional_host = Vec::new();

    if let Some(arr) = manifest.get("permissions").and_then(Value::as_array) {
        for p in arr.iter().filter_map(Value::as_str) {
            if is_host_pattern(p) {
                if !host.iter().any(|x| x == p) {
                    host.push(p.to_string());
                }
            } else if !required.iter().any(|x| x == p) {
                required.push(p.to_string());
            }
        }
    }
    if let Some(arr) = manifest
        .get("optional_permissions")
        .and_then(Value::as_array)
    {
        for p in arr.iter().filter_map(Value::as_str) {
            if is_host_pattern(p) {
                if !optional_host.iter().any(|x| x == p) {
                    optional_host.push(p.to_string());
                }
            } else if !optional.iter().any(|x| x == p) {
                optional.push(p.to_string());
            }
        }
    }
    if let Some(arr) = manifest.get("host_permissions").and_then(Value::as_array) {
        for p in arr.iter().filter_map(Value::as_str) {
            if !host.iter().any(|x| x == p) {
                host.push(p.to_string());
            }
        }
    }
    if let Some(arr) = manifest
        .get("optional_host_permissions")
        .and_then(Value::as_array)
    {
        for p in arr.iter().filter_map(Value::as_str) {
            if !optional_host.iter().any(|x| x == p) {
                optional_host.push(p.to_string());
            }
        }
    }
    required.sort();
    optional.sort();
    host.sort();
    optional_host.sort();
    (required, optional, host, optional_host)
}

/// Describe observed capabilities without equating permissions to maliciousness.
pub fn describe_extension_capabilities(
    name: &str,
    required: &[String],
    optional: &[String],
    host: &[String],
    granted: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    let low = name.to_ascii_lowercase();
    let has_req = |k: &str| required.iter().any(|p| p == k);
    let has_opt = |k: &str| optional.iter().any(|p| p == k);
    let has_broad_host = host
        .iter()
        .any(|h| h == "<all_urls>" || h == "*://*/*" || h == "https://*/*" || h == "http://*/*");

    if has_req("proxy") || ["vpn", "proxy switcher"].iter().any(|k| low.contains(k)) {
        notes.push(
            "Requested proxy/VPN capability (presence alone does not confirm traffic routing)."
                .into(),
        );
    } else if has_opt("proxy") {
        notes.push("Optional proxy capability declared (not required at install).".into());
    }

    if has_req("debugger") {
        notes.push("Requested debugger API permission; confirm publisher trust.".into());
    } else if has_opt("debugger") {
        notes.push("Optional debugger API permission declared.".into());
    }

    if has_req("nativeMessaging") && has_broad_host {
        notes.push(
            "Requested broad host access combined with nativeMessaging; review publisher.".into(),
        );
    } else if has_req("nativeMessaging") {
        notes.push("Requested nativeMessaging capability to communicate with a local host.".into());
    } else if has_broad_host {
        notes.push("Requested broad website host access (<all_urls> or *://*/*).".into());
    }

    if !granted.is_empty() && notes.is_empty() {
        // No elevated capability flags; keep notes empty for low-noise reporting.
    }
    notes
}

struct PrefExtMeta {
    enabled_state: String,
    state_source: String,
    active_version: Option<String>,
    active_rel_path: Option<String>,
    granted_permissions: Vec<String>,
}

fn parse_preferences_extensions(
    profile_dir: &Path,
    locked_counter: &mut u64,
) -> (Option<Value>, BTreeMap<String, PrefExtMeta>) {
    let mut map = BTreeMap::new();
    let pref_path = profile_dir.join("Preferences");
    let secure_path = profile_dir.join("Secure Preferences");

    let mut primary_prefs: Option<Value> = None;
    for (src_label, path) in [
        ("preferences", &pref_path),
        ("secure_preferences", &secure_path),
    ] {
        if !path.exists() {
            continue;
        }
        match read_json_bounded(path, MAX_PREFS_BYTES) {
            Ok(val) => {
                if src_label == "preferences" {
                    primary_prefs = Some(val.clone());
                }
                if let Some(settings) = val
                    .pointer("/extensions/settings")
                    .and_then(Value::as_object)
                {
                    for (ext_id, entry) in settings {
                        if map.contains_key(ext_id) {
                            continue;
                        }
                        let state_num = entry.get("state").and_then(Value::as_i64);
                        let disable_reasons = entry
                            .get("disable_reasons")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let enabled_state = match state_num {
                            Some(1) if disable_reasons == 0 => "enabled".to_string(),
                            Some(0) => "disabled".to_string(),
                            Some(1) if disable_reasons != 0 => "disabled".to_string(),
                            _ => "unknown".to_string(),
                        };
                        let active_version = entry
                            .pointer("/manifest/version")
                            .and_then(Value::as_str)
                            .map(String::from);
                        let active_rel_path =
                            entry.get("path").and_then(Value::as_str).map(String::from);
                        let mut granted = Vec::new();
                        for ptr in [
                            "/granted_permissions/api",
                            "/granted_permissions/explicit_host",
                            "/granted_permissions/scriptable_host",
                            "/active_permissions/api",
                            "/active_permissions/explicit_host",
                        ] {
                            if let Some(arr) = entry.pointer(ptr).and_then(Value::as_array) {
                                for p in arr.iter().filter_map(Value::as_str) {
                                    if !granted.iter().any(|x| x == p) {
                                        granted.push(p.to_string());
                                    }
                                }
                            }
                        }
                        granted.sort();
                        map.insert(
                            ext_id.clone(),
                            PrefExtMeta {
                                enabled_state,
                                state_source: src_label.to_string(),
                                active_version,
                                active_rel_path,
                                granted_permissions: granted,
                            },
                        );
                    }
                }
            }
            Err(_) => {
                // Distinguish sharing/permission failure from corrupt JSON
                if let Err(io_err) = fs::File::open(path) {
                    if is_sharing_or_permission_err(&io_err) {
                        *locked_counter += 1;
                    }
                }
            }
        }
    }
    (primary_prefs, map)
}

fn measure_tree_readonly(p: &Path, depth: usize) -> (u64, u64, u64) {
    if depth > 18 {
        return (0, 0, 0);
    }
    if depth == 0 {
        GLOBAL_CACHE_DIRS_WALKED.fetch_add(1, Ordering::Relaxed);
    }
    let meta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => {
            return if is_sharing_or_permission_err(&e) {
                (0, 0, 1)
            } else {
                (0, 0, 0)
            };
        }
    };
    if !is_regular_path(&meta) {
        return (0, 0, 0);
    }
    if meta.is_file() {
        // Test read-openability lightly? Avoid touching atime unless needed; metadata already gives size.
        return (1, meta.len(), 0);
    }
    if !meta.is_dir() {
        return (0, 0, 0);
    }
    let rd = match fs::read_dir(p) {
        Ok(r) => {
            GLOBAL_CACHE_ENTRIES_VISITED.fetch_add(1, Ordering::Relaxed);
            r
        }
        Err(e) => {
            return if is_sharing_or_permission_err(&e) {
                (0, 0, 1)
            } else {
                (0, 0, 0)
            };
        }
    };
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut locked = 0u64;
    for ent in rd {
        match ent {
            Ok(e) => {
                let (f, b, l) = measure_tree_readonly(&e.path(), depth + 1);
                files += f;
                bytes += b;
                locked += l;
            }
            Err(e) => {
                if is_sharing_or_permission_err(&e) {
                    locked += 1;
                }
            }
        }
    }
    (files, bytes, locked)
}

struct CacheClassSpec {
    class_name: &'static str,
    rel_path: &'static str,
    protected: bool,
    reclaimable: bool,
    reason: &'static str,
}

const SHARED_USER_DATA_CLASSES: &[CacheClassSpec] = &[
    CacheClassSpec {
        class_name: "gr_shader_cache",
        rel_path: "GrShaderCache",
        protected: false,
        reclaimable: true,
        reason: "Shared Chromium/Brave Skia shader cache; regenerable when browser is closed.",
    },
    CacheClassSpec {
        class_name: "graphite_dawn_cache",
        rel_path: "GraphiteDawnCache",
        protected: false,
        reclaimable: true,
        reason: "Shared Graphite/Dawn GPU pipeline cache; regenerable when browser is closed.",
    },
    CacheClassSpec {
        class_name: "shader_cache",
        rel_path: "ShaderCache",
        protected: false,
        reclaimable: true,
        reason: "Shared GPU shader cache; regenerable when browser is closed.",
    },
    CacheClassSpec {
        class_name: "component_crx_cache",
        rel_path: "component_crx_cache",
        protected: false,
        reclaimable: true,
        reason: "Cached component CRX download packages; re-downloaded on demand.",
    },
    CacheClassSpec {
        class_name: "extensions_crx_cache",
        rel_path: "extensions_crx_cache",
        protected: false,
        reclaimable: true,
        reason: "Cached extension CRX install archives; installed extensions live in profile Extensions/.",
    },
    CacheClassSpec {
        class_name: "crashpad",
        rel_path: "Crashpad",
        protected: true,
        reclaimable: false,
        reason: "Protected diagnostic crash-report store; unselected by default.",
    },
];

const PROFILE_CACHE_CLASSES: &[CacheClassSpec] = &[
    CacheClassSpec {
        class_name: "http_cache_data",
        rel_path: "Cache/Cache_Data",
        protected: false,
        reclaimable: true,
        reason: "Profile HTTP disk cache; regenerable when browser is closed.",
    },
    CacheClassSpec {
        class_name: "code_cache_js",
        rel_path: "Code Cache/js",
        protected: false,
        reclaimable: true,
        reason: "Compiled JavaScript bytecode cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "code_cache_wasm",
        rel_path: "Code Cache/wasm",
        protected: false,
        reclaimable: true,
        reason: "Compiled WebAssembly bytecode cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "gpu_cache",
        rel_path: "GPUCache",
        protected: false,
        reclaimable: true,
        reason: "Profile GPU shader cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "dawn_graphite_cache",
        rel_path: "DawnGraphiteCache",
        protected: false,
        reclaimable: true,
        reason: "Profile Dawn/Graphite GPU cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "dawn_webgpu_cache",
        rel_path: "DawnWebGPUCache",
        protected: false,
        reclaimable: true,
        reason: "Profile WebGPU cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "shared_dictionary_cache",
        rel_path: "Shared Dictionary/cache",
        protected: false,
        reclaimable: true,
        reason: "Shared compression dictionary cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "media_cache",
        rel_path: "Media Cache",
        protected: false,
        reclaimable: true,
        reason: "Media playback cache; regenerable.",
    },
    CacheClassSpec {
        class_name: "service_worker_cache_storage",
        rel_path: "Service Worker/CacheStorage",
        protected: true,
        reclaimable: false,
        reason: "Protected offline web-app Service Worker cache; excluded from automatic reclaim.",
    },
    CacheClassSpec {
        class_name: "service_worker_script_cache",
        rel_path: "Service Worker/ScriptCache",
        protected: true,
        reclaimable: false,
        reason: "Protected Service Worker script store; excluded from automatic reclaim.",
    },
    CacheClassSpec {
        class_name: "indexed_db",
        rel_path: "IndexedDB",
        protected: true,
        reclaimable: false,
        reason: "Protected offline site database (IndexedDB); never auto-reclaimed.",
    },
    CacheClassSpec {
        class_name: "local_storage",
        rel_path: "Local Storage",
        protected: true,
        reclaimable: false,
        reason: "Protected website local storage; never auto-reclaimed.",
    },
    CacheClassSpec {
        class_name: "session_storage",
        rel_path: "Session Storage",
        protected: true,
        reclaimable: false,
        reason: "Protected website session storage; never auto-reclaimed.",
    },
];

fn inspect_cache_classes(
    base: &Path,
    scope: &str,
    profile_id: Option<&str>,
    specs: &[CacheClassSpec],
) -> Vec<BrowserCacheClassStat> {
    let mut out = Vec::new();
    for spec in specs {
        let p = base.join(spec.rel_path);
        let exists = p.exists();
        let (file_count, inventory_bytes, locked_or_unreadable) = if exists {
            measure_tree_readonly(&p, 0)
        } else {
            (0, 0, 0)
        };
        let reclaimable_bytes = if spec.reclaimable && !spec.protected {
            inventory_bytes
        } else {
            0
        };
        out.push(BrowserCacheClassStat {
            scope: scope.to_string(),
            profile_id: profile_id.map(String::from),
            class_name: spec.class_name.to_string(),
            relative_path: spec.rel_path.to_string(),
            path: p.to_string_lossy().into_owned(),
            exists,
            protected: spec.protected,
            reclaimable: spec.reclaimable && !spec.protected,
            policy_reason: spec.reason.to_string(),
            file_count,
            inventory_bytes,
            reclaimable_bytes,
            locked_or_unreadable,
        });
    }
    out
}

/// Discover Chromium/Brave profiles, extensions, and read-only cache-class inventories
/// inside a single `User Data` root (works identically on live Windows browser roots and
/// isolated synthetic test fixtures).
pub fn file_mtime_unix_ms(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(dur.as_millis().min(u64::MAX as u128) as u64)
}

/// Lightweight metadata-only Chromium profile discovery for routine memory sampling.
///
/// Reads ONLY `Local State` (plus shallow root directory listing and `Preferences` fallback ONLY
/// for profiles not named in `Local State`). Performs ZERO recursive walks of `Cache`,
/// `Code Cache`, `GPUCache`, `DawnGraphiteCache`, `DawnWebGPUCache`, `ShaderCache`,
/// `IndexedDB`, `Local Storage`, or `Extensions` trees!
pub fn inspect_chromium_metadata_lightweight(
    browser: &str,
    user_data_root: &Path,
) -> Option<LightweightBrowserMetadata> {
    if !user_data_root.is_dir() {
        return None;
    }

    let mut stats = BrowserMetadataFsStats::default();
    let local_state_path = user_data_root.join("Local State");
    let local_state_mtime_unix_ms = file_mtime_unix_ms(&local_state_path);
    let local_state = if local_state_path.is_file() {
        stats.local_state_reads += 1;
        read_json_bounded(&local_state_path, MAX_PREFS_BYTES).ok()
    } else {
        None
    };
    let info_cache = local_state
        .as_ref()
        .and_then(|v| v.pointer("/profile/info_cache"))
        .and_then(Value::as_object);

    // Shallow directory listing of User Data root ONLY (never descends into any cache subtree).
    let mut profile_dirs: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(user_data_root) {
        stats.root_dir_reads += 1;
        for ent in rd.flatten() {
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if !ft.is_dir() {
                continue;
            }
            let pname = ent.file_name().to_string_lossy().into_owned();
            if matches!(pname.as_str(), "System Profile" | "Guest Profile") {
                continue;
            }
            let in_local_state = info_cache.is_some_and(|m| m.contains_key(&pname));
            let looks_like_profile = pname == "Default" || pname.starts_with("Profile ");
            if in_local_state || looks_like_profile {
                profile_dirs.push(pname);
            }
        }
    }
    profile_dirs.sort();
    profile_dirs.dedup();

    let mut profile_names: HashMap<String, String> = HashMap::new();
    let mut extension_names: HashMap<String, String> = HashMap::new();
    let mut display_names_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for profile_id in &profile_dirs {
        let ls_name = info_cache
            .and_then(|m| m.get(profile_id))
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(sanitize_label)
            .filter(|s| !s.is_empty());

        let display_name = if let Some(n) = ls_name {
            n
        } else {
            let prefs_path = user_data_root.join(profile_id).join("Preferences");
            if prefs_path.is_file() {
                stats.preferences_reads += 1;
                if let Ok(pv) = read_json_bounded(&prefs_path, MAX_PREFS_BYTES) {
                    if let Some(ext_obj) = pv
                        .pointer("/extensions/settings")
                        .and_then(Value::as_object)
                    {
                        for (eid, val) in ext_obj {
                            if let Some(ename) = val
                                .pointer("/manifest/name")
                                .and_then(Value::as_str)
                                .map(sanitize_label)
                                .filter(|n| !n.is_empty() && !n.starts_with("__MSG_"))
                            {
                                extension_names
                                    .entry(eid.to_ascii_lowercase())
                                    .or_insert(ename);
                            }
                        }
                    }
                    pv.pointer("/profile/name")
                        .and_then(Value::as_str)
                        .map(sanitize_label)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| profile_id.clone())
                } else {
                    profile_id.clone()
                }
            } else {
                profile_id.clone()
            }
        };

        // Shallow, bounded, strictly non-recursive extension name resolution so running
        // `--extension-process --extension-id=<id>` rows still resolve verified names
        // WITHOUT walking any cache or storage directories.
        let ext_root = user_data_root.join(profile_id).join("Extensions");
        if ext_root.is_dir() {
            if let Ok(ext_rd) = fs::read_dir(&ext_root) {
                let mut ext_ids: Vec<String> = ext_rd
                    .flatten()
                    .filter_map(|e| {
                        let ft = e.file_type().ok()?;
                        if !ft.is_dir() {
                            return None;
                        }
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.len() == 32 && name.bytes().all(|b| b.is_ascii_alphanumeric()) {
                            Some(name)
                        } else {
                            None
                        }
                    })
                    .collect();
                ext_ids.sort();
                for ext_id in ext_ids.into_iter().take(64) {
                    let key = ext_id.to_ascii_lowercase();
                    if extension_names.contains_key(&key) {
                        continue;
                    }
                    let id_dir = ext_root.join(&ext_id);
                    if let Ok(ver_rd) = fs::read_dir(&id_dir) {
                        let mut vers: Vec<String> = ver_rd
                            .flatten()
                            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .collect();
                        vers.sort();
                        if let Some(latest_ver) = vers.pop() {
                            let ver_dir = id_dir.join(&latest_ver);
                            let manifest_path = ver_dir.join("manifest.json");
                            if let Ok(manifest) = read_json_bounded(&manifest_path, 512 * 1024) {
                                let (resolved, _, _) =
                                    resolve_manifest_name(&ver_dir, &manifest, &ext_id);
                                if !resolved.is_empty() && resolved != ext_id {
                                    extension_names.insert(key, resolved);
                                }
                            }
                        }
                    }
                }
            }
        }

        profile_names.insert(profile_id.to_ascii_lowercase(), display_name.clone());
        display_names_set.insert(display_name);
    }

    Some(LightweightBrowserMetadata {
        browser: browser.to_string(),
        profile_names,
        extension_names,
        installed_profile_count: profile_dirs.len(),
        installed_profile_display_names: display_names_set.into_iter().collect(),
        local_state_mtime_unix_ms,
        fs_stats: stats,
    })
}

pub fn inspect_chromium_user_data_root(
    browser: &str,
    user_data_root: &Path,
) -> Option<(
    BrowserRootSummary,
    Vec<BrowserProfileRow>,
    Vec<BrowserExtensionRow>,
)> {
    if !user_data_root.is_dir() {
        return None;
    }

    let mut root_locked = 0u64;
    let local_state_path = user_data_root.join("Local State");
    let local_state = match read_json_bounded(&local_state_path, MAX_PREFS_BYTES) {
        Ok(v) => Some(v),
        Err(_) => {
            if local_state_path.exists() {
                if let Err(e) = fs::File::open(&local_state_path) {
                    if is_sharing_or_permission_err(&e) {
                        root_locked += 1;
                    }
                }
            }
            None
        }
    };
    let info_cache = local_state
        .as_ref()
        .and_then(|v| v.pointer("/profile/info_cache"))
        .and_then(Value::as_object);

    let shared_classes = inspect_cache_classes(
        user_data_root,
        "user_data_shared",
        None,
        SHARED_USER_DATA_CLASSES,
    );
    let mut total_inv: u64 = shared_classes.iter().map(|c| c.inventory_bytes).sum();
    let mut total_rec: u64 = shared_classes.iter().map(|c| c.reclaimable_bytes).sum();
    let mut total_prot: u64 = shared_classes
        .iter()
        .filter(|c| c.protected)
        .map(|c| c.inventory_bytes)
        .sum();
    root_locked += shared_classes
        .iter()
        .map(|c| c.locked_or_unreadable)
        .sum::<u64>();

    // Collect candidate profile directory names from BOTH filesystem and Local State
    let mut profile_dirs: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(user_data_root) {
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let pname = ent.file_name().to_string_lossy().into_owned();
            if matches!(pname.as_str(), "System Profile" | "Guest Profile") {
                continue;
            }
            let in_local_state = info_cache.is_some_and(|m| m.contains_key(&pname));
            let looks_like_profile = pname == "Default"
                || pname.starts_with("Profile ")
                || ent.path().join("Preferences").is_file()
                || ent.path().join("Secure Preferences").is_file();
            if in_local_state || looks_like_profile {
                profile_dirs.push(pname);
            }
        }
    }
    profile_dirs.sort();
    profile_dirs.dedup();

    let mut profiles = Vec::new();
    let mut extensions = Vec::new();

    for profile_id in profile_dirs {
        let pdir = user_data_root.join(&profile_id);
        let mut prof_locked = 0u64;
        let (prefs_val, ext_meta_map) = parse_preferences_extensions(&pdir, &mut prof_locked);

        // Resolve display name: Local State -> Preferences -> directory ID fallback
        let ls_name = info_cache
            .and_then(|m| m.get(&profile_id))
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(sanitize_label)
            .filter(|s| !s.is_empty());
        let pref_name = prefs_val
            .as_ref()
            .and_then(|v| v.pointer("/profile/name"))
            .and_then(Value::as_str)
            .map(sanitize_label)
            .filter(|s| !s.is_empty());

        let (display_name, display_name_source) = if let Some(n) = ls_name {
            (n, "local_state".to_string())
        } else if let Some(n) = pref_name {
            (n, "preferences".to_string())
        } else {
            (profile_id.clone(), "directory_id_fallback".to_string())
        };

        let ext_dir = pdir.join("Extensions");
        let has_extensions_dir = ext_dir.is_dir();

        let mut ext_count = 0usize;
        let mut enabled_count = 0usize;
        let mut disabled_count = 0usize;
        let mut unknown_count = 0usize;

        if has_extensions_dir {
            let mut ext_ids: Vec<(String, PathBuf)> = Vec::new();
            match fs::read_dir(&ext_dir) {
                Ok(rd) => {
                    for ent in rd.flatten() {
                        let ep = ent.path();
                        if !ep.is_dir() {
                            continue;
                        }
                        let eid = ent.file_name().to_string_lossy().into_owned();
                        if eid.eq_ignore_ascii_case("Temp") {
                            continue;
                        }
                        ext_ids.push((eid, ep));
                    }
                }
                Err(e) => {
                    if is_sharing_or_permission_err(&e) {
                        prof_locked += 1;
                    }
                }
            }
            ext_ids.sort_by(|a, b| a.0.cmp(&b.0));

            for (ext_id, ep) in ext_ids {
                let mut version_dirs: Vec<(String, PathBuf)> = Vec::new();
                if let Ok(vrd) = fs::read_dir(&ep) {
                    for ve in vrd.flatten() {
                        let vp = ve.path();
                        if vp.is_dir() && vp.join("manifest.json").is_file() {
                            version_dirs.push((ve.file_name().to_string_lossy().into_owned(), vp));
                        }
                    }
                }
                version_dirs.sort_by(|a, b| a.0.cmp(&b.0));
                if version_dirs.is_empty() {
                    continue;
                }

                let pref_meta = ext_meta_map.get(&ext_id);

                // Select authoritative active version from Preferences if available;
                // otherwise enumerate ALL versions on disk as `unknown` deterministically!
                let selected_versions: Vec<(String, PathBuf, String, String, String, Vec<String>)> =
                    if let Some(pm) = pref_meta {
                        let matched = version_dirs.iter().find(|(vdir, _)| {
                            if let Some(ref rel) = pm.active_rel_path {
                                let norm = rel.replace('\\', "/");
                                if norm.ends_with(&format!("/{vdir}")) || norm == *vdir {
                                    return true;
                                }
                            }
                            if let Some(ref av) = pm.active_version {
                                if vdir == av || vdir.starts_with(&format!("{av}_")) {
                                    return true;
                                }
                            }
                            false
                        });
                        if let Some((vdir, vp)) = matched {
                            vec![(
                                vdir.clone(),
                                vp.clone(),
                                "preferences_active".to_string(),
                                pm.enabled_state.clone(),
                                pm.state_source.clone(),
                                pm.granted_permissions.clone(),
                            )]
                        } else {
                            // Preferences had entry, but disk version dir differs: list all versions honestly
                            version_dirs
                                .iter()
                                .map(|(vdir, vp)| {
                                    (
                                        vdir.clone(),
                                        vp.clone(),
                                        "disk_all_versions_unverified".to_string(),
                                        pm.enabled_state.clone(),
                                        pm.state_source.clone(),
                                        pm.granted_permissions.clone(),
                                    )
                                })
                                .collect()
                        }
                    } else {
                        // Authoritative Preferences state missing: NEVER infer enabled or pick 1 random dir
                        version_dirs
                            .iter()
                            .map(|(vdir, vp)| {
                                (
                                    vdir.clone(),
                                    vp.clone(),
                                    "disk_all_versions_unverified".to_string(),
                                    "unknown".to_string(),
                                    "unavailable_unverified".to_string(),
                                    vec![],
                                )
                            })
                            .collect()
                    };

                for (vdir_name, vp, version_source, enabled_state, state_source, granted_perms) in
                    selected_versions
                {
                    let manifest_path = vp.join("manifest.json");
                    let manifest = match read_json_bounded(&manifest_path, MAX_MANIFEST_BYTES) {
                        Ok(v) => v,
                        Err(_) => {
                            if let Err(e) = fs::File::open(&manifest_path) {
                                if is_sharing_or_permission_err(&e) {
                                    prof_locked += 1;
                                }
                            }
                            continue;
                        }
                    };
                    let (name, raw_manifest_name, name_source) =
                        resolve_manifest_name(&vp, &manifest, &ext_id);
                    let version = manifest
                        .get("version")
                        .and_then(Value::as_str)
                        .map(sanitize_label)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(vdir_name);
                    let (
                        required_permissions,
                        optional_permissions,
                        host_permissions,
                        optional_host_permissions,
                    ) = extract_manifest_permissions(&manifest);
                    let capability_notes = describe_extension_capabilities(
                        &name,
                        &required_permissions,
                        &optional_permissions,
                        &host_permissions,
                        &granted_perms,
                    );

                    ext_count += 1;
                    match enabled_state.as_str() {
                        "enabled" => enabled_count += 1,
                        "disabled" => disabled_count += 1,
                        _ => unknown_count += 1,
                    }

                    extensions.push(BrowserExtensionRow {
                        browser: browser.to_string(),
                        profile: display_name.clone(),
                        profile_id: profile_id.clone(),
                        profile_display_name: display_name.clone(),
                        extension_id: ext_id.clone(),
                        name,
                        raw_manifest_name,
                        name_source,
                        version,
                        version_source,
                        enabled_state,
                        state_source,
                        required_permissions,
                        optional_permissions,
                        host_permissions,
                        optional_host_permissions,
                        granted_permissions: granted_perms,
                        risk_notes: capability_notes.clone(),
                        capability_notes,
                    });
                }
            }
        }

        let cache_classes =
            inspect_cache_classes(&pdir, "profile", Some(&profile_id), PROFILE_CACHE_CLASSES);
        let p_inv: u64 = cache_classes.iter().map(|c| c.inventory_bytes).sum();
        let p_rec: u64 = cache_classes.iter().map(|c| c.reclaimable_bytes).sum();
        let p_prot: u64 = cache_classes
            .iter()
            .filter(|c| c.protected)
            .map(|c| c.inventory_bytes)
            .sum();
        prof_locked += cache_classes
            .iter()
            .map(|c| c.locked_or_unreadable)
            .sum::<u64>();

        total_inv += p_inv;
        total_rec += p_rec;
        total_prot += p_prot;
        root_locked += prof_locked;

        let retry_hint = if prof_locked > 0 {
            Some("Some browser files were locked or unreadable while the browser was running; close the browser manually and re-run for complete coverage.".into())
        } else {
            None
        };

        profiles.push(BrowserProfileRow {
            browser: browser.to_string(),
            profile_id,
            display_name,
            display_name_source,
            profile_path: pdir.to_string_lossy().into_owned(),
            has_extensions_dir,
            extension_count: ext_count,
            enabled_extension_count: enabled_count,
            disabled_extension_count: disabled_count,
            unknown_state_extension_count: unknown_count,
            inventory_bytes: p_inv,
            reclaimable_bytes: p_rec,
            protected_bytes: p_prot,
            cache_classes,
            coverage_status: if prof_locked > 0 {
                "partial".into()
            } else {
                "complete".into()
            },
            locked_or_unreadable_files: prof_locked,
            retry_hint,
        });
    }

    let summary = BrowserRootSummary {
        browser: browser.to_string(),
        user_data_root: user_data_root.to_string_lossy().into_owned(),
        local_state_readable: local_state.is_some(),
        profiles_found: profiles.len(),
        extensions_found: extensions.len(),
        shared_cache_classes: shared_classes,
        total_inventory_bytes: total_inv,
        total_reclaimable_bytes: total_rec,
        total_protected_bytes: total_prot,
        locked_or_unreadable_files: root_locked,
    };

    Some((summary, profiles, extensions))
}

/// Inspect a list of `(browser_name, user_data_root)` pairs into a unified `BrowserAuditResult`.
pub fn audit_chromium_roots(roots: &[(&str, PathBuf)]) -> BrowserAuditResult {
    let mut root_summaries = Vec::new();
    let mut all_profiles = Vec::new();
    let mut all_extensions = Vec::new();
    let mut all_shared = Vec::new();
    let mut total_inv = 0u64;
    let mut total_rec = 0u64;
    let mut total_prot = 0u64;
    let mut total_locked = 0u64;

    for (browser, path) in roots {
        if let Some((summary, profiles, extensions)) =
            inspect_chromium_user_data_root(browser, path)
        {
            total_inv += summary.total_inventory_bytes;
            total_rec += summary.total_reclaimable_bytes;
            total_prot += summary.total_protected_bytes;
            total_locked += summary.locked_or_unreadable_files;
            all_shared.extend(summary.shared_cache_classes.clone());
            root_summaries.push(summary);
            all_profiles.extend(profiles);
            all_extensions.extend(extensions);
        }
    }

    let coverage_status = if all_profiles.is_empty() && root_summaries.is_empty() {
        "empty".to_string()
    } else if total_locked > 0 {
        "partial".to_string()
    } else {
        "complete".to_string()
    };
    let retry_hint = if total_locked > 0 {
        Some("One or more browser files were locked by a running browser process; close the browser manually and retry for complete read-only coverage.".into())
    } else {
        None
    };

    BrowserAuditResult {
        roots: root_summaries,
        profiles: all_profiles,
        extensions: all_extensions,
        shared_cache_classes: all_shared,
        total_inventory_bytes: total_inv,
        total_reclaimable_bytes: total_rec,
        total_protected_bytes: total_prot,
        locked_or_unreadable_files: total_locked,
        coverage_status,
        retry_hint,
    }
}

/// Default Windows Chromium browser roots under `%LOCALAPPDATA%`.
pub fn default_windows_chromium_roots(local_app_data: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        (
            "Brave",
            local_app_data.join("BraveSoftware/Brave-Browser/User Data"),
        ),
        (
            "Brave Beta",
            local_app_data.join("BraveSoftware/Brave-Browser-Beta/User Data"),
        ),
        (
            "Brave Nightly",
            local_app_data.join("BraveSoftware/Brave-Browser-Nightly/User Data"),
        ),
        ("Chrome", local_app_data.join("Google/Chrome/User Data")),
        (
            "Chrome Beta",
            local_app_data.join("Google/Chrome Beta/User Data"),
        ),
        ("Edge", local_app_data.join("Microsoft/Edge/User Data")),
        ("Chromium", local_app_data.join("Chromium/User Data")),
        ("Vivaldi", local_app_data.join("Vivaldi/User Data")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn brave_multi_profile_locales_preferences_and_cache_classes_are_accurate() {
        let root = env::temp_dir().join(format!(
            "rustyscan_browser_core_test_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let user_data = root.join("BraveSoftware/Brave-Browser/User Data");
        fs::create_dir_all(&user_data).unwrap();

        // Local State maps Default -> "Work", Profile 1 -> "Personal"; Profile 2 falls back to Preferences
        fs::write(
            user_data.join("Local State"),
            serde_json::to_vec(&serde_json::json!({
                "profile": {
                    "info_cache": {
                        "Default": {"name": "Work"},
                        "Profile 1": {"name": "Personal"}
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Shared user-data caches (reclaimable + protected Crashpad)
        fs::create_dir_all(user_data.join("GrShaderCache")).unwrap();
        fs::write(user_data.join("GrShaderCache/data_0"), vec![1u8; 4096]).unwrap();
        fs::create_dir_all(user_data.join("GraphiteDawnCache")).unwrap();
        fs::write(user_data.join("GraphiteDawnCache/data_0"), vec![2u8; 2048]).unwrap();
        fs::create_dir_all(user_data.join("component_crx_cache")).unwrap();
        fs::write(
            user_data.join("component_crx_cache/pkg.crx"),
            vec![3u8; 1024],
        )
        .unwrap();
        fs::create_dir_all(user_data.join("Crashpad/reports")).unwrap();
        fs::write(user_data.join("Crashpad/reports/r1.dmp"), vec![4u8; 8192]).unwrap();

        // Profile 1: Default ("Work") with 2 versions of extA (v2 active+enabled in Preferences, v1 stale)
        // and extB disabled in Preferences with __MSG_appName__ localization & separated permissions
        let p_def = user_data.join("Default");
        fs::create_dir_all(p_def.join("Cache/Cache_Data")).unwrap();
        fs::write(p_def.join("Cache/Cache_Data/f_000001"), vec![5u8; 5000]).unwrap();
        fs::create_dir_all(p_def.join("Code Cache/js")).unwrap();
        fs::write(p_def.join("Code Cache/js/idx"), vec![6u8; 1000]).unwrap();
        fs::create_dir_all(p_def.join("Shared Dictionary/cache")).unwrap();
        fs::write(p_def.join("Shared Dictionary/cache/dict"), vec![7u8; 500]).unwrap();
        // Protected offline stores inside Default
        fs::create_dir_all(p_def.join("Service Worker/CacheStorage")).unwrap();
        fs::write(
            p_def.join("Service Worker/CacheStorage/sw.bin"),
            vec![8u8; 9000],
        )
        .unwrap();
        fs::create_dir_all(p_def.join("IndexedDB")).unwrap();
        fs::write(p_def.join("IndexedDB/app.ldb"), vec![9u8; 7000]).unwrap();
        fs::create_dir_all(p_def.join("Local Storage")).unwrap();
        fs::write(p_def.join("Local Storage/leveldb"), vec![10u8; 3000]).unwrap();

        let ext_a_v1 = p_def.join("Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0_0");
        let ext_a_v2 = p_def.join("Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/2.1.0_0");
        fs::create_dir_all(&ext_a_v1).unwrap();
        fs::create_dir_all(&ext_a_v2).unwrap();
        fs::write(
            ext_a_v1.join("manifest.json"),
            r#"{"name":"Old Ext A","version":"1.0.0","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            ext_a_v2.join("manifest.json"),
            r#"{
                "name":"__MSG_extName__",
                "default_locale":"en",
                "version":"2.1.0",
                "permissions":["storage","tabs"],
                "optional_permissions":["debugger"],
                "host_permissions":["https://example.com/*"],
                "optional_host_permissions":["<all_urls>"]
            }"#,
        )
        .unwrap();
        fs::create_dir_all(ext_a_v2.join("_locales/en")).unwrap();
        fs::write(
            ext_a_v2.join("_locales/en/messages.json"),
            r#"{"extName":{"message":"Privacy Shield Pro"}}"#,
        )
        .unwrap();

        let ext_b_v1 = p_def.join("Extensions/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/3.0.0_0");
        fs::create_dir_all(&ext_b_v1).unwrap();
        fs::write(
            ext_b_v1.join("manifest.json"),
            r#"{"name":"Paused Helper","version":"3.0.0","permissions":["proxy"]}"#,
        )
        .unwrap();

        fs::write(
            p_def.join("Preferences"),
            serde_json::to_vec(&serde_json::json!({
                "profile": {"name": "Fallback Work"},
                "extensions": {
                    "settings": {
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
                            "state": 1,
                            "disable_reasons": 0,
                            "path": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\2.1.0_0",
                            "manifest": {"version": "2.1.0"},
                            "granted_permissions": {
                                "api": ["storage", "tabs"],
                                "explicit_host": ["https://example.com/*"]
                            }
                        },
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
                            "state": 0,
                            "disable_reasons": 1,
                            "path": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\\3.0.0_0",
                            "manifest": {"version": "3.0.0"}
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Profile 2: Profile 1 ("Personal") with NO Extensions/ directory at all!
        let p1 = user_data.join("Profile 1");
        fs::create_dir_all(p1.join("GPUCache")).unwrap();
        fs::write(p1.join("GPUCache/data_0"), vec![11u8; 2500]).unwrap();
        fs::write(p1.join("Preferences"), r#"{"profile":{"name":"Personal"}}"#).unwrap();

        // Profile 3: Profile 2 (no Preferences extension entry -> MUST report both versions as unknown!)
        let p2 = user_data.join("Profile 2");
        let ext_c_v1 = p2.join("Extensions/cccccccccccccccccccccccccccccccc/1.0_0");
        let ext_c_v2 = p2.join("Extensions/cccccccccccccccccccccccccccccccc/1.1_0");
        fs::create_dir_all(&ext_c_v1).unwrap();
        fs::create_dir_all(&ext_c_v2).unwrap();
        fs::write(
            ext_c_v1.join("manifest.json"),
            r#"{"name":"Unverified C","version":"1.0"}"#,
        )
        .unwrap();
        fs::write(
            ext_c_v2.join("manifest.json"),
            r#"{"name":"Unverified C","version":"1.1"}"#,
        )
        .unwrap();
        fs::write(p2.join("Preferences"), r#"{"profile":{"name":"Research"}}"#).unwrap();

        let audit = audit_chromium_roots(&[("Brave", user_data.clone())]);

        // 1. All 3 profiles kept (including Profile 1 which has NO Extensions/ directory!)
        assert_eq!(audit.profiles.len(), 3);
        let p_work = audit
            .profiles
            .iter()
            .find(|p| p.profile_id == "Default")
            .unwrap();
        let p_pers = audit
            .profiles
            .iter()
            .find(|p| p.profile_id == "Profile 1")
            .unwrap();
        let p_res = audit
            .profiles
            .iter()
            .find(|p| p.profile_id == "Profile 2")
            .unwrap();
        assert_eq!(p_work.display_name, "Work");
        assert_eq!(p_work.display_name_source, "local_state");
        assert_eq!(p_pers.display_name, "Personal");
        assert!(!p_pers.has_extensions_dir);
        assert_eq!(p_pers.extension_count, 0);
        assert_eq!(p_res.display_name, "Research");
        assert_eq!(p_res.display_name_source, "preferences");

        // 2. Active version selection, __MSG_*__ localization, separated permissions, and disabled state
        let ext_a = audit
            .extensions
            .iter()
            .find(|e| e.extension_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
        assert_eq!(ext_a.name, "Privacy Shield Pro");
        assert_eq!(ext_a.name_source, "locale:en");
        assert_eq!(ext_a.version, "2.1.0");
        assert_eq!(ext_a.version_source, "preferences_active");
        assert_eq!(ext_a.enabled_state, "enabled");
        assert_eq!(ext_a.required_permissions, vec!["storage", "tabs"]);
        assert_eq!(ext_a.optional_permissions, vec!["debugger"]);
        assert_eq!(ext_a.host_permissions, vec!["https://example.com/*"]);
        assert_eq!(ext_a.optional_host_permissions, vec!["<all_urls>"]);
        assert!(ext_a.granted_permissions.contains(&"storage".to_string()));

        let ext_b = audit
            .extensions
            .iter()
            .find(|e| e.extension_id == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap();
        assert_eq!(ext_b.enabled_state, "disabled");

        // 3. Missing authoritative state: BOTH disk versions of ext_c listed as "unknown"
        let ext_c_rows: Vec<_> = audit
            .extensions
            .iter()
            .filter(|e| e.extension_id == "cccccccccccccccccccccccccccccccc")
            .collect();
        assert_eq!(ext_c_rows.len(), 2);
        assert!(ext_c_rows.iter().all(|e| e.enabled_state == "unknown"));

        // 4. Separate inventory_bytes vs reclaimable_bytes; protected stores excluded from reclaimable
        let expected_reclaimable = 4096 + 2048 + 1024 + 5000 + 1000 + 500 + 2500;
        let expected_protected = 8192 + 9000 + 7000 + 3000;
        assert_eq!(audit.total_reclaimable_bytes, expected_reclaimable);
        assert_eq!(audit.total_protected_bytes, expected_protected);
        assert_eq!(
            audit.total_inventory_bytes,
            expected_reclaimable + expected_protected
        );

        let _ = fs::remove_dir_all(&root);
    }
}
