//! Unified cross-platform cleanup preview, safety-policy engine, 289-entry catalog
//! support matrix, exclusion & mixed-content enforcement, and reversible apply/undo
//! staging shared by GUI (`cleaner.rs`), CLI (`rustyscanctl`), and MCP (`agent_core`).
//!
//! Safety & eligibility invariants:
//! - One candidate engine & eligibility policy across desktop GUI, CLI, and MCP.
//! - Backups (`*.bak`), crash reports/dumps (`*.dmp`, `Crashpad`, `minidumps`, `WER`),
//!   active/locked files, ambiguous `.tmp` files (`active.tmp`, `project.tmp`), logs,
//!   user documents, unknown paths, offline stores (`Service Worker`, `IndexedDB`,
//!   `Local Storage`, `Session Storage`), and mixed-content cache folders (e.g., a
//!   `GPUCache` containing personal notes) are NEVER auto-selected (`preselected: false`).
//! - Safe defaults (`preselected: true`) are strictly restricted to precisely recognized,
//!   pure, regenerable application-owned caches inside a verified app/OS cache scope
//!   whose category is enabled and whose path neither equals, descends from, nor is an
//!   ancestor of any excluded path.
//! - Categories and exclusions are enforced at discovery, preview, planning, and final
//!   execution time, with full fingerprint/size/mtime/lock/exclusion revalidation before
//!   any file movement. Recovery staging (`recoverable_by_default`) is used by default.

use crate::data_root::{
    is_regular_path, now_iso_utc, now_unix_secs, read_typed_in, write_typed_in,
};
use crate::scan_core::is_private_path;
use crate::settings_core::AppSettings;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupSafetyTier {
    Safe,
    Moderate,
    Sensitive,
    Protected,
}

impl CleanupSafetyTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe",
            Self::Moderate => "Moderate",
            Self::Sensitive => "Sensitive",
            Self::Protected => "Protected",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupPolicyContext {
    /// Enabled categories from saved settings (`settings.cleanup.selected_categories`).
    pub selected_categories: Vec<String>,
    /// Optional explicit category filter (e.g. CLI `--categories logs`). When `Some`,
    /// preview returns ONLY candidates matching these categories.
    pub explicit_category_filter: Option<Vec<String>>,
    /// Excluded files/folders from settings + monitor exclusions + caller overrides.
    pub excluded_paths: Vec<PathBuf>,
    /// Use reversible staging / Recycle Bin by default unless permanent is explicitly requested.
    pub recoverable_by_default: bool,
    /// Active process executable names (lowercase, e.g. `brave.exe`) for busy-store checks.
    #[serde(default)]
    pub running_exes: HashSet<String>,
}

impl Default for CleanupPolicyContext {
    fn default() -> Self {
        Self {
            selected_categories: vec![
                "cache".into(),
                "shader_cache".into(),
                "thumbnails".into(),
                "dev_cache".into(),
            ],
            explicit_category_filter: None,
            excluded_paths: vec![],
            recoverable_by_default: true,
            running_exes: HashSet::new(),
        }
    }
}

impl CleanupPolicyContext {
    pub fn from_settings(
        settings: &AppSettings,
        explicit_categories: Option<Vec<String>>,
        extra_exclusions: &[PathBuf],
    ) -> Self {
        let mut excluded: Vec<PathBuf> = settings
            .cleanup
            .excluded_paths
            .iter()
            .chain(settings.monitor.exclusions.iter())
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .collect();
        excluded.extend(extra_exclusions.iter().cloned());
        Self {
            selected_categories: settings.cleanup.selected_categories.clone(),
            explicit_category_filter: explicit_categories,
            excluded_paths: excluded,
            recoverable_by_default: settings.cleanup.recoverable_by_default,
            running_exes: HashSet::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupCandidate {
    pub id: String,
    pub key: String,
    pub category: String,
    pub label: String,
    pub path: String,
    pub bytes: u64,
    pub file_count: u64,
    pub state_fingerprint: String,
    pub blocked: bool,
    pub blocked_reason: Option<String>,
    pub preselected: bool,
    pub category_enabled: bool,
    pub excluded: bool,
    pub mixed_content: bool,
    pub locked_or_active: bool,
    pub scope: String,
    pub app_owner: Option<String>,
    pub reason: String,
    pub tier: CleanupSafetyTier,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogSupportRow {
    pub key: String,
    pub app: String,
    pub action: String,
    pub name: String,
    pub path_count: usize,
    pub support_status: String, // "supported_safe_eligible" | "supported_opt_in_only" | "intentionally_excluded_sensitive" | "unsupported_no_paths"
    pub tier: CleanupSafetyTier,
    pub default_preselected: bool,
    pub policy_reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogSummary {
    pub total_entries: usize,
    pub supported_safe_eligible: usize,
    pub supported_opt_in_only: usize,
    pub intentionally_excluded_sensitive: usize,
    pub unsupported_no_paths: usize,
    pub brave_entries: Vec<CatalogSupportRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupPreviewResult {
    pub root: Option<String>,
    pub scope_state: String, // "ok" | "absent" | "unreadable" | "busy" | "partial" | "unsupported" | "isolated_test_mode"
    pub status_reason: String,
    pub applied_categories: Vec<String>,
    pub excluded_paths_count: usize,
    pub excluded_skipped_count: u64,
    pub recoverable_by_default: bool,
    pub total_bytes: u64,
    pub safe_preselected_bytes: u64,
    pub items: Vec<CleanupCandidate>,
    pub catalog_summary: CatalogSummary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupUndoRecord {
    pub undo_id: String,
    pub created_at: String,
    pub items: Vec<CleanupUndoEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupUndoEntry {
    pub original_path: String,
    pub staged_path: String,
    pub bytes: u64,
    pub restored: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupApplyReport {
    pub removed_count: u64,
    pub freed_bytes: u64,
    pub skipped_count: u64,
    pub skipped_reasons: Vec<String>,
    pub permanent: bool,
    pub undo_id: Option<String>,
    pub summary: String,
}

/// Wildcard matcher supporting arbitrary `*` and `?` tokens.
pub fn wild_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn normalize_category(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    let suffix = low.split_once('.').map(|(_, s)| s).unwrap_or(&low);
    match suffix {
        "cache" | "browser_cache" | "app_cache" | "ide_cache" | "gradle_cache" => "cache".into(),
        "shader_cache" | "gpu_cache" | "gpu_shader_cache" => "shader_cache".into(),
        "thumbnails" | "thumbnail_cache" => "thumbnails".into(),
        "dev_cache" | "package_cache" => "dev_cache".into(),
        "logs" | "log" | "debug_logs" => "logs".into(),
        "tmp" | "temp" | "temp_files" | "temporary_files" => "temp".into(),
        "crash_reports" | "crash_dumps" | "wer" | "dumps" | "crashpad" => "crash_reports".into(),
        "backups" | "backup" | "bak" => "backups".into(),
        other => other.to_string(),
    }
}

pub fn category_matches(candidate_cat: &str, candidate_key: &str, selected: &[String]) -> bool {
    let norm_cand = normalize_category(candidate_cat);
    let key_low = candidate_key.to_ascii_lowercase();
    selected.iter().any(|s| {
        let s_low = s.trim().to_ascii_lowercase();
        s_low == "all"
            || s_low == key_low
            || normalize_category(&s_low) == norm_cand
            || (norm_cand == "shader_cache" && normalize_category(&s_low) == "cache")
    })
}

/// Normalize path string for cross-platform ancestor/descendant exclusion comparisons.
fn normalized_path_components(p: &Path) -> Vec<String> {
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().replace('\\', "/");
    let stripped = s.strip_prefix("//?/").unwrap_or(&s);
    stripped
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns `true` if `candidate` equals an excluded path, is inside an excluded path,
/// OR is an ancestor directory of an excluded path (NEVER delete an ancestor of an excluded item!).
pub fn path_conflicts_with_exclusions(candidate: &Path, exclusions: &[PathBuf]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let cand_parts = normalized_path_components(candidate);
    if cand_parts.is_empty() {
        return false;
    }
    for ex in exclusions {
        let ex_parts = normalized_path_components(ex);
        if ex_parts.is_empty() {
            continue;
        }
        // Candidate is exact match or descendant of excluded path
        if cand_parts.len() >= ex_parts.len() && cand_parts[..ex_parts.len()] == ex_parts[..] {
            return true;
        }
        // Candidate is an ANCESTOR of an excluded path — MUST NEVER be removed!
        if ex_parts.len() >= cand_parts.len() && ex_parts[..cand_parts.len()] == cand_parts[..] {
            return true;
        }
    }
    false
}

fn is_leveldb_numeric_wal(name_lower: &str) -> bool {
    if let Some(stem) = name_lower.strip_suffix(".log") {
        return !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_leveldb_manifest(name_lower: &str) -> bool {
    if let Some(rest) = name_lower.strip_prefix("manifest-") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Per-traversal cache mapping directory paths to LevelDB-marker detection results
/// so large folders are enumerated at most once per preview/apply pass.
pub type LevelDbDirCache = std::collections::HashMap<PathBuf, bool>;

/// Detect whether `dir` is a LevelDB database directory by inspecting ALL immediate entries
/// independent of filesystem order (no entry cap). Handles incomplete/failing reads on existing
/// directories conservatively by returning `true` (protected) so database state is never exposed.
pub fn has_leveldb_markers_cached(dir: &Path, cache: &mut LevelDbDirCache) -> bool {
    if let Some(&cached) = cache.get(dir) {
        return cached;
    }
    let result = has_leveldb_markers_uncached(dir);
    cache.insert(dir.to_path_buf(), result);
    result
}

fn has_leveldb_markers_uncached(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    // Conservative failure handling: if an existing directory cannot be read, treat it as
    // protected rather than assuming it is not a LevelDB database.
    let Ok(rd) = fs::read_dir(dir) else {
        return true;
    };
    let mut has_current = false;
    let mut has_lock = false;
    let mut has_numeric_log = false;
    let mut has_info_log = false;
    for res in rd {
        let Ok(ent) = res else {
            // Incomplete directory read: fail safe (conservative protection).
            return true;
        };
        let n = ent.file_name().to_string_lossy().to_ascii_lowercase();
        if is_leveldb_manifest(&n) || n.ends_with(".ldb") || n.ends_with(".sst") {
            return true;
        }
        if n == "current" {
            has_current = true;
        } else if n == "lock" {
            has_lock = true;
        } else if is_leveldb_numeric_wal(&n) {
            has_numeric_log = true;
        } else if matches!(n.as_str(), "log" | "log.old") {
            has_info_log = true;
        }
        if (has_current && (has_lock || has_numeric_log || has_info_log))
            || (has_lock && has_numeric_log)
        {
            return true;
        }
    }
    false
}

/// Detect whether `dir` is a LevelDB database directory (order-independent, uncapped, conservative).
pub fn has_leveldb_markers(dir: &Path) -> bool {
    has_leveldb_markers_uncached(dir)
}

/// Detect SQLite database files, SQLite sidecars (`-wal`, `-shm`, `-journal`), and Chromium
/// persistent profile state files.
fn is_sqlite_or_browser_state_filename(name_lower: &str) -> bool {
    if name_lower.starts_with("thumbcache_") && name_lower.ends_with(".db") {
        return false;
    }
    if name_lower.ends_with("-wal")
        || name_lower.ends_with("-shm")
        || name_lower.ends_with("-journal")
        || name_lower.ends_with(".sqlite")
        || name_lower.ends_with(".sqlite3")
        || name_lower.ends_with(".db")
        || name_lower.ends_with(".ldb")
        || name_lower.ends_with(".sst")
        || is_leveldb_manifest(name_lower)
        || name_lower.starts_with("session_")
        || name_lower.starts_with("tabs_")
    {
        return true;
    }
    matches!(
        name_lower,
        "bookmarks"
            | "bookmarks.bak"
            | "prefs.js"
            | "preferences"
            | "secure preferences"
            | "local state"
            | "history"
            | "cookies"
            | "login data"
            | "login data for account"
            | "web data"
            | "favicons"
            | "top sites"
            | "shortcuts"
            | "network action predictor"
            | "network persistent state"
            | "trust tokens"
            | "affiliation database"
            | "dips"
            | "browsingtopicssitedata"
            | "mediadevicesalts"
            | "heavyadinterventionoptout"
            | "transportsecurity"
            | "current session"
            | "current tabs"
            | "last session"
            | "last tabs"
            | "places.sqlite"
            | "cookies.sqlite"
            | "formhistory.sqlite"
            | "logins.json"
            | "key4.db"
            | "extensions"
            | "indexeddb"
            | "local storage"
            | "session storage"
            | "service worker"
            | "sessions"
    )
}

/// Cached variant of `is_protected_user_store` that avoids repeated directory enumeration
/// during multi-file traversals.
pub fn is_protected_user_store_cached(path: &Path, cache: &mut LevelDbDirCache) -> bool {
    if is_private_path(path) {
        return true;
    }
    let low_full = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segments: Vec<&str> = low_full.split('/').filter(|s| !s.is_empty()).collect();

    const PROTECTED_SEGMENTS: &[&str] = &[
        "service worker",
        "indexeddb",
        "local storage",
        "session storage",
        "sessions",
        "extensions",
        "extension state",
        "extension rules",
        "extension scripts",
        "local extension settings",
        "sync extension settings",
        "managed extension settings",
        "sync app settings",
        "local app settings",
        "sync data",
        "webstorage",
        "blob_storage",
        "file system",
        "filesystem",
        "databases",
        "shared proto db",
        "leveldb",
        "gcm store",
        "platformnotifications",
        "feature engagement tracker",
        "site characteristics database",
        "segmentation_platform",
        "commerce_subscription_db",
        "optimization_guide_hint_cache_store",
        "budgetdatabase",
        "downloadmetadata",
        "persistentoriginstorage",
        "autofillstrikedatabase",
        "webapplications",
        "brave_wallet",
        "wallets",
    ];

    let in_chromium_user_data = low_full.contains("/user data/")
        || low_full.ends_with("/user data")
        || segments.contains(&"user data");

    for seg in &segments {
        if PROTECTED_SEGMENTS.contains(seg)
            || seg.ends_with(".indexeddb.leveldb")
            || seg.ends_with(".indexeddb.blob")
            || seg.ends_with(".leveldb")
        {
            return true;
        }
        if in_chromium_user_data && matches!(*seg, "network" | "storage") {
            return true;
        }
    }

    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();

    if is_sqlite_or_browser_state_filename(&name) {
        return true;
    }

    // Protect any LevelDB database directory itself (even when --root is nested directly at it)
    if path.is_dir() && has_leveldb_markers_cached(path, cache) {
        return true;
    }

    // Protect ALL files inside ANY LevelDB database directory (journals like `000003.log`,
    // manifests, `CURRENT`, `LOCK`, `*.tmp`, `*.ldb`, `*.sst`, etc.) before generic
    // `.log`/`.tmp` classification can ever touch them.
    if path
        .parent()
        .is_some_and(|parent| has_leveldb_markers_cached(parent, cache))
    {
        return true;
    }

    false
}

/// Returns `true` for protected browser/app offline stores, LevelDB databases & WAL journals,
/// SQLite databases & sidecars (`-wal`/`-shm`/`-journal`), extension/sync state, and user data
/// that MUST NEVER be previewed, planned, or cleaned.
pub fn is_protected_user_store(path: &Path) -> bool {
    let mut cache = LevelDbDirCache::new();
    is_protected_user_store_cached(path, &mut cache)
}

/// Positive cache family used by `inspect_directory_purity` to recognize ONLY authentic
/// regenerable cache filenames and subdirectory layouts (never a finite user-extension blacklist).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheFamily {
    ChromiumDiskCache,
    ChromiumCodeCache,
    ChromiumShaderCache,
    ChromiumCrxCache,
    FirefoxCache2,
    WindowsShaderCache,
    DevPackageCache,
    GenericCache,
}

impl CacheFamily {
    pub fn from_dir_path(dir: &Path) -> Self {
        let name = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let norm = dir
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        match name.as_str() {
            "gpucache" | "shadercache" | "grshadercache" | "dawngraphitecache"
            | "dawnwebgpucache" | "graphitedawncache" | "gpupersistentcache" | "shader-cache" => {
                Self::ChromiumShaderCache
            }
            "code cache" | "js" | "wasm" | "webui_js" if norm.contains("code cache") => {
                Self::ChromiumCodeCache
            }
            "code cache" => Self::ChromiumCodeCache,
            "component_crx_cache" | "extensions_crx_cache" => Self::ChromiumCrxCache,
            "cache2" => Self::FirefoxCache2,
            "d3dscache" | "glcache" | "dxcache" | "cacheddata" => Self::WindowsShaderCache,
            "_cacache" | "npm-cache" => Self::DevPackageCache,
            "cache" | "cache_data" | "mediacache" | "media cache" | "webcache" | "web cache"
            | "startupcache" => {
                if norm.contains("/pip/cache") {
                    Self::DevPackageCache
                } else {
                    Self::ChromiumDiskCache
                }
            }
            _ => Self::GenericCache,
        }
    }
}

fn is_pure_hex(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Positive recognizer for Chromium blockfile & simple-cache filenames:
/// `index`, `the-real-index`, `temp-index`, `index.tmp`, `data_<n>`, `f_<hex>`, `t_<hex>`,
/// `<16-hex>_[01st]`, and fixed-length pure hex entry blobs (16/32/40/64 chars).
fn is_chromium_cache_filename(name_lower: &str) -> bool {
    if matches!(
        name_lower,
        "index" | "the-real-index" | "temp-index" | "index.tmp" | "gpu_shader_cache"
    ) {
        return true;
    }
    if let Some(rest) = name_lower.strip_prefix("data_") {
        return is_all_digits(rest);
    }
    if let Some(rest) = name_lower.strip_prefix("f_") {
        return is_pure_hex(rest, 4, 16);
    }
    if let Some(rest) = name_lower.strip_prefix("t_") {
        return is_pure_hex(rest, 4, 16);
    }
    // Chromium Simple Cache entry files: `<16-hex>_0`, `<16-hex>_1`, `<16-hex>_s`, `<16-hex>_t`
    if let Some((stem, suffix)) = name_lower.rsplit_once('_') {
        if is_pure_hex(stem, 16, 16) && matches!(suffix, "0" | "1" | "s" | "t") {
            return true;
        }
    }
    // Pure fixed-length hex hash blobs (e.g. 16-char hash, MD5 32, SHA-1 40, SHA-256 64)
    if matches!(name_lower.len(), 16 | 32 | 40 | 64) && is_pure_hex(name_lower, 16, 64) {
        return true;
    }
    false
}

/// Positive recognizer for allowed subdirectory names inside a known cache family.
fn is_positive_cache_subdir(family: CacheFamily, name_lower: &str) -> bool {
    if is_pure_hex(name_lower, 2, 2) {
        return true;
    }
    match family {
        CacheFamily::ChromiumDiskCache => {
            matches!(
                name_lower,
                "cache_data" | "index-dir" | "entries" | "doomed" | "tmp"
            ) || name_lower.starts_with("old_")
        }
        CacheFamily::ChromiumCodeCache => {
            matches!(
                name_lower,
                "js" | "wasm" | "webui_js" | "index-dir" | "cache_data"
            ) || name_lower.starts_with("old_")
        }
        CacheFamily::ChromiumShaderCache => {
            matches!(name_lower, "index-dir" | "cache_data" | "shaders")
                || name_lower.starts_with("old_")
        }
        CacheFamily::ChromiumCrxCache => {
            matches!(name_lower, "index-dir" | "tmp")
        }
        CacheFamily::FirefoxCache2 => {
            matches!(name_lower, "entries" | "doomed" | "index-dir")
        }
        CacheFamily::WindowsShaderCache => {
            matches!(name_lower, "index-dir" | "cache_data")
                || name_lower.starts_with("old_")
                || is_pure_hex(name_lower, 6, 32)
                || (name_lower.starts_with('{')
                    && name_lower.ends_with('}')
                    && name_lower.len() == 38)
        }
        CacheFamily::DevPackageCache => {
            matches!(
                name_lower,
                "index-v5"
                    | "content-v2"
                    | "tmp"
                    | "http"
                    | "http-v2"
                    | "wheels"
                    | "sha512"
                    | "sha256"
                    | "selfcheck"
            ) || is_pure_hex(name_lower, 2, 4)
        }
        CacheFamily::GenericCache => {
            matches!(
                name_lower,
                "cache_data" | "index-dir" | "js" | "wasm" | "entries"
            )
        }
    }
}

/// Positive recognizer for allowed regenerable cache filenames inside a known cache family.
/// Any file not positively matching the expected cache layout (e.g., `.ods`, `.json`, `.avif`,
/// `.eml`, `.ps1`, `.parquet`, `.tex`, extensionless `notes`, user documents, scripts, archives)
/// is rejected so mixed folders are NEVER preselected or swept by a parent plan.
pub fn is_positive_cache_filename(family: CacheFamily, name_lower: &str) -> bool {
    // Broad `.bin` and `.cache` suffixes are intentionally REJECTED across all cache families
    // so arbitrary files like `backup.bin` or `user.cache` inside recognized cache folders
    // always trigger mixed-content protection and are never swept.
    match family {
        CacheFamily::ChromiumDiskCache => is_chromium_cache_filename(name_lower),
        CacheFamily::ChromiumCodeCache => {
            is_chromium_cache_filename(name_lower) || name_lower.ends_with(".v8")
        }
        CacheFamily::ChromiumShaderCache => {
            is_chromium_cache_filename(name_lower)
                || name_lower.ends_with(".dxc")
                || name_lower.ends_with(".dxbc")
                || name_lower.ends_with(".spv")
                || name_lower.ends_with(".toc")
                || name_lower.ends_with(".idx")
                || name_lower.ends_with(".val")
                || matches!(name_lower, "shader_cache" | "gpu_shader_cache")
        }
        CacheFamily::ChromiumCrxCache => {
            is_chromium_cache_filename(name_lower)
                || name_lower.ends_with(".crx")
                || name_lower.ends_with(".crx3")
        }
        CacheFamily::FirefoxCache2 => {
            matches!(name_lower, "index" | "index.tmp" | "index.log")
                || name_lower.starts_with("ce_")
                || is_pure_hex(name_lower, 40, 40)
                || is_all_digits(name_lower)
        }
        CacheFamily::WindowsShaderCache => {
            is_chromium_cache_filename(name_lower)
                || name_lower.ends_with(".toc")
                || name_lower.ends_with(".idx")
                || name_lower.ends_with(".val")
                || name_lower.ends_with(".dxc")
                || name_lower.ends_with(".dxbc")
                || name_lower.ends_with(".spv")
                || name_lower.ends_with(".nvph")
                || name_lower.ends_with(".nv_ph")
                || (name_lower.starts_with("thumbcache_") && name_lower.ends_with(".db"))
        }
        CacheFamily::DevPackageCache => {
            is_pure_hex(name_lower, 16, 128)
                || name_lower.ends_with(".whl")
                || name_lower.ends_with(".tgz")
                || matches!(name_lower, "index" | "_locks")
        }
        CacheFamily::GenericCache => is_chromium_cache_filename(name_lower),
    }
}

/// Recursively inspect a cache folder using POSITIVE cache-specific recognition to verify it
/// contains ONLY authentic regenerable cache items (no unknown/user files, no unrecognized subdirs,
/// no protected stores, no symlinks, no excluded paths).
/// Returns `Ok(())` if pure, or `Err(reason)` if mixed-content / unknown / protected items are found.
pub fn inspect_directory_purity_cached(
    dir: &Path,
    family: CacheFamily,
    exclusions: &[PathBuf],
    depth: usize,
    ldb_cache: &mut LevelDbDirCache,
) -> Result<(), String> {
    if depth > 12 {
        return Err("Directory depth exceeds safe cache inspection limit.".into());
    }
    if is_protected_user_store_cached(dir, ldb_cache) {
        return Err(format!(
            "Protected persistent user/database store '{}'; excluded from cleanup.",
            dir.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let rd = fs::read_dir(dir).map_err(|_| "Directory is unreadable or locked.".to_string())?;
    for ent in rd {
        let ent =
            ent.map_err(|_| "Failed reading directory entry (conservative block).".to_string())?;
        let p = ent.path();
        if path_conflicts_with_exclusions(&p, exclusions) {
            return Err(format!(
                "Contains excluded path '{}' — ancestor directory cannot be removed.",
                p.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
        let m = fs::symlink_metadata(&p)
            .map_err(|_| "Unreadable entry inside directory.".to_string())?;
        if !is_regular_path(&m) {
            return Err(format!(
                "Contains symlink/reparse point '{}'.",
                p.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
        if is_protected_user_store_cached(&p, ldb_cache) {
            return Err(format!(
                "Contains protected user/offline store '{}'.",
                p.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
        let fname = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if m.is_file() {
            if !is_positive_cache_filename(family, &fname) {
                return Err(format!(
                    "Mixed-content folder contains unrecognized non-cache file '{}'; excluded from automatic selection and parent cleanup.",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        } else if m.is_dir() {
            if !is_positive_cache_subdir(family, &fname) {
                return Err(format!(
                    "Mixed-content folder contains unrecognized subdirectory '{}'; excluded from automatic selection and parent cleanup.",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
            inspect_directory_purity_cached(&p, family, exclusions, depth + 1, ldb_cache)?;
        }
    }
    Ok(())
}

/// Public wrapper verifying directory purity via positive cache-specific recognition.
pub fn inspect_directory_purity(
    dir: &Path,
    exclusions: &[PathBuf],
    depth: usize,
) -> Result<(), String> {
    let mut ldb_cache = LevelDbDirCache::new();
    let family = CacheFamily::from_dir_path(dir);
    inspect_directory_purity_cached(dir, family, exclusions, depth, &mut ldb_cache)
}

/// Detect whether `path` resides under a verified application-owned cache container
/// (e.g. `<Browser>/User Data/<Profile>/...`, `Microsoft/Windows/Explorer`, `D3DSCache`,
/// `NVIDIA/GLCache`, `pip/cache`, `npm-cache/_cacache`) vs an arbitrary unverified folder.
pub fn detect_verified_app_owner(path: &Path) -> Option<String> {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm.contains("bravesoftware/brave-browser/user data/") {
        return Some("Brave".into());
    }
    if norm.contains("google/chrome/user data/") {
        return Some("Chrome".into());
    }
    if norm.contains("microsoft/edge/user data/") {
        return Some("Edge".into());
    }
    if norm.contains("chromium/user data/") || norm.contains("vivaldi/user data/") {
        return Some("Chromium Browser".into());
    }
    if norm.contains("mozilla/firefox/profiles/") {
        return Some("Firefox".into());
    }
    if norm.contains("microsoft/windows/explorer/")
        || norm.contains("/d3dscache")
        || norm.contains("nvidia/glcache")
        || norm.contains("nvidia/dxcache")
        || norm.contains("amd/dxcache")
    {
        return Some("Windows".into());
    }
    if norm.contains("/pip/cache") || norm.contains("/npm-cache/_cacache") {
        return Some("Developer Package Cache".into());
    }
    if norm.contains("/code/cacheddata") || norm.contains("/discord/cache") {
        return Some("Desktop Application".into());
    }
    None
}

/// Check whether a file appears locked or exclusively held (best-effort non-destructive check).
pub fn is_file_locked(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    match fs::OpenOptions::new().read(true).open(p) {
        Ok(_) => false,
        Err(e) => {
            if matches!(e.kind(), io::ErrorKind::PermissionDenied) {
                return true;
            }
            #[cfg(windows)]
            {
                if matches!(e.raw_os_error(), Some(5 | 32 | 33)) {
                    return true;
                }
            }
            true
        }
    }
}

pub fn permitted_category(k: &str) -> bool {
    !k.starts_with("windows_defender.")
        && matches!(
            k.split_once('.').map(|t| t.1),
            Some(
                "cache"
                    | "ide_cache"
                    | "gradle_cache"
                    | "temporary_files"
                    | "logs"
                    | "debug_logs"
                    | "log"
                    | "tmp"
                    | "temp"
                    | "crash_reports"
                    | "thumbnails"
                    | "shader_cache"
                    | "wer"
                    | "dev_cache"
            )
        )
}

/// Embedded 289-entry cleanup catalog JSON (`cleaners.json`, derived from BleachBit definitions
/// with conservative RustyScan safety policies).
pub fn catalog_json() -> Value {
    serde_json::from_str(include_str!("../cleaners.json"))
        .unwrap_or(Value::Object(Default::default()))
}

/// Produce the transparent per-action support matrix for all 289 catalog entries.
pub fn catalog_support_matrix() -> Vec<CatalogSupportRow> {
    let val = catalog_json();
    let mut rows = Vec::new();
    let Some(obj) = val.as_object() else {
        return rows;
    };
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();

    for key in keys {
        let rule = &obj[key];
        let (app, action) = key.split_once('.').unwrap_or((key.as_str(), "other"));
        let name = rule["name"].as_str().unwrap_or(key).to_string();
        let path_count = rule["paths"].as_array().map(|a| a.len()).unwrap_or(0);

        let (support_status, tier, default_preselected, policy_reason) = if path_count == 0 {
            (
                "unsupported_no_paths".to_string(),
                CleanupSafetyTier::Protected,
                false,
                match action {
                    "vacuum" => "SQLite VACUUM requires database-specific locking/compaction and is intentionally unsupported in file-level cleanup.",
                    "form_history" | "search_engines" | "site_preferences" => "Requires structured browser SQLite/JSON mutation (comparable to BleachBit cleaners/brave.xml SQLite actions); intentionally unsupported to protect user profile integrity.",
                    _ => "Catalog entry has no file-path rules on Windows (`paths: []`); transparently reported as unsupported rather than silently claiming coverage.",
                }
                .to_string(),
            )
        } else if !permitted_category(key) {
            (
                "intentionally_excluded_sensitive".to_string(),
                CleanupSafetyTier::Protected,
                false,
                match action {
                    "passwords" => "Protected credentials/Login Data store — never cleaned.",
                    "cookies" => "Protected authentication cookies — never auto-cleaned.",
                    "history" => "Protected browsing history — never auto-cleaned.",
                    "session" => "Protected open tabs/session restore data — never auto-cleaned.",
                    "site_data" => "Protected offline site data (IndexedDB/Local Storage/Service Worker) — never auto-cleaned.",
                    "sync" => "Protected browser sync metadata — never auto-cleaned.",
                    _ => "Sensitive or user-state category excluded by RustyScan safety policy.",
                }
                .to_string(),
            )
        } else if matches!(
            action,
            "crash_reports"
                | "wer"
                | "logs"
                | "debug_logs"
                | "log"
                | "tmp"
                | "temp"
                | "temporary_files"
        ) {
            (
                "supported_opt_in_only".to_string(),
                CleanupSafetyTier::Moderate,
                false,
                "Supported for explicit opt-in review only; crash dumps, Crashpad, logs, and temporary files are NEVER auto-selected by default.".to_string(),
            )
        } else {
            (
                "supported_safe_eligible".to_string(),
                CleanupSafetyTier::Safe,
                false, // Even eligible cache rules only preselect verified, pure, non-busy, non-excluded targets at preview time
                "Eligible regenerable application cache; auto-selected ONLY when target is verified app-owned, pure (no user files), unlocked, browser/app is closed, category is enabled, and path is not excluded.".to_string(),
            )
        };

        rows.push(CatalogSupportRow {
            key: key.clone(),
            app: app.to_string(),
            action: action.to_string(),
            name,
            path_count,
            support_status,
            tier,
            default_preselected,
            policy_reason,
        });
    }
    rows
}

pub fn catalog_summary() -> CatalogSummary {
    let rows = catalog_support_matrix();
    let total_entries = rows.len();
    let supported_safe_eligible = rows
        .iter()
        .filter(|r| r.support_status == "supported_safe_eligible")
        .count();
    let supported_opt_in_only = rows
        .iter()
        .filter(|r| r.support_status == "supported_opt_in_only")
        .count();
    let intentionally_excluded_sensitive = rows
        .iter()
        .filter(|r| r.support_status == "intentionally_excluded_sensitive")
        .count();
    let unsupported_no_paths = rows
        .iter()
        .filter(|r| r.support_status == "unsupported_no_paths")
        .count();
    let brave_entries = rows.into_iter().filter(|r| r.app == "brave").collect();
    CatalogSummary {
        total_entries,
        supported_safe_eligible,
        supported_opt_in_only,
        intentionally_excluded_sensitive,
        unsupported_no_paths,
        brave_entries,
    }
}

pub struct ClassifiedTarget {
    pub key: String,
    pub category: String,
    pub tier: CleanupSafetyTier,
    pub scope: String,
    pub app_owner: Option<String>,
    pub mixed_content: bool,
    pub locked_or_active: bool,
    pub blocked: bool,
    pub blocked_reason: Option<String>,
    pub reason: String,
}

/// Unified classification & eligibility evaluation shared across GUI, CLI, and MCP
/// (cached variant avoiding repeated directory enumeration).
pub fn classify_target_with_policy_cached(
    path: &Path,
    catalog_key_hint: Option<&str>,
    ctx: &CleanupPolicyContext,
    ldb_cache: &mut LevelDbDirCache,
) -> Option<ClassifiedTarget> {
    if is_protected_user_store_cached(path, ldb_cache) {
        return None;
    }
    if path_conflicts_with_exclusions(path, &ctx.excluded_paths) {
        return None;
    }

    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let app_owner = detect_verified_app_owner(path);
    let verified_scope = catalog_key_hint.is_some() || app_owner.is_some();
    let scope = if catalog_key_hint.is_some() {
        "catalog_rule".to_string()
    } else if app_owner.is_some() {
        "verified_app_cache".to_string()
    } else {
        "custom_root_unverified".to_string()
    };

    if path.is_dir() {
        // 1. Diagnostic crash folders — NEVER Safe / NEVER auto-selected
        if matches!(
            name.as_str(),
            "crashpad"
                | "minidumps"
                | "crash dumps"
                | "crash reports"
                | "crashes"
                | "crashdumps"
                | "reportarchive"
                | "reportqueue"
        ) {
            return Some(ClassifiedTarget {
                key: catalog_key_hint
                    .unwrap_or("system.crash_reports")
                    .to_string(),
                category: "crash_reports".into(),
                tier: CleanupSafetyTier::Moderate,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: false,
                blocked: false,
                blocked_reason: None,
                reason: "Crash report / Crashpad directory; unselected by default so diagnostic data is preserved unless explicitly chosen.".into(),
            });
        }

        // 2. Recognized shader / GPU / code cache directories
        let is_shader_dir = matches!(
            name.as_str(),
            "gpucache"
                | "shadercache"
                | "grshadercache"
                | "dawngraphitecache"
                | "dawnwebgpucache"
                | "graphitedawncache"
                | "gpupersistentcache"
                | "code cache"
                | "shader-cache"
                | "d3dscache"
                | "glcache"
                | "dxcache"
        );
        let is_general_cache_dir = matches!(
            name.as_str(),
            "cache"
                | "cache_data"
                | "cache2"
                | "cacheddata"
                | "mediacache"
                | "media cache"
                | "webcache"
                | "web cache"
                | "startupcache"
                | "component_crx_cache"
                | "extensions_crx_cache"
                | "_cacache"
                | "npm-cache"
        );

        if is_shader_dir || is_general_cache_dir {
            let (key, category) = if is_shader_dir {
                (
                    catalog_key_hint
                        .unwrap_or("system.shader_cache")
                        .to_string(),
                    "shader_cache".to_string(),
                )
            } else if matches!(name.as_str(), "_cacache" | "npm-cache") {
                (
                    catalog_key_hint.unwrap_or("dev.dev_cache").to_string(),
                    "dev_cache".to_string(),
                )
            } else {
                (
                    catalog_key_hint.unwrap_or("app.cache").to_string(),
                    "cache".to_string(),
                )
            };

            // Positive cache-specific purity check: any unknown/non-cache file, unrecognized subdir,
            // symlink, protected store, or excluded path -> downgrade & block!
            let family = CacheFamily::from_dir_path(path);
            if let Err(purity_err) =
                inspect_directory_purity_cached(path, family, &ctx.excluded_paths, 0, ldb_cache)
            {
                return Some(ClassifiedTarget {
                    key,
                    category,
                    tier: CleanupSafetyTier::Sensitive,
                    scope,
                    app_owner,
                    mixed_content: true,
                    locked_or_active: false,
                    blocked: true,
                    blocked_reason: Some(purity_err.clone()),
                    reason: purity_err,
                });
            }

            // Verified app-owned pure cache -> Safe; unverified user-created folder with cache name -> Moderate & unselected!
            if verified_scope {
                return Some(ClassifiedTarget {
                    key,
                    category,
                    tier: CleanupSafetyTier::Safe,
                    scope,
                    app_owner: app_owner.or_else(|| Some("Verified Catalog App".into())),
                    mixed_content: false,
                    locked_or_active: false,
                    blocked: false,
                    blocked_reason: None,
                    reason: "Pure regenerable cache inside verified application-owned cache path."
                        .into(),
                });
            } else {
                return Some(ClassifiedTarget {
                    key,
                    category,
                    tier: CleanupSafetyTier::Moderate,
                    scope,
                    app_owner: None,
                    mixed_content: false,
                    locked_or_active: false,
                    blocked: false,
                    blocked_reason: None,
                    reason: "Folder name matches a cache pattern, but parent path is outside a verified application cache root; unselected by default.".into(),
                });
            }
        }
    } else if path.is_file() {
        let locked = is_file_locked(path);

        // 1. Windows Explorer thumbnail caches
        if name.starts_with("thumbcache_") && name.ends_with(".db") {
            let tier = if verified_scope && !locked {
                CleanupSafetyTier::Safe
            } else {
                CleanupSafetyTier::Moderate
            };
            return Some(ClassifiedTarget {
                key: catalog_key_hint
                    .unwrap_or("windows.thumbnails")
                    .to_string(),
                category: "thumbnails".into(),
                tier,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: locked,
                blocked: locked,
                blocked_reason: if locked {
                    Some("Thumbnail database is currently locked by Explorer.".into())
                } else {
                    None
                },
                reason: if verified_scope {
                    "Regenerable Windows Explorer thumbnail cache."
                } else {
                    "Thumbnail cache file outside verified Explorer directory; unselected by default."
                }
                .into(),
            });
        }

        // 2. Backups (*.bak) — NEVER Safe / NEVER auto-selected
        if name.ends_with(".bak") {
            return Some(ClassifiedTarget {
                key: catalog_key_hint.unwrap_or("user.backups").to_string(),
                category: "backups".into(),
                tier: CleanupSafetyTier::Sensitive,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: locked,
                blocked: locked,
                blocked_reason: if locked {
                    Some("File is locked or active.".into())
                } else {
                    None
                },
                reason: "Backup (.bak) file; never auto-selected because extension alone cannot establish disposability.".into(),
            });
        }

        // 3. Diagnostic crash dumps (*.dmp) — NEVER Safe / NEVER auto-selected
        if name.ends_with(".dmp") {
            return Some(ClassifiedTarget {
                key: catalog_key_hint
                    .unwrap_or("system.crash_reports")
                    .to_string(),
                category: "crash_reports".into(),
                tier: CleanupSafetyTier::Moderate,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: locked,
                blocked: locked,
                blocked_reason: if locked {
                    Some("Dump file is currently locked.".into())
                } else {
                    None
                },
                reason:
                    "Diagnostic dump (.dmp) file; unselected by default to preserve crash evidence."
                        .into(),
            });
        }

        // 4. Temporary files (*.tmp) — NEVER auto-selected (active, recent, or user-directory .tmp files are ambiguous!)
        if name.ends_with(".tmp") {
            return Some(ClassifiedTarget {
                key: catalog_key_hint.unwrap_or("system.tmp").to_string(),
                category: "temp".into(),
                tier: CleanupSafetyTier::Moderate,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: locked,
                blocked: locked,
                blocked_reason: if locked {
                    Some("Temporary file is currently locked or in use.".into())
                } else {
                    None
                },
                reason: "Temporary (.tmp) file; unselected by default because active, recent, or project-local temp files may still be in use.".into(),
            });
        }

        // 5. Log files (*.log) — opt-in Moderate only
        if name.ends_with(".log") {
            return Some(ClassifiedTarget {
                key: catalog_key_hint.unwrap_or("system.logs").to_string(),
                category: "logs".into(),
                tier: CleanupSafetyTier::Moderate,
                scope,
                app_owner,
                mixed_content: false,
                locked_or_active: locked,
                blocked: locked,
                blocked_reason: if locked {
                    Some("Log file is currently locked by a running process.".into())
                } else {
                    None
                },
                reason: "Log (.log) file; opt-in only and never auto-selected under safe defaults."
                    .into(),
            });
        }
    }

    None
}

/// Unified classification & eligibility evaluation shared across GUI, CLI, and MCP.
pub fn classify_target_with_policy(
    path: &Path,
    catalog_key_hint: Option<&str>,
    ctx: &CleanupPolicyContext,
) -> Option<ClassifiedTarget> {
    let mut ldb_cache = LevelDbDirCache::new();
    classify_target_with_policy_cached(path, catalog_key_hint, ctx, &mut ldb_cache)
}

/// Legacy single-argument wrapper retained for internal callers; delegates directly to unified policy.
pub fn classify_target(path: &Path) -> Option<(String, CleanupSafetyTier)> {
    let ctx = CleanupPolicyContext::default();
    classify_target_with_policy(path, None, &ctx).map(|c| (c.key, c.tier))
}

pub fn fingerprint_tree_cached(
    p: &Path,
    ldb_cache: &mut LevelDbDirCache,
) -> Option<(String, u64, u64)> {
    let mut h = Sha256::new();
    let mut count = 0u64;
    let mut bytes = 0u64;
    walk_fingerprint(p, &mut h, &mut count, &mut bytes, 0, ldb_cache)?;
    Some((hex::encode(h.finalize()), count, bytes))
}

pub fn fingerprint_tree(p: &Path) -> Option<(String, u64, u64)> {
    let mut ldb_cache = LevelDbDirCache::new();
    fingerprint_tree_cached(p, &mut ldb_cache)
}

fn walk_fingerprint(
    p: &Path,
    h: &mut Sha256,
    count: &mut u64,
    bytes: &mut u64,
    depth: usize,
    ldb_cache: &mut LevelDbDirCache,
) -> Option<()> {
    if depth > 20 || *count > 200_000 {
        return None;
    }
    let m = fs::symlink_metadata(p).ok()?;
    if !is_regular_path(&m) {
        return None;
    }
    if m.is_file() {
        if is_protected_user_store_cached(p, ldb_cache) {
            return None;
        }
        *count += 1;
        *bytes += m.len();
        h.update(p.to_string_lossy().as_bytes());
        h.update(m.len().to_le_bytes());
        h.update(crate::scan_core::file_mtime_ns(&m).to_le_bytes());
        Some(())
    } else if m.is_dir() {
        let mut children: Vec<PathBuf> = Vec::new();
        for res in fs::read_dir(p).ok()? {
            let ent = res.ok()?;
            children.push(ent.path());
        }
        children.sort();
        for child in children {
            walk_fingerprint(&child, h, count, bytes, depth + 1, ldb_cache)?;
        }
        Some(())
    } else {
        None
    }
}

/// Check if the app owning a cleanup key/owner is currently running.
pub fn is_app_busy(key: &str, app_owner: Option<&str>, running_exes: &HashSet<String>) -> bool {
    if running_exes.is_empty() {
        return false;
    }
    let app = key.split_once('.').map(|(a, _)| a).unwrap_or("");
    let owner_low = app_owner.unwrap_or("").to_ascii_lowercase();
    let match_exe = |exe: &str| running_exes.contains(exe);
    if app == "brave" || owner_low.contains("brave") {
        return match_exe("brave.exe");
    }
    if app == "google_chrome" || app == "chromium" || owner_low.contains("chrome") {
        return match_exe("chrome.exe");
    }
    if app == "edge" || app == "microsoft_edge" || owner_low.contains("edge") {
        return match_exe("msedge.exe");
    }
    if app == "firefox" || owner_low.contains("firefox") {
        return match_exe("firefox.exe");
    }
    if app == "vscode" {
        return match_exe("code.exe") || match_exe("cursor.exe");
    }
    if app == "discord" {
        return match_exe("discord.exe");
    }
    false
}

/// Preview cleanable items inside an explicit directory root under the unified policy context.
pub fn preview_in_root_with_policy(
    root: &Path,
    ctx: &CleanupPolicyContext,
) -> CleanupPreviewResult {
    let summary = catalog_summary();
    let applied_categories = ctx
        .explicit_category_filter
        .clone()
        .unwrap_or_else(|| ctx.selected_categories.clone());

    if !root.exists() {
        return CleanupPreviewResult {
            root: Some(root.to_string_lossy().into_owned()),
            scope_state: "absent".into(),
            status_reason: format!("Requested cleanup root does not exist: {}", root.display()),
            applied_categories,
            excluded_paths_count: ctx.excluded_paths.len(),
            excluded_skipped_count: 0,
            recoverable_by_default: ctx.recoverable_by_default,
            total_bytes: 0,
            safe_preselected_bytes: 0,
            items: vec![],
            catalog_summary: summary,
        };
    }

    if !root.is_dir() || fs::read_dir(root).is_err() {
        return CleanupPreviewResult {
            root: Some(root.to_string_lossy().into_owned()),
            scope_state: "unreadable".into(),
            status_reason: format!(
                "Requested cleanup root is not a readable directory: {}",
                root.display()
            ),
            applied_categories,
            excluded_paths_count: ctx.excluded_paths.len(),
            excluded_skipped_count: 0,
            recoverable_by_default: ctx.recoverable_by_default,
            total_bytes: 0,
            safe_preselected_bytes: 0,
            items: vec![],
            catalog_summary: summary,
        };
    }

    let mut ldb_cache = LevelDbDirCache::new();
    if is_protected_user_store_cached(root, &mut ldb_cache) {
        return CleanupPreviewResult {
            root: Some(root.to_string_lossy().into_owned()),
            scope_state: "protected".into(),
            status_reason: format!(
                "Requested cleanup root is a protected persistent browser/database store and is excluded from cleanup: {}",
                root.display()
            ),
            applied_categories,
            excluded_paths_count: ctx.excluded_paths.len(),
            excluded_skipped_count: 0,
            recoverable_by_default: ctx.recoverable_by_default,
            total_bytes: 0,
            safe_preselected_bytes: 0,
            items: vec![],
            catalog_summary: summary,
        };
    }

    let mut out = Vec::new();
    let mut excluded_skipped = 0u64;
    let mut unreadable_dirs = 0u64;
    collect_preview_with_policy(
        root,
        0,
        ctx,
        &mut out,
        &mut excluded_skipped,
        &mut unreadable_dirs,
        &mut ldb_cache,
    );
    out.sort_by_key(|c| (!c.preselected, c.blocked, std::cmp::Reverse(c.bytes)));

    let total_bytes: u64 = out.iter().map(|c| c.bytes).sum();
    let safe_preselected_bytes: u64 = out
        .iter()
        .filter(|c| c.preselected && !c.blocked)
        .map(|c| c.bytes)
        .sum();
    let any_busy = out.iter().any(|c| c.locked_or_active);

    let (scope_state, status_reason) = if unreadable_dirs > 0 {
        (
            "partial".into(),
            format!("Preview completed with {unreadable_dirs} unreadable subdirectories skipped."),
        )
    } else if any_busy && !out.is_empty() && out.iter().all(|c| c.locked_or_active) {
        (
            "busy".into(),
            "All discovered candidates are currently locked or owned by a running application."
                .into(),
        )
    } else {
        (
            "ok".into(),
            format!(
                "Previewed {} candidate(s) under {} ({} auto-selected under safe policy).",
                out.len(),
                root.display(),
                out.iter().filter(|c| c.preselected).count()
            ),
        )
    };

    CleanupPreviewResult {
        root: Some(root.to_string_lossy().into_owned()),
        scope_state,
        status_reason,
        applied_categories,
        excluded_paths_count: ctx.excluded_paths.len(),
        excluded_skipped_count: excluded_skipped,
        recoverable_by_default: ctx.recoverable_by_default,
        total_bytes,
        safe_preselected_bytes,
        items: out,
        catalog_summary: summary,
    }
}

/// Preview without an explicit `--root`:
/// - Under `RUSTYSCAN_TEST_MODE=1`: returns explicit `isolated_test_mode` (never silently touching host paths or an empty `CleanupFixtures`).
/// - On Windows live hosts: scans the shared 289-entry catalog + built-in OS cache locations under the unified policy.
/// - On non-Windows hosts: returns explicit `unsupported` with the 289-entry catalog summary.
pub fn preview_default_scope_with_policy(ctx: &CleanupPolicyContext) -> CleanupPreviewResult {
    preview_default_scope_with_policy_ex(ctx, false, None)
}

pub fn preview_default_scope_with_policy_ex(
    ctx: &CleanupPolicyContext,
    isolated: bool,
    audit: Option<&crate::data_root::IsolationAuditCounters>,
) -> CleanupPreviewResult {
    let summary = catalog_summary();
    let applied_categories = ctx
        .explicit_category_filter
        .clone()
        .unwrap_or_else(|| ctx.selected_categories.clone());

    if isolated || crate::data_root::is_env_test_mode() {
        if let Some(a) = audit {
            a.record_isolated_guard();
        }
        return CleanupPreviewResult {
            root: None,
            scope_state: "isolated_test_mode".into(),
            status_reason: "Live host cleanup discovery is disabled in isolated mode; pass an explicit disposable --root to preview fixture cleanup.".into(),
            applied_categories,
            excluded_paths_count: ctx.excluded_paths.len(),
            excluded_skipped_count: 0,
            recoverable_by_default: ctx.recoverable_by_default,
            total_bytes: 0,
            safe_preselected_bytes: 0,
            items: vec![],
            catalog_summary: summary,
        };
    }

    if let Some(a) = audit {
        a.record_host_cleanup_probe();
    }

    #[cfg(windows)]
    {
        preview_windows_host_catalog(ctx)
    }
    #[cfg(not(windows))]
    {
        CleanupPreviewResult {
            root: None,
            scope_state: "unsupported".into(),
            status_reason: "Host cleanup catalog targets Windows environment roots (%LOCALAPPDATA%, %APPDATA%, %TEMP%); pass --root <dir> for cross-platform fixture previews.".into(),
            applied_categories,
            excluded_paths_count: ctx.excluded_paths.len(),
            excluded_skipped_count: 0,
            recoverable_by_default: ctx.recoverable_by_default,
            total_bytes: 0,
            safe_preselected_bytes: 0,
            items: vec![],
            catalog_summary: summary,
        }
    }
}

#[cfg(windows)]
fn expand_windows_rule(rule: &str) -> Vec<PathBuf> {
    let mut seg = rule.split('/');
    let root = match seg.next().unwrap_or("").to_ascii_lowercase().as_str() {
        "%localappdata%" => std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        "%appdata%" => std::env::var_os("APPDATA").map(PathBuf::from),
        "%temp%" | "%tmp%" => std::env::var_os("TEMP").map(PathBuf::from),
        "%userprofile%" => std::env::var_os("USERPROFILE").map(PathBuf::from),
        "%programdata%" => std::env::var_os("ProgramData").map(PathBuf::from),
        "%windir%" | "%systemroot%" => std::env::var_os("SystemRoot").map(PathBuf::from),
        _ => None,
    };
    let Some(root) = root else {
        return vec![];
    };
    let mut out = vec![root];
    for token in seg {
        if token.is_empty() || token == ".." || token == "." || token.contains(['\\', ':']) {
            return vec![];
        }
        let mut next = Vec::new();
        for parent in out {
            if token.contains('*') || token.contains('?') {
                let low_pat = token.to_ascii_lowercase();
                if let Ok(rd) = fs::read_dir(&parent) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                        if wild_match(&low_pat, &fname)
                            && fs::symlink_metadata(&p).is_ok_and(|m| is_regular_path(&m))
                        {
                            next.push(p);
                        }
                    }
                }
            } else {
                let p = parent.join(token);
                if fs::symlink_metadata(&p).is_ok_and(|m| is_regular_path(&m)) {
                    next.push(p);
                }
            }
        }
        out = next;
    }
    out
}

#[cfg(windows)]
fn active_windows_exes() -> HashSet<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut set = HashSet::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return set;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of_val(&e) as u32;
        let mut r = Process32FirstW(h, &mut e);
        while r != 0 {
            let name = String::from_utf16_lossy(&e.szExeFile)
                .trim_end_matches('\0')
                .to_ascii_lowercase();
            if !name.is_empty() {
                set.insert(name);
            }
            r = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
    }
    set
}

#[cfg(windows)]
pub fn preview_windows_host_catalog(base_ctx: &CleanupPolicyContext) -> CleanupPreviewResult {
    let mut ctx = base_ctx.clone();
    if ctx.running_exes.is_empty() {
        ctx.running_exes = active_windows_exes();
    }
    let summary = catalog_summary();
    let applied_categories = ctx
        .explicit_category_filter
        .clone()
        .unwrap_or_else(|| ctx.selected_categories.clone());

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut ldb_cache = LevelDbDirCache::new();
    let mut items = Vec::new();
    let mut excluded_skipped = 0u64;

    let builtin_rules: Vec<(&str, &str, Vec<&str>)> = vec![
        (
            "windows.thumbnails",
            "Windows Explorer Thumbnails",
            vec!["%LocalAppData%/Microsoft/Windows/Explorer/thumbcache_*.db"],
        ),
        (
            "windows.shader_cache",
            "DirectX & GPU Shader Cache",
            vec![
                "%LocalAppData%/D3DSCache",
                "%LocalAppData%/NVIDIA/GLCache",
                "%LocalAppData%/NVIDIA/DXCache",
                "%LocalAppData%/AMD/DxCache",
            ],
        ),
        (
            "dev.dev_cache",
            "Developer Package Caches (pip / npm)",
            vec![
                "%LocalAppData%/pip/cache",
                "%LocalAppData%/npm-cache/_cacache",
            ],
        ),
        (
            "windows.wer",
            "Windows Error Reporting",
            vec![
                "%LocalAppData%/Microsoft/Windows/WER/ReportArchive",
                "%LocalAppData%/Microsoft/Windows/WER/ReportQueue",
                "%LocalAppData%/CrashDumps",
            ],
        ),
        (
            "system.tmp",
            "Windows User Temp",
            vec!["%TEMP%/*.tmp", "%TEMP%/*.log", "%TEMP%/*.dmp"],
        ),
    ];

    for (key, display_name, patterns) in builtin_rules {
        for pat in patterns {
            for p in expand_windows_rule(pat) {
                if !seen.insert(p.clone()) {
                    continue;
                }
                if path_conflicts_with_exclusions(&p, &ctx.excluded_paths) {
                    excluded_skipped += 1;
                    continue;
                }
                if let Some(cand) =
                    build_candidate(&p, Some(key), Some(display_name), &ctx, &mut ldb_cache)
                {
                    items.push(cand);
                }
            }
        }
    }

    let rules = catalog_json();
    if let Some(obj) = rules.as_object() {
        for (key, rule) in obj {
            if !permitted_category(key) {
                continue;
            }
            let display_name = rule["name"].as_str().unwrap_or(key);
            let rule_exes: Vec<String> = rule["exe"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let rule_busy = rule_exes.iter().any(|e| ctx.running_exes.contains(e));
            for pat in rule["paths"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                for p in expand_windows_rule(pat) {
                    if !seen.insert(p.clone()) {
                        continue;
                    }
                    if path_conflicts_with_exclusions(&p, &ctx.excluded_paths) {
                        excluded_skipped += 1;
                        continue;
                    }
                    if let Some(mut cand) =
                        build_candidate(&p, Some(key), Some(display_name), &ctx, &mut ldb_cache)
                    {
                        if rule_busy {
                            cand.locked_or_active = true;
                            cand.blocked = true;
                            cand.preselected = false;
                            cand.blocked_reason = Some(format!(
                                "Owning application for '{key}' is currently running."
                            ));
                        }
                        items.push(cand);
                    }
                }
            }
        }
    }

    items.sort_by_key(|c| (!c.preselected, c.blocked, std::cmp::Reverse(c.bytes)));
    let total_bytes: u64 = items.iter().map(|c| c.bytes).sum();
    let safe_preselected_bytes: u64 = items
        .iter()
        .filter(|c| c.preselected && !c.blocked)
        .map(|c| c.bytes)
        .sum();
    let busy_count = items.iter().filter(|c| c.locked_or_active).count();
    let (scope_state, status_reason) = if !items.is_empty() && busy_count == items.len() {
        (
            "busy".into(),
            "All discovered host cleanup items belong to currently running applications.".into(),
        )
    } else if busy_count > 0 {
        (
            "partial".into(),
            format!(
                "Discovered {} host catalog candidate(s) ({} blocked because owning app is running).",
                items.len(),
                busy_count
            ),
        )
    } else {
        (
            "ok".into(),
            format!(
                "Discovered {} host catalog candidate(s) under unified safety policy.",
                items.len()
            ),
        )
    };

    CleanupPreviewResult {
        root: Some("windows_host_catalog".into()),
        scope_state,
        status_reason,
        applied_categories,
        excluded_paths_count: ctx.excluded_paths.len(),
        excluded_skipped_count: excluded_skipped,
        recoverable_by_default: ctx.recoverable_by_default,
        total_bytes,
        safe_preselected_bytes,
        items,
        catalog_summary: summary,
    }
}

fn build_candidate(
    p: &Path,
    catalog_key_hint: Option<&str>,
    label_prefix: Option<&str>,
    ctx: &CleanupPolicyContext,
    ldb_cache: &mut LevelDbDirCache,
) -> Option<CleanupCandidate> {
    let classified = classify_target_with_policy_cached(p, catalog_key_hint, ctx, ldb_cache)?;

    // Explicit category filter (e.g. `--categories logs`) filters output strictly!
    if let Some(ref filter) = ctx.explicit_category_filter {
        if !filter.is_empty() && !category_matches(&classified.category, &classified.key, filter) {
            return None;
        }
    }

    let (fp, count, bytes) = fingerprint_tree_cached(p, ldb_cache)?;
    if count == 0 {
        return None;
    }

    let app_busy = is_app_busy(
        &classified.key,
        classified.app_owner.as_deref(),
        &ctx.running_exes,
    );
    let locked_or_active = classified.locked_or_active || app_busy;
    let blocked = classified.blocked || app_busy;
    let blocked_reason = if app_busy {
        Some(format!(
            "Owning application ({}) is currently running; close it manually before cleaning.",
            classified.app_owner.as_deref().unwrap_or(&classified.key)
        ))
    } else {
        classified.blocked_reason
    };

    let category_enabled = if let Some(ref filter) = ctx.explicit_category_filter {
        filter.is_empty() || category_matches(&classified.category, &classified.key, filter)
    } else {
        category_matches(
            &classified.category,
            &classified.key,
            &ctx.selected_categories,
        )
    };

    let preselected = classified.tier == CleanupSafetyTier::Safe
        && category_enabled
        && !blocked
        && !classified.mixed_content
        && !locked_or_active;

    let base_name = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let label = match label_prefix {
        Some(pref) => format!("{pref} · {base_name}"),
        None => base_name,
    };

    Some(CleanupCandidate {
        id: format!("cln-{}", &fp[..12]),
        key: classified.key,
        category: classified.category,
        label,
        path: p.to_string_lossy().into_owned(),
        bytes,
        file_count: count,
        state_fingerprint: fp,
        blocked,
        blocked_reason,
        preselected,
        category_enabled,
        excluded: false,
        mixed_content: classified.mixed_content,
        locked_or_active,
        scope: classified.scope,
        app_owner: classified.app_owner,
        reason: classified.reason,
        tier: classified.tier,
    })
}

fn collect_preview_with_policy(
    dir: &Path,
    depth: usize,
    ctx: &CleanupPolicyContext,
    out: &mut Vec<CleanupCandidate>,
    excluded_skipped: &mut u64,
    unreadable_dirs: &mut u64,
    ldb_cache: &mut LevelDbDirCache,
) {
    if depth > 6 {
        return;
    }
    if is_protected_user_store_cached(dir, ldb_cache) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        *unreadable_dirs += 1;
        return;
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for res in entries {
        match res {
            Ok(ent) => paths.push(ent.path()),
            Err(_) => {
                // Incomplete directory read: mark unreadable and abort scanning this dir conservatively.
                *unreadable_dirs += 1;
                return;
            }
        }
    }
    paths.sort();

    // Check once per directory whether `dir` itself is a LevelDB store so per-file checks are O(1)
    if has_leveldb_markers_cached(dir, ldb_cache) {
        return;
    }

    for p in paths {
        if path_conflicts_with_exclusions(&p, &ctx.excluded_paths) {
            // If `p` is an exact match or inside an excluded folder, skip completely.
            // If `p` is an ANCESTOR of an excluded path, we MUST NOT classify `p` itself as a
            // removable candidate, though we still descend to inspect non-excluded siblings!
            let p_parts = normalized_path_components(&p);
            let is_strict_ancestor_of_exclusion = ctx.excluded_paths.iter().any(|ex| {
                let ex_parts = normalized_path_components(ex);
                ex_parts.len() > p_parts.len() && ex_parts[..p_parts.len()] == p_parts[..]
            });
            *excluded_skipped += 1;
            if is_strict_ancestor_of_exclusion
                && p.is_dir()
                && fs::symlink_metadata(&p).is_ok_and(|m| is_regular_path(&m))
            {
                collect_preview_with_policy(
                    &p,
                    depth + 1,
                    ctx,
                    out,
                    excluded_skipped,
                    unreadable_dirs,
                    ldb_cache,
                );
            }
            continue;
        }

        if is_protected_user_store_cached(&p, ldb_cache) {
            continue;
        }

        if let Some(cand) = build_candidate(&p, None, None, ctx, ldb_cache) {
            out.push(cand);
            continue;
        }

        // Even if filtered out by explicit category filter, don't descend into already-matched
        // target folders (like GPUCache or Crashpad) so we don't emit inner files as separate items.
        if classify_target_with_policy_cached(&p, None, ctx, ldb_cache).is_some() {
            continue;
        }

        if p.is_dir() && fs::symlink_metadata(&p).is_ok_and(|m| is_regular_path(&m)) {
            collect_preview_with_policy(
                &p,
                depth + 1,
                ctx,
                out,
                excluded_skipped,
                unreadable_dirs,
                ldb_cache,
            );
        }
    }
}

/// Convenience wrapper for callers that only have a root path (uses default safe policy).
pub fn preview_in_root(root: &Path) -> io::Result<Vec<CleanupCandidate>> {
    let res = preview_in_root_with_policy(root, &CleanupPolicyContext::default());
    Ok(res.items)
}

/// Apply cleanup on selected candidates with full revalidation at execution time:
/// re-checks exclusions (including ancestor guard), mixed-content purity, lock/busy state,
/// category eligibility, and exact SHA-256 fingerprint (path + size + mtime) before moving.
/// Uses reversible staging under `<data_dir>/CleanupUndo/<undo_id>/` by default.
/// Shared execution-time revalidation invoked by CLI, MCP, and desktop GUI `cleaner::apply`:
/// re-checks protected stores (order-independent LevelDB / SQLite / extension state), exclusions,
/// running owning apps, positive cache-specific directory purity, and exact tree fingerprint/bytes.
pub fn revalidate_candidate_for_apply_cached(
    c: &CleanupCandidate,
    ctx: &CleanupPolicyContext,
    ldb_cache: &mut LevelDbDirCache,
) -> Result<(), String> {
    let p = Path::new(&c.path);
    if is_protected_user_store_cached(p, ldb_cache) {
        return Err(
            "protected persistent browser/database store (LevelDB/SQLite/extension/sync state) cannot be cleaned"
                .into(),
        );
    }
    if c.blocked || c.mixed_content {
        return Err(format!(
            "blocked ({})",
            c.blocked_reason
                .as_deref()
                .unwrap_or("mixed-content or blocked")
        ));
    }
    if path_conflicts_with_exclusions(p, &ctx.excluded_paths) {
        return Err("skipped because path matches or is an ancestor of an excluded path".into());
    }
    if is_app_busy(&c.key, c.app_owner.as_deref(), &ctx.running_exes) {
        return Err("owning application is running".into());
    }
    let recheck = classify_target_with_policy_cached(
        p,
        if c.scope == "catalog_rule" {
            Some(c.key.as_str())
        } else {
            None
        },
        ctx,
        ldb_cache,
    );
    let Some(rc) = recheck else {
        return Err("no longer eligible under policy".into());
    };
    if rc.blocked || rc.mixed_content || rc.locked_or_active {
        return Err(format!("failed execution revalidation ({})", rc.reason));
    }
    if p.is_dir() && rc.category != "crash_reports" {
        let family = CacheFamily::from_dir_path(p);
        inspect_directory_purity_cached(p, family, &ctx.excluded_paths, 0, ldb_cache)
            .map_err(|e| format!("failed positive cache purity recheck ({e})"))?;
    }
    let Some((fp, _, current_bytes)) = fingerprint_tree_cached(p, ldb_cache) else {
        return Err("unreadable or missing at execution".into());
    };
    if fp != c.state_fingerprint || current_bytes != c.bytes {
        return Err("file contents or size changed since preview".into());
    }
    Ok(())
}

pub fn revalidate_candidate_for_apply(
    c: &CleanupCandidate,
    ctx: &CleanupPolicyContext,
) -> Result<(), String> {
    let mut ldb_cache = LevelDbDirCache::new();
    revalidate_candidate_for_apply_cached(c, ctx, &mut ldb_cache)
}

pub fn apply_candidates_with_policy(
    data_dir: &Path,
    candidates: &[CleanupCandidate],
    permanent: bool,
    ctx: &CleanupPolicyContext,
) -> io::Result<CleanupApplyReport> {
    let undo_id = if permanent {
        None
    } else {
        Some(format!("undo-{}", now_unix_secs()))
    };
    let mut undo_entries = Vec::new();
    let mut removed = 0u64;
    let mut freed = 0u64;
    let mut skipped = 0u64;
    let mut skipped_reasons = Vec::new();

    let mut ldb_cache = LevelDbDirCache::new();
    for (idx, c) in candidates.iter().enumerate() {
        let p = Path::new(&c.path);
        if let Err(reason) = revalidate_candidate_for_apply_cached(c, ctx, &mut ldb_cache) {
            skipped += 1;
            skipped_reasons.push(format!("{}: {reason}", c.label));
            continue;
        }

        if permanent {
            let ok = if p.is_dir() {
                fs::remove_dir_all(p).is_ok()
            } else {
                fs::remove_file(p).is_ok()
            };
            if ok {
                removed += 1;
                freed += c.bytes;
            } else {
                skipped += 1;
                skipped_reasons.push(format!("{}: OS refused permanent removal", c.label));
            }
        } else if let Some(ref uid) = undo_id {
            let stage_dir = data_dir.join("CleanupUndo").join(uid);
            fs::create_dir_all(&stage_dir)?;
            let safe_leaf = c
                .label
                .chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
                        ch
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            let staged = stage_dir.join(format!("{idx}_{safe_leaf}"));
            let moved = move_path(p, &staged);
            if moved.is_ok() {
                removed += 1;
                freed += c.bytes;
                undo_entries.push(CleanupUndoEntry {
                    original_path: c.path.clone(),
                    staged_path: staged.to_string_lossy().into_owned(),
                    bytes: c.bytes,
                    restored: false,
                });
            } else {
                skipped += 1;
                skipped_reasons.push(format!("{}: locked or unable to move to staging", c.label));
            }
        }
    }

    let final_undo_id = if !undo_entries.is_empty() {
        if let Some(uid) = undo_id {
            let mut records: Vec<CleanupUndoRecord> =
                read_typed_in(data_dir, "cleanup_undo.json").unwrap_or_default();
            records.push(CleanupUndoRecord {
                undo_id: uid.clone(),
                created_at: now_iso_utc(),
                items: undo_entries,
            });
            write_typed_in(data_dir, "cleanup_undo.json", &records)?;
            Some(uid)
        } else {
            None
        }
    } else {
        None
    };

    Ok(CleanupApplyReport {
        removed_count: removed,
        freed_bytes: freed,
        skipped_count: skipped,
        skipped_reasons,
        permanent,
        undo_id: final_undo_id,
        summary: format!(
            "{} {removed} items ({freed} bytes). Skipped {skipped}.",
            if permanent {
                "Permanently removed"
            } else {
                "Moved to reversible staging"
            }
        ),
    })
}

pub fn apply_candidates(
    data_dir: &Path,
    candidates: &[CleanupCandidate],
    permanent: bool,
) -> io::Result<CleanupApplyReport> {
    let settings = crate::settings_core::load_settings_in(data_dir);
    let ctx = CleanupPolicyContext::from_settings(&settings, None, &[]);
    apply_candidates_with_policy(data_dir, candidates, permanent, &ctx)
}

/// Restore a staged cleanup batch by `undo_id`.
pub fn undo_cleanup(data_dir: &Path, undo_id: &str) -> io::Result<u64> {
    let mut records: Vec<CleanupUndoRecord> =
        read_typed_in(data_dir, "cleanup_undo.json").unwrap_or_default();
    let rec = records
        .iter_mut()
        .find(|r| r.undo_id == undo_id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Undo record not found"))?;
    let mut restored = 0u64;
    for item in &mut rec.items {
        if item.restored {
            continue;
        }
        let src = Path::new(&item.staged_path);
        let dst = Path::new(&item.original_path);
        if dst.exists() {
            continue;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if move_path(src, dst).is_ok() {
            item.restored = true;
            restored += 1;
        }
    }
    write_typed_in(data_dir, "cleanup_undo.json", &records)?;
    Ok(restored)
}

fn move_path(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_recursive(src, dst)?;
    if src.is_dir() {
        fs::remove_dir_all(src)
    } else {
        fs::remove_file(src)
    }
}

fn copy_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let e = entry?;
            copy_recursive(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(())
    } else {
        fs::copy(src, dst)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn mk_tmp(tag: &str) -> PathBuf {
        let p = env::temp_dir().join(format!(
            "rustyscan_cleanup_v331_{tag}_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn p0_user_fixtures_are_never_auto_selected_and_mixed_gpucache_is_blocked() {
        let root = mk_tmp("mixed_safety");
        let target = root.join("user_workspace");
        fs::create_dir_all(target.join("Crashpad")).unwrap();
        fs::create_dir_all(target.join("GPUCache")).unwrap();
        fs::create_dir_all(target.join("excluded_proj")).unwrap();
        fs::write(target.join("draft.bak"), b"important backup").unwrap();
        fs::write(target.join("active.tmp"), b"active scratch").unwrap();
        fs::write(target.join("diagnostic.dmp"), b"crash dump").unwrap();
        fs::write(target.join("Crashpad/report.dmp"), b"crashpad report").unwrap();
        fs::write(target.join("GPUCache/data_0"), b"shader").unwrap();
        fs::write(
            target.join("GPUCache/personal_notes.txt"),
            b"my private notes",
        )
        .unwrap();
        fs::write(target.join("app.log"), b"log line").unwrap();
        fs::write(target.join("excluded_proj/project.tmp"), b"keep me").unwrap();

        let ctx = CleanupPolicyContext {
            excluded_paths: vec![target.join("excluded_proj")],
            ..Default::default()
        };
        let preview = preview_in_root_with_policy(&target, &ctx);
        assert_eq!(preview.scope_state, "ok");

        // ZERO items may be auto-selected!
        let preselected: Vec<_> = preview.items.iter().filter(|c| c.preselected).collect();
        assert!(
            preselected.is_empty(),
            "No ordinary user fixture should be auto-selected, got: {preselected:?}"
        );

        // Mixed-content GPUCache MUST be flagged & blocked
        let gpu = preview
            .items
            .iter()
            .find(|c| c.label == "GPUCache")
            .expect("GPUCache should be visible with blocked explanation");
        assert!(gpu.mixed_content);
        assert!(gpu.blocked);
        assert!(!gpu.preselected);

        // Excluded project.tmp MUST NOT appear at all
        assert!(
            !preview
                .items
                .iter()
                .any(|c| c.path.contains("excluded_proj")),
            "Excluded folder contents must never appear"
        );

        // Explicit `--categories logs` returns ONLY logs (not the full 7-item tree!)
        let logs_ctx = CleanupPolicyContext {
            explicit_category_filter: Some(vec!["logs".into()]),
            excluded_paths: vec![target.join("excluded_proj")],
            ..Default::default()
        };
        let logs_preview = preview_in_root_with_policy(&target, &logs_ctx);
        assert_eq!(logs_preview.items.len(), 1);
        assert_eq!(logs_preview.items[0].category, "logs");
        assert_eq!(logs_preview.items[0].label, "app.log");
        assert!(!logs_preview.items[0].preselected);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p0_verified_app_cache_honors_category_exclusion_ancestor_guard_and_reversible_undo() {
        let root = mk_tmp("verified_app");
        let data_dir = root.join("data");
        let brave_def = root.join("BraveSoftware/Brave-Browser/User Data/Default");
        fs::create_dir_all(brave_def.join("GPUCache")).unwrap();
        fs::write(brave_def.join("GPUCache/data_0"), b"pure-shader-cache").unwrap();
        fs::create_dir_all(brave_def.join("Service Worker/CacheStorage")).unwrap();
        fs::write(
            brave_def.join("Service Worker/CacheStorage/sw.dat"),
            b"offline-pwa",
        )
        .unwrap();
        fs::write(brave_def.join("Cookies"), b"private").unwrap();

        // 1. Default policy with shader_cache enabled -> pure verified GPUCache is Safe & preselected
        let ctx = CleanupPolicyContext::default();
        let prev = preview_in_root_with_policy(&brave_def, &ctx);
        assert_eq!(prev.items.len(), 1);
        assert_eq!(prev.items[0].tier, CleanupSafetyTier::Safe);
        assert!(prev.items[0].preselected);
        assert_eq!(prev.items[0].scope, "verified_app_cache");

        // 2. Uncheck shader_cache & cache -> NOT preselected
        let unchecked_ctx = CleanupPolicyContext {
            selected_categories: vec!["thumbnails".into()],
            ..Default::default()
        };
        let prev_unchecked = preview_in_root_with_policy(&brave_def, &unchecked_ctx);
        assert!(!prev_unchecked.items[0].preselected);
        assert!(!prev_unchecked.items[0].category_enabled);

        // 3. Exclude a descendant file inside GPUCache -> NEVER remove ancestor GPUCache!
        let ancestor_ex_ctx = CleanupPolicyContext {
            excluded_paths: vec![brave_def.join("GPUCache/data_0")],
            ..Default::default()
        };
        let prev_ex = preview_in_root_with_policy(&brave_def, &ancestor_ex_ctx);
        assert!(
            prev_ex.items.is_empty(),
            "Ancestor GPUCache of an excluded item must NEVER be proposed for cleanup"
        );
        // Even if someone passes the old candidate to apply_candidates_with_policy, execution refuses it!
        let refused =
            apply_candidates_with_policy(&data_dir, &prev.items, false, &ancestor_ex_ctx).unwrap();
        assert_eq!(refused.removed_count, 0);
        assert_eq!(refused.skipped_count, 1);
        assert!(brave_def.join("GPUCache/data_0").is_file());

        // 4. Busy Brave process -> blocked & skipped at preview and apply
        let mut busy_ctx = CleanupPolicyContext::default();
        busy_ctx.running_exes.insert("brave.exe".into());
        let prev_busy = preview_in_root_with_policy(&brave_def, &busy_ctx);
        assert!(prev_busy.items[0].blocked);
        assert!(!prev_busy.items[0].preselected);

        // 5. Normal apply + undo works cleanly and preserves offline Service Worker & Cookies
        let applied = apply_candidates_with_policy(&data_dir, &prev.items, false, &ctx).unwrap();
        assert_eq!(applied.removed_count, 1);
        assert!(applied.undo_id.is_some());
        assert!(!brave_def.join("GPUCache").exists());
        assert!(brave_def
            .join("Service Worker/CacheStorage/sw.dat")
            .is_file());
        assert!(brave_def.join("Cookies").is_file());

        let restored = undo_cleanup(&data_dir, applied.undo_id.as_deref().unwrap()).unwrap();
        assert_eq!(restored, 1);
        assert!(brave_def.join("GPUCache/data_0").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p0_missing_root_and_catalog_support_matrix_are_transparent() {
        let missing = PathBuf::from("/nonexistent_rustyscan_cleanup_root_12345");
        let res = preview_in_root_with_policy(&missing, &CleanupPolicyContext::default());
        assert_eq!(res.scope_state, "absent");
        assert!(res.items.is_empty());

        let summary = catalog_summary();
        assert_eq!(summary.total_entries, 289);
        assert_eq!(summary.unsupported_no_paths, 134);
        assert_eq!(summary.brave_entries.len(), 12);
        let brave_pw = summary
            .brave_entries
            .iter()
            .find(|r| r.key == "brave.passwords")
            .unwrap();
        assert_eq!(brave_pw.support_status, "intentionally_excluded_sensitive");
        let brave_vac = summary
            .brave_entries
            .iter()
            .find(|r| r.key == "brave.vacuum")
            .unwrap();
        assert_eq!(brave_vac.support_status, "unsupported_no_paths");
    }
}
