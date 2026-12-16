//! Cross-platform signature matching, rule-snapshot content digesting, versioned
//! clean-file cache (v2), and parallel file/archive scanning engine.
//!
//! Fixes the v3.1.0 cache bug where `db_fingerprint` used signature counts alone
//! (`v3-{db.len()}-{extra.len()}`), causing false-clean cache hits when swapping
//! equal-sized imported signature lists.

use crate::{
    data_root::{
        acquire_file_lock, is_regular_path, now_unix_secs, read_bounded, read_json_in,
        write_bytes_atomic_in, write_json_in,
    },
    heuristics::{analyze_sample, PatternEngine},
    version::{APP_VERSION, SCAN_ENGINE_VERSION},
};
use md5::Md5;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, BufRead, Read, Seek},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Instant, UNIX_EPOCH},
};

pub const MB: u64 = 1 << 20;
pub const CACHE_FILE: &str = "clean_cache.json";
pub const FINGERPRINTS_FILE: &str = "fingerprints.json";
pub const CACHE_SCHEMA_VERSION: u32 = 2;
const MAX_CACHE_ENTRIES: usize = 150_000;
const HEURISTIC_MATCH_THRESHOLD: u32 = 70;
const HEURISTIC_REVIEW_THRESHOLD: u32 = 35;

static CACHE_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn cache_io_lock() -> &'static Mutex<()> {
    CACHE_IO_LOCK.get_or_init(|| Mutex::new(()))
}

/// Verdict-affecting and runtime scanner settings hashed into the active rule-snapshot digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSnapshotSettings {
    pub archives_enabled: bool,
    pub heuristics_enabled: bool,
    pub full_mode: bool,
    pub max_file_bytes: u64,
    pub heuristic_match_threshold: u32,
    pub heuristic_review_threshold: u32,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_max_archive_entries")]
    pub max_archive_entries: u32,
    #[serde(default = "default_max_archive_expanded_bytes")]
    pub max_archive_expanded_bytes: u64,
    #[serde(default = "default_true_val")]
    pub clean_cache_enabled: bool,
    #[serde(default = "default_cache_max_entries")]
    pub clean_cache_max_entries: usize,
    #[serde(default = "default_true_val")]
    pub auto_retire_obsolete_cache: bool,
    #[serde(default)]
    pub worker_threads: u32,
    #[serde(default)]
    pub exclusions: Vec<String>,
}

fn default_max_depth() -> u32 {
    24
}
fn default_max_archive_entries() -> u32 {
    256
}
fn default_max_archive_expanded_bytes() -> u64 {
    64 * MB
}
fn default_true_val() -> bool {
    true
}
fn default_cache_max_entries() -> usize {
    MAX_CACHE_ENTRIES
}

impl Default for RuleSnapshotSettings {
    fn default() -> Self {
        Self {
            archives_enabled: true,
            heuristics_enabled: true,
            full_mode: false,
            max_file_bytes: 128 * MB,
            heuristic_match_threshold: HEURISTIC_MATCH_THRESHOLD,
            heuristic_review_threshold: HEURISTIC_REVIEW_THRESHOLD,
            max_depth: 24,
            max_archive_entries: 256,
            max_archive_expanded_bytes: 64 * MB,
            clean_cache_enabled: true,
            clean_cache_max_entries: 200_000,
            auto_retire_obsolete_cache: true,
            worker_threads: 0,
            exclusions: Vec::new(),
        }
    }
}

impl RuleSnapshotSettings {
    /// Construct effective scan settings from persisted `AppSettings` with optional explicit overrides.
    pub fn from_app_settings(
        app: &crate::settings_core::AppSettings,
        archives_override: Option<bool>,
        heuristics_override: Option<bool>,
    ) -> Self {
        Self {
            archives_enabled: archives_override.unwrap_or(app.scan.archives_enabled),
            heuristics_enabled: heuristics_override.unwrap_or(app.scan.heuristics_enabled),
            full_mode: false,
            max_file_bytes: app.scan.max_file_mb.max(1) * MB,
            heuristic_match_threshold: HEURISTIC_MATCH_THRESHOLD,
            heuristic_review_threshold: HEURISTIC_REVIEW_THRESHOLD,
            max_depth: app.scan.max_depth.clamp(1, 64),
            max_archive_entries: app.scan.max_archive_entries.clamp(1, 2048),
            max_archive_expanded_bytes: app.scan.max_archive_expanded_mb.max(1) * MB,
            clean_cache_enabled: app.rules_cache.clean_cache_enabled,
            clean_cache_max_entries: (app.rules_cache.clean_cache_max_entries as usize)
                .clamp(100, 500_000),
            auto_retire_obsolete_cache: app.rules_cache.auto_retire_obsolete_cache,
            worker_threads: app.scan.worker_threads.min(32),
            exclusions: app.monitor.exclusions.clone(),
        }
    }
}

/// Immutable snapshot of effective rules + verdict settings bound to every scan run.
#[derive(Clone, Debug)]
pub struct RuleSnapshot {
    pub builtin_db: HashMap<Vec<u8>, String>,
    pub extra_db: HashMap<Vec<u8>, (Option<u64>, String)>,
    pub settings: RuleSnapshotSettings,
    pub rule_digest: String,
    pub builtin_count: usize,
    pub extra_count: usize,
}

impl RuleSnapshot {
    pub fn load_for_data_dir(data_dir: &Path, settings: RuleSnapshotSettings) -> Self {
        let builtin_db = load_builtin_db();
        let extra_raw = read_json_in(data_dir, FINGERPRINTS_FILE);
        let extra_db = extra_raw
            .as_str()
            .and_then(|s| parse_list(s).ok())
            .unwrap_or_default();
        let fps = load_scoped_false_positives(data_dir);
        let mut snap = Self::from_parts(builtin_db, extra_db, settings);
        if !fps.is_empty() {
            snap.rule_digest = compute_rule_digest_with_fps(
                &snap.builtin_db,
                &snap.extra_db,
                &snap.settings,
                &fps,
            );
        }
        snap
    }

    pub fn from_parts(
        builtin_db: HashMap<Vec<u8>, String>,
        extra_db: HashMap<Vec<u8>, (Option<u64>, String)>,
        settings: RuleSnapshotSettings,
    ) -> Self {
        let rule_digest = compute_rule_digest(&builtin_db, &extra_db, &settings);
        let builtin_count = builtin_db.len();
        let extra_count = extra_db.len();
        Self {
            builtin_db,
            extra_db,
            settings,
            rule_digest,
            builtin_count,
            extra_count,
        }
    }

    pub fn total_rules(&self) -> usize {
        self.builtin_count + self.extra_count
    }
}

/// Parse the built-in hash IOC database bundled at compile time.
pub fn load_builtin_db() -> HashMap<Vec<u8>, String> {
    let mut db = HashMap::new();
    for line in include_str!("../hash-iocs.txt").lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((h, label)) = l.split_once(';') {
            if let Ok(key) = hex::decode(h.trim()) {
                if matches!(key.len(), 16 | 20 | 32) {
                    db.insert(key, label.trim().to_string());
                }
            }
        }
    }
    db
}

/// Parse user-imported signature list (`sha256` or `hash:size|*:label` per line).
pub fn parse_list(text: &str) -> Result<HashMap<Vec<u8>, (Option<u64>, String)>, String> {
    let mut out = HashMap::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let error = || format!("Invalid or duplicate fingerprint on line {}", i + 1);
        let mut fields = l.splitn(3, ':');
        let key = hex::decode(fields.next().unwrap_or("")).map_err(|_| error())?;
        if !matches!(key.len(), 16 | 20 | 32) {
            return Err(error());
        }
        let (size, name) = match fields.next() {
            None if key.len() == 32 => (None, "SHA-256"),
            Some(n) => (
                if n == "*" {
                    None
                } else {
                    Some(n.parse::<u64>().map_err(|_| error())?)
                },
                fields.next().ok_or_else(error)?,
            ),
            _ => return Err(error()),
        };
        if name.is_empty()
            || name.len() > 128
            || name.chars().any(char::is_control)
            || out
                .insert(key, (size, format!("Imported list / {name}")))
                .is_some()
        {
            return Err(error());
        }
        if out.len() > 250_000 {
            return Err("Maximum 250,000 fingerprints".into());
        }
    }
    if out.is_empty() {
        return Err("Empty list".into());
    }
    Ok(out)
}

/// Derive a stable SHA-256 content digest over engine version, heuristic rules,
/// verdict-affecting settings, built-in signatures, and imported extra signatures.
pub fn compute_rule_digest(
    builtin_db: &HashMap<Vec<u8>, String>,
    extra_db: &HashMap<Vec<u8>, (Option<u64>, String)>,
    settings: &RuleSnapshotSettings,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rustyscan-rule-snapshot-v4\0");
    hasher.update(SCAN_ENGINE_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(APP_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(PatternEngine::rule_digest().as_bytes());
    hasher.update(b"\0");

    // Verdict-affecting settings (all limits that can alter whether a file or archive is flagged)
    hasher.update([
        u8::from(settings.archives_enabled),
        u8::from(settings.heuristics_enabled),
        u8::from(settings.full_mode),
    ]);
    hasher.update(settings.max_file_bytes.to_le_bytes());
    hasher.update(settings.max_archive_entries.to_le_bytes());
    hasher.update(settings.max_archive_expanded_bytes.to_le_bytes());
    hasher.update(settings.max_depth.to_le_bytes());
    hasher.update(settings.heuristic_match_threshold.to_le_bytes());
    hasher.update(settings.heuristic_review_threshold.to_le_bytes());

    // Canonical sorted built-in signatures
    let mut builtin_sorted: Vec<(&[u8], &str)> = builtin_db
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_str()))
        .collect();
    builtin_sorted.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    hasher.update((builtin_sorted.len() as u64).to_le_bytes());
    for (k, v) in builtin_sorted {
        hasher.update((k.len() as u32).to_le_bytes());
        hasher.update(k);
        hasher.update((v.len() as u32).to_le_bytes());
        hasher.update(v.as_bytes());
    }

    // Canonical sorted imported extra signatures (key + size constraint + label)
    let mut extra_sorted: Vec<(&[u8], Option<u64>, &str)> = extra_db
        .iter()
        .map(|(k, (sz, lbl))| (k.as_slice(), *sz, lbl.as_str()))
        .collect();
    extra_sorted.sort_unstable_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(b.2))
    });
    hasher.update((extra_sorted.len() as u64).to_le_bytes());
    for (k, sz, lbl) in extra_sorted {
        hasher.update((k.len() as u32).to_le_bytes());
        hasher.update(k);
        match sz {
            Some(n) => {
                hasher.update([1u8]);
                hasher.update(n.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update((lbl.len() as u32).to_le_bytes());
        hasher.update(lbl.as_bytes());
    }

    format!("v4:{}", hex::encode(hasher.finalize()))
}

/// Derive the active `rule_digest` bound to active scoped false-positive rules as well.
/// Returns the exact base `compute_rule_digest` when `fps` is empty, and changes deterministically
/// whenever a scoped false positive is added or undone so CleanCacheV2 invalidates automatically.
pub fn compute_rule_digest_with_fps(
    builtin_db: &HashMap<Vec<u8>, String>,
    extra_db: &HashMap<Vec<u8>, (Option<u64>, String)>,
    settings: &RuleSnapshotSettings,
    fps: &[ScopedFalsePositive],
) -> String {
    let base = compute_rule_digest(builtin_db, extra_db, settings);
    if fps.is_empty() {
        return base;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"rustyscan-rule-snapshot-v4-fp\0");
    hasher.update(base.as_bytes());
    hasher.update(b"\0");
    let mut sorted: Vec<(&str, &str, &str)> = fps
        .iter()
        .map(|fp| {
            (
                fp.sha256.as_str(),
                fp.normalized_path.as_str(),
                fp.finding_scope.as_str(),
            )
        })
        .collect();
    sorted.sort_unstable();
    hasher.update((sorted.len() as u64).to_le_bytes());
    for (sha, norm, scope) in sorted {
        hasher.update((sha.len() as u32).to_le_bytes());
        hasher.update(sha.as_bytes());
        hasher.update((norm.len() as u32).to_le_bytes());
        hasher.update(norm.as_bytes());
        hasher.update((scope.len() as u32).to_le_bytes());
        hasher.update(scope.as_bytes());
    }
    format!("v4:{}", hex::encode(hasher.finalize()))
}

/// Validate and persist an imported signature list atomically.
/// Failed or empty imports never alter existing active rules.
pub fn import_signature_list(data_dir: &Path, raw_text: &str) -> Result<(usize, String), String> {
    let parsed = parse_list(raw_text)?;
    let count = parsed.len();
    write_json_in(data_dir, FINGERPRINTS_FILE, &serde_json::json!(raw_text))
        .map_err(|e| format!("Failed to save imported signatures: {e}"))?;
    let snap = RuleSnapshot::load_for_data_dir(data_dir, RuleSnapshotSettings::default());
    Ok((count, snap.rule_digest))
}

pub fn clear_imported_signatures(data_dir: &Path) -> io::Result<String> {
    write_json_in(data_dir, FINGERPRINTS_FILE, &serde_json::Value::Null)?;
    let snap = RuleSnapshot::load_for_data_dir(data_dir, RuleSnapshotSettings::default());
    Ok(snap.rule_digest)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanCacheEntry {
    pub size: u64,
    pub mtime_ns: u64,
    pub rule_digest: String,
    pub recorded_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanCacheFileV2 {
    schema_version: u32,
    entries: HashMap<String, CleanCacheEntry>,
}

/// Schema-versioned clean-file verdict cache that binds every entry to the exact
/// `rule_digest` that verified it and safely retires legacy v1 or obsolete entries.
#[derive(Clone, Debug)]
pub struct CleanCacheV2 {
    entries: HashMap<String, CleanCacheEntry>,
    dirty: HashMap<String, CleanCacheEntry>,
    pub retired_legacy: usize,
    pub retired_obsolete: usize,
}

impl Default for CleanCacheV2 {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            dirty: HashMap::new(),
            retired_legacy: 0,
            retired_obsolete: 0,
        }
    }
}

impl CleanCacheV2 {
    pub fn norm_key(path: &Path) -> String {
        #[cfg(windows)]
        {
            path.to_string_lossy().to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            path.to_string_lossy().into_owned()
        }
    }

    pub fn load_from(data_dir: &Path) -> Self {
        let path = data_dir.join(CACHE_FILE);
        let Some(bytes) = read_bounded(&path, 32 * MB) else {
            return Self::default();
        };
        if let Ok(v2) = serde_json::from_slice::<CleanCacheFileV2>(&bytes) {
            if v2.schema_version == CACHE_SCHEMA_VERSION {
                return Self {
                    entries: v2.entries,
                    dirty: HashMap::new(),
                    retired_legacy: 0,
                    retired_obsolete: 0,
                };
            }
        }
        // Detect legacy v1 bare map (e.g. RustyScan v3.0/v3.1) and retire cleanly.
        let legacy_count = serde_json::from_slice::<HashMap<String, serde_json::Value>>(&bytes)
            .map(|m| m.len())
            .unwrap_or(0);
        Self {
            entries: HashMap::new(),
            dirty: HashMap::new(),
            retired_legacy: legacy_count,
            retired_obsolete: 0,
        }
    }

    pub fn is_clean_hit(
        &self,
        path: &Path,
        size: u64,
        mtime_ns: u64,
        active_rule_digest: &str,
    ) -> bool {
        let key = Self::norm_key(path);
        self.entries.get(&key).is_some_and(|e| {
            e.size == size && e.mtime_ns == mtime_ns && e.rule_digest == active_rule_digest
        })
    }

    /// Record a verifiably clean file under the exact rule snapshot digest.
    pub fn record_clean(
        &mut self,
        path: &Path,
        size: u64,
        mtime_ns: u64,
        active_rule_digest: &str,
    ) {
        let key = Self::norm_key(path);
        let entry = CleanCacheEntry {
            size,
            mtime_ns,
            rule_digest: active_rule_digest.to_string(),
            recorded_at: now_unix_secs(),
        };
        self.entries.insert(key.clone(), entry.clone());
        self.dirty.insert(key, entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Retires obsolete entries whose `rule_digest` no longer matches `active_rule_digest`.
    pub fn retire_obsolete(&mut self, active_rule_digest: &str) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| v.rule_digest == active_rule_digest);
        let removed = before.saturating_sub(self.entries.len());
        self.retired_obsolete += removed;
        removed
    }

    /// Concurrency-safe atomic merge & persist. Retires legacy/obsolete entries safely.
    pub fn save_merged(&mut self, data_dir: &Path, active_rule_digest: &str) -> io::Result<()> {
        self.save_merged_with_limits(data_dir, active_rule_digest, MAX_CACHE_ENTRIES, true)
    }

    pub fn save_merged_with_limits(
        &mut self,
        data_dir: &Path,
        active_rule_digest: &str,
        max_entries: usize,
        auto_retire_obsolete: bool,
    ) -> io::Result<()> {
        let _guard = cache_io_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _fl = acquire_file_lock(data_dir, "clean_cache", 5_000);

        // Reload current v2 file from disk so concurrent scans don't drop each other's fresh entries.
        let mut on_disk = Self::load_from(data_dir);
        for (k, v) in self.dirty.drain() {
            on_disk.entries.insert(k, v);
        }
        if auto_retire_obsolete {
            on_disk.retire_obsolete(active_rule_digest);
        }

        let cap = max_entries.clamp(100, 500_000);
        if on_disk.entries.len() > cap {
            // Keep the newest entries deterministically.
            let mut items: Vec<(String, CleanCacheEntry)> = on_disk.entries.into_iter().collect();
            items.sort_by_key(|(_, e)| std::cmp::Reverse(e.recorded_at));
            items.truncate(cap);
            on_disk.entries = items.into_iter().collect();
        }

        let payload = CleanCacheFileV2 {
            schema_version: CACHE_SCHEMA_VERSION,
            entries: on_disk.entries.clone(),
        };
        let bytes = serde_json::to_vec(&payload)?;
        write_bytes_atomic_in(data_dir, CACHE_FILE, &bytes)?;
        self.entries = on_disk.entries;
        Ok(())
    }

    pub fn clear_in(data_dir: &Path) -> io::Result<()> {
        let _guard = cache_io_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _fl = acquire_file_lock(data_dir, "clean_cache", 5_000);
        let empty = CleanCacheFileV2 {
            schema_version: CACHE_SCHEMA_VERSION,
            entries: HashMap::new(),
        };
        let bytes = serde_json::to_vec(&empty)?;
        write_bytes_atomic_in(data_dir, CACHE_FILE, &bytes)
    }

    pub fn entry_count_in(data_dir: &Path) -> usize {
        Self::load_from(data_dir).len()
    }
}

pub fn file_mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub fn is_private_path(p: &Path) -> bool {
    let n = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if matches!(
        n.as_str(),
        "cookies"
            | "cookies-journal"
            | "cookies.sqlite"
            | "login data"
            | "login data for account"
            | "web data"
            | "logins.json"
            | "key4.db"
            | "key3.db"
            | "cert9.db"
            | "local state"
            | "history"
            | "places.sqlite"
            | "formhistory.sqlite"
            | "ntuser.dat"
    ) || n.ends_with(".kdbx")
        || n.ends_with(".pfx")
        || n.ends_with(".p12")
        || n.ends_with(".key")
        || n.ends_with(".pem")
        || n.starts_with("id_rsa")
        || n.starts_with("id_ed25519")
    {
        return true;
    }
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(s.as_str(), ".ssh" | ".gnupg" | ".aws" | "credentials")
    })
}

pub fn has_suspicious_name(low_filename: &str) -> bool {
    const EXEC: [&str; 12] = [
        "exe", "scr", "com", "bat", "cmd", "js", "vbs", "vbe", "ps1", "hta", "msi", "lnk",
    ];
    const DOC: [&str; 11] = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt",
    ];
    let parts: Vec<&str> = low_filename.split('.').collect();
    parts.len() >= 3
        && EXEC.contains(&parts[parts.len() - 1])
        && DOC.contains(&parts[parts.len() - 2])
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanFinding {
    pub severity: String,   // "Match" | "Review" | "Change" | "Info"
    pub confidence: String, // "High" | "Medium" | "Low"
    pub category: String,
    pub target: String,
    pub reason: String,
    pub sha256: Option<String>,
    pub rule_digest: String,
    /// Explicit verdict class: `"signature_match"` | `"heuristic_review"` | `"filename_review"` | `"permission_review"` | `"incomplete_coverage"`.
    #[serde(default)]
    pub verdict_kind: String,
    #[serde(default)]
    pub why_flagged: String,
    #[serde(default)]
    pub alert_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct SingleFileOutcome {
    pub path: PathBuf,
    pub size: u64,
    pub mtime_ns: u64,
    pub hashed: bool,
    pub skipped: bool,
    pub locked: bool,
    pub cancelled: bool,
    pub bytes: u64,
    pub inner: u64,
    pub expanded: u64,
    pub errors: u64,
    pub partial: u64,
    pub clean: bool,
    pub findings: Vec<ScanFinding>,
}

impl SingleFileOutcome {
    /// Strict gate: ONLY files completely hashed with zero findings, zero errors,
    /// zero lock failures, zero partial archive failures, and neither skipped nor cancelled
    /// may enter CleanCache.
    pub fn is_verifiably_clean(&self) -> bool {
        self.hashed
            && self.clean
            && self.findings.is_empty()
            && self.errors == 0
            && self.partial == 0
            && !self.locked
            && !self.skipped
            && !self.cancelled
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FolderScanSummary {
    pub target: String,
    pub rule_digest: String,
    pub engine_version: String,
    pub app_version: String,
    pub rules_loaded: usize,
    pub files_seen: u64,
    pub files_hashed: u64,
    pub cache_hits: u64,
    pub bytes_hashed: u64,
    pub archive_entries: u64,
    pub expanded_bytes: u64,
    pub matches: u64,
    pub reviews: u64,
    pub skipped: u64,
    pub files_locked: u64,
    pub errors: u64,
    pub partial: u64,
    pub coverage_status: String, // "complete" | "partial" | "cancelled"
    pub retry_hint: Option<String>,
    pub effective_max_depth: u32,
    pub effective_worker_threads: u32,
    pub clean_cache_enabled: bool,
    pub cancelled: bool,
    pub elapsed_ms: u64,
    pub findings: Vec<ScanFinding>,
}

/// Cooperative cancellation handle that polls BOTH an in-process `AtomicBool`
/// and an optional cross-process cancel flag file (`cancel_<job_id>.flag`) during
/// traversal, queueing, 64 KiB chunked file reads, and archive member expansion.
#[derive(Clone, Debug)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    file_path: Option<PathBuf>,
    poll_ticks: Arc<AtomicU64>,
}

impl CancelToken {
    pub fn from_atomic(flag: Arc<AtomicBool>) -> Self {
        Self {
            flag,
            file_path: None,
            poll_ticks: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_flag_file(flag: Arc<AtomicBool>, file_path: Option<PathBuf>) -> Self {
        Self {
            flag,
            file_path,
            poll_ticks: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Cheaply check cancellation. Always checks the atomic immediately; checks
    /// the optional cross-process flag file every 4 calls (or on `force_file_check`).
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        if self.flag.load(Ordering::Relaxed) {
            return true;
        }
        if let Some(ref fp) = self.file_path {
            let tick = self.poll_ticks.fetch_add(1, Ordering::Relaxed);
            if tick % 4 == 0 && fp.exists() {
                self.flag.store(true, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    /// Unconditionally check both atomic and flag file right now.
    pub fn is_cancelled_now(&self) -> bool {
        if self.flag.load(Ordering::SeqCst) {
            return true;
        }
        if let Some(ref fp) = self.file_path {
            if fp.exists() {
                self.flag.store(true, Ordering::SeqCst);
                return true;
            }
        }
        false
    }
}

/// Inspect a single file completely under the given immutable `RuleSnapshot`.
pub fn scan_single_file(
    p: &Path,
    size: u64,
    mtime_ns: u64,
    snap: &RuleSnapshot,
    patterns: &PatternEngine,
    cancel: &AtomicBool,
) -> SingleFileOutcome {
    let tok = CancelToken::from_atomic(Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed))));
    scan_single_file_cancellable_ref(p, size, mtime_ns, snap, patterns, cancel, &tok)
}

pub fn scan_single_file_with_token(
    p: &Path,
    size: u64,
    mtime_ns: u64,
    snap: &RuleSnapshot,
    patterns: &PatternEngine,
    token: &CancelToken,
) -> SingleFileOutcome {
    scan_single_file_cancellable_ref(p, size, mtime_ns, snap, patterns, &token.flag, token)
}

fn scan_single_file_cancellable_ref(
    p: &Path,
    size: u64,
    mtime_ns: u64,
    snap: &RuleSnapshot,
    patterns: &PatternEngine,
    cancel: &AtomicBool,
    token: &CancelToken,
) -> SingleFileOutcome {
    let mut out = SingleFileOutcome {
        path: p.to_path_buf(),
        size,
        mtime_ns,
        clean: true,
        ..Default::default()
    };

    if cancel.load(Ordering::Relaxed) || token.is_cancelled() {
        out.cancelled = true;
        out.clean = false;
        return out;
    }

    if size > snap.settings.max_file_bytes {
        out.skipped = true;
        out.clean = false;
        return out;
    }

    let label = p.to_string_lossy().into_owned();
    let lower_name = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if lower_name.contains('\u{202e}') || has_suspicious_name(&lower_name) {
        let why = "Double extension or right-to-left override character in filename (review only; not a signature match).";
        out.findings.push(ScanFinding {
            severity: "Review".into(),
            confidence: "Medium".into(),
            category: "Filename".into(),
            target: label.clone(),
            reason: why.into(),
            sha256: None,
            rule_digest: snap.rule_digest.clone(),
            verdict_kind: "filename_review".into(),
            why_flagged: why.into(),
            alert_id: String::new(),
        });
        out.clean = false;
    }

    let mut f = match fs::File::open(p) {
        Ok(f) => f,
        Err(e) => {
            let is_locked = matches!(e.kind(), io::ErrorKind::PermissionDenied) || {
                #[cfg(windows)]
                {
                    matches!(e.raw_os_error(), Some(5 | 32 | 33))
                }
                #[cfg(not(windows))]
                {
                    false
                }
            };
            if is_locked {
                out.locked = true;
                out.partial += 1;
            } else {
                out.errors += 1;
            }
            out.clean = false;
            return out;
        }
    };

    let (mut h256, mut h1, mut hmd5) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buf = [0u8; 65536];
    let mut sample = Vec::with_capacity(size.min(2 * MB) as usize);
    let mut total = 0u64;
    let mut archive_kind = 0u8;

    loop {
        if cancel.load(Ordering::Relaxed) || token.is_cancelled() {
            out.cancelled = true;
            out.clean = false;
            return out;
        }
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                out.errors += 1;
                out.clean = false;
                return out;
            }
        };
        if total == 0 {
            if buf[..n].starts_with(b"PK\x03\x04") {
                archive_kind = 1;
            } else if buf[..n].starts_with(&[31, 139, 8]) {
                archive_kind = 2;
            }
        }
        total += n as u64;
        out.bytes += n as u64;
        if sample.len() < (2 * MB) as usize {
            let take = ((2 * MB) as usize - sample.len()).min(n);
            sample.extend_from_slice(&buf[..take]);
        }
        if total > snap.settings.max_file_bytes {
            out.partial += 1;
            out.clean = false;
            return out;
        }
        h256.update(&buf[..n]);
        h1.update(&buf[..n]);
        hmd5.update(&buf[..n]);
    }

    if total != size {
        out.partial += 1;
        out.clean = false;
        return out;
    }
    out.hashed = true;

    let (d256, d1, dmd5) = (h256.finalize(), h1.finalize(), hmd5.finalize());
    let sha_hex = hex::encode(d256);

    // Backfill verified file content SHA-256 onto pre-hash findings for this exact file
    // (such as Filename double-extension reviews) so scoped false-positive matching has
    // the exact verified content digest whenever the file was actually readable and hashed.
    for existing in &mut out.findings {
        if existing.sha256.is_none() && existing.target == label {
            existing.sha256 = Some(sha_hex.clone());
        }
    }

    for key in [&d256[..], &d1[..], &dmd5[..]] {
        if let Some(reason) = snap.builtin_db.get(key).or_else(|| {
            snap.extra_db
                .get(key)
                .filter(|(sz, _)| sz.is_none_or(|n| n == total))
                .map(|(_, name)| name)
        }) {
            let why =
                format!("Cryptographic hash matched signature '{reason}' (SHA-256 {sha_hex}).");
            out.findings.push(ScanFinding {
                severity: "Match".into(),
                confidence: "High".into(),
                category: "File fingerprint".into(),
                target: label.clone(),
                reason: format!("{reason} · SHA-256 {sha_hex}"),
                sha256: Some(sha_hex.clone()),
                rule_digest: snap.rule_digest.clone(),
                verdict_kind: "signature_match".into(),
                why_flagged: why,
                alert_id: String::new(),
            });
            out.clean = false;
            break;
        }
    }

    if snap.settings.heuristics_enabled && !token.is_cancelled() {
        let heur = analyze_sample(p, &sample, patterns);
        if heur.score >= snap.settings.heuristic_review_threshold {
            let is_high = heur.score >= snap.settings.heuristic_match_threshold;
            let why = format!(
                "Static heuristic review (score {}; not a cryptographic signature match): {}",
                heur.score,
                heur.summary()
            );
            out.findings.push(ScanFinding {
                severity: if is_high { "Match" } else { "Review" }.into(),
                confidence: if is_high { "High" } else { "Medium" }.into(),
                category: "Heuristic".into(),
                target: label.clone(),
                reason: format!("{} · SHA-256 {sha_hex}", heur.summary()),
                sha256: Some(sha_hex.clone()),
                rule_digest: snap.rule_digest.clone(),
                verdict_kind: "heuristic_review".into(),
                why_flagged: why,
                alert_id: String::new(),
            });
            out.clean = false;
        }
    }

    if snap.settings.archives_enabled && archive_kind != 0 {
        if cancel.load(Ordering::Relaxed) || token.is_cancelled() {
            out.cancelled = true;
            out.clean = false;
            return out;
        }
        let max_exp = if snap.settings.full_mode {
            snap.settings.max_archive_expanded_bytes.max(256 * MB)
        } else {
            snap.settings.max_archive_expanded_bytes
        };
        let mut budget = (max_exp, snap.settings.max_archive_entries.max(1) as usize);
        if f.rewind().is_err()
            || unpack_stream(
                &mut f,
                archive_kind,
                &label,
                0,
                &mut budget,
                max_exp,
                snap,
                &mut out,
                token,
            )
            .is_none()
        {
            if !out.cancelled {
                out.partial += 1;
            }
            out.clean = false;
        }
    }

    out
}

fn unpack_stream(
    r: &mut dyn Read,
    kind: u8,
    label: &str,
    depth: u8,
    budget: &mut (u64, usize),
    max_exp: u64,
    snap: &RuleSnapshot,
    out: &mut SingleFileOutcome,
    token: &CancelToken,
) -> Option<()> {
    if token.is_cancelled() {
        out.cancelled = true;
        out.clean = false;
        return None;
    }
    if depth >= 2 {
        return None;
    }
    let mut input = r.take(64 * MB);
    if kind == 2 {
        budget.1 = budget.1.checked_sub(1)?;
        return inspect_member(
            &mut flate2::read::MultiGzDecoder::new(input),
            &format!("{label} > gzip"),
            depth,
            budget,
            max_exp,
            snap,
            out,
            token,
        );
    }
    while let Some(mut z) = zip::read::read_zipfile_from_stream(&mut input).ok()? {
        if token.is_cancelled() {
            out.cancelled = true;
            out.clean = false;
            return None;
        }
        budget.1 = budget.1.checked_sub(1)?;
        if z.is_dir() {
            continue;
        }
        if z.size() > budget.0.min(16 * MB) {
            return None;
        }
        let name = format!(
            "{label} > {}",
            z.name().chars().take(180).collect::<String>()
        );
        inspect_member(&mut z, &name, depth, budget, max_exp, snap, out, token)?;
    }
    Some(())
}

fn inspect_member(
    r: &mut dyn Read,
    label: &str,
    depth: u8,
    budget: &mut (u64, usize),
    max_exp: u64,
    snap: &RuleSnapshot,
    out: &mut SingleFileOutcome,
    token: &CancelToken,
) -> Option<()> {
    if token.is_cancelled() {
        out.cancelled = true;
        out.clean = false;
        return None;
    }
    let cap = budget
        .0
        .min(16 * MB)
        .min(max_exp.saturating_sub(out.expanded));
    if cap == 0 {
        return None;
    }
    let mut reader = io::BufReader::new(r);
    let head = reader.fill_buf().ok()?;
    let nested = head.starts_with(b"PK\x03\x04") || head.starts_with(&[31, 139, 8]);
    if nested {
        let mut bytes = Vec::new();
        reader
            .take(cap.min(4 * MB) + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > cap.min(4 * MB) {
            out.expanded += bytes.len() as u64;
            return None;
        }
        let (n, k) = hash_inner(&mut &bytes[..], label, cap, snap, out, token)?;
        budget.0 -= n;
        out.inner += 1;
        unpack_stream(
            &mut &bytes[..],
            k,
            label,
            depth + 1,
            budget,
            max_exp,
            snap,
            out,
            token,
        )
    } else {
        let (n, _) = hash_inner(&mut reader, label, cap, snap, out, token)?;
        budget.0 -= n;
        out.inner += 1;
        Some(())
    }
}

fn hash_inner<R: Read>(
    r: &mut R,
    label: &str,
    cap: u64,
    snap: &RuleSnapshot,
    out: &mut SingleFileOutcome,
    token: &CancelToken,
) -> Option<(u64, u8)> {
    let (mut h256, mut h1, mut hmd5) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buf = [0u8; 32768];
    let mut total = 0u64;
    let mut kind = 0u8;
    loop {
        if token.is_cancelled() {
            out.cancelled = true;
            out.clean = false;
            return None;
        }
        let n = r.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        if total == 0 {
            if buf[..n].starts_with(b"PK\x03\x04") {
                kind = 1;
            } else if buf[..n].starts_with(&[31, 139, 8]) {
                kind = 2;
            }
        }
        total += n as u64;
        out.expanded += n as u64;
        if total > cap {
            return None;
        }
        h256.update(&buf[..n]);
        h1.update(&buf[..n]);
        hmd5.update(&buf[..n]);
    }
    let (d256, d1, dmd5) = (h256.finalize(), h1.finalize(), hmd5.finalize());
    let sha_hex = hex::encode(d256);
    for key in [&d256[..], &d1[..], &dmd5[..]] {
        if let Some(reason) = snap.builtin_db.get(key).or_else(|| {
            snap.extra_db
                .get(key)
                .filter(|(sz, _)| sz.is_none_or(|n| n == total))
                .map(|(_, name)| name)
        }) {
            let why = format!("Archive member matched signature '{reason}' (SHA-256 {sha_hex}).");
            out.findings.push(ScanFinding {
                severity: "Match".into(),
                confidence: "High".into(),
                category: "Archive fingerprint".into(),
                target: label.to_string(),
                reason: format!("{reason} · SHA-256 {sha_hex}"),
                sha256: Some(sha_hex),
                rule_digest: snap.rule_digest.clone(),
                verdict_kind: "signature_match".into(),
                why_flagged: why,
                alert_id: String::new(),
            });
            out.clean = false;
            break;
        }
    }
    Some((total, kind))
}

pub const ALERT_HISTORY_FILE: &str = "alert_history.json";
pub const SCOPED_FALSE_POSITIVES_FILE: &str = "false_positives.json";
pub const DISMISSED_ALERTS_FILE: &str = "dismissed.json";
pub const SUPPORTED_FP_SCOPES: &[&str] =
    &["filename_review", "heuristic_review", "signature_match"];
const MAX_ALERT_HISTORY: usize = 500;
static SCAN_ID_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn next_scan_id() -> String {
    let seq = SCAN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("scan-{}-{seq}", crate::data_root::now_unix_ms())
}

pub fn infer_verdict_kind(severity: &str, category: &str, detail: &str) -> String {
    let sev = severity.trim();
    let cat = category.trim().to_ascii_lowercase();
    if sev == "Match" {
        if cat.contains("heuristic") {
            "heuristic_review".into()
        } else if cat == "canary" {
            "canary_alert".into()
        } else {
            "signature_match".into()
        }
    } else if cat == "filename" {
        "filename_review".into()
    } else if cat == "task"
        || cat.contains("scheduled task")
        || detail.to_ascii_lowercase().contains("scheduled task")
    {
        "task_review".into()
    } else if cat == "canary" {
        "canary_alert".into()
    } else {
        "heuristic_review".into()
    }
}

pub fn normalize_finding_scope(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "filename_review" | "filename" => Some("filename_review"),
        "heuristic_review" | "heuristic" => Some("heuristic_review"),
        "signature_match" | "signature" | "match" | "file_fingerprint" | "archive_fingerprint" => {
            Some("signature_match")
        }
        _ => None,
    }
}

pub fn compute_occurrence_alert_id(
    scan_id: &str,
    target: &str,
    category: &str,
    reason: &str,
    occurrence_index: usize,
) -> String {
    let mut h = Sha256::new();
    h.update(scan_id.as_bytes());
    h.update(b"|");
    h.update(target.as_bytes());
    h.update(b"|");
    h.update(category.as_bytes());
    h.update(b"|");
    h.update(reason.as_bytes());
    h.update((occurrence_index as u64).to_le_bytes());
    format!("alrt-{}", &hex::encode(h.finalize())[..12])
}

pub fn legacy_row_alert_key(row: &[String; 4]) -> String {
    let v = serde_json::json!(row);
    hex::encode(Sha256::digest(v.to_string().as_bytes()))
}

pub fn assign_canonical_alert_ids(scan_id: &str, findings: &mut [ScanFinding]) {
    for (idx, f) in findings.iter_mut().enumerate() {
        if f.verdict_kind.is_empty() {
            f.verdict_kind = infer_verdict_kind(&f.severity, &f.category, &f.reason);
        }
        if f.why_flagged.is_empty() {
            f.why_flagged = f.reason.clone();
        }
        if f.alert_id.is_empty() {
            f.alert_id =
                compute_occurrence_alert_id(scan_id, &f.target, &f.category, &f.reason, idx);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertHistoryEntry {
    pub alert_id: String,
    pub scan_id: String,
    pub timestamp: String,
    pub source: String, // "folder_scan" | "monitor" | "windows_audit" | "desktop_scan"
    pub severity: String,
    pub verdict_kind: String,
    pub category: String,
    pub target: String,
    pub reason: String,
    pub why_flagged: String,
    pub sha256: Option<String>,
    pub rule_digest: String,
    pub classifier_version: u32,
    pub status: String, // "open" | "dismissed" | "false_positive_scoped"
}

fn default_legacy_fp_scope() -> String {
    "signature_match".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedFalsePositive {
    pub fp_id: String,
    pub sha256: String,
    pub path: String,
    pub normalized_path: String,
    #[serde(default = "default_legacy_fp_scope")]
    pub finding_scope: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub enum FalsePositiveError {
    Unsupported(String),
    InvalidArgs(String),
    Io(String),
}

impl FalsePositiveError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "ERR_UNSUPPORTED",
            Self::InvalidArgs(_) => "ERR_INVALID_ARGS",
            Self::Io(_) => "ERR_IO",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Unsupported(m) | Self::InvalidArgs(m) | Self::Io(m) => m.as_str(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnifiedAlert {
    pub key: String,
    pub alert_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<String>,
    pub time: String,
    pub source_mode: String,
    pub scope: String, // "latest" | "historical"
    pub verdict_kind: String,
    pub severity: String,
    pub category: String,
    pub target: String,
    pub reason: String,
    pub why_flagged: String,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_digest: Option<String>,
    pub classifier_version: u32,
    pub legacy_v1_superseded_candidate: bool,
    pub row: [String; 4],
    pub dismissed: bool,
}

#[derive(Clone, Debug)]
pub struct UnifiedAlertsView {
    pub alerts: Vec<UnifiedAlert>,
    pub latest_alerts: Vec<UnifiedAlert>,
    pub historical_alerts: Vec<UnifiedAlert>,
    pub open_count: usize,
    pub dismissed_count: usize,
    pub scoped_false_positives_count: usize,
}

#[derive(Clone, Debug)]
struct RawAlertCandidate {
    alert: UnifiedAlert,
    legacy_keys: Vec<String>,
}

pub fn normalize_scope_path(path: &str) -> String {
    let p = Path::new(path);
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().replace('\\', "/");
    let stripped = s.strip_prefix("//?/").unwrap_or(&s);
    #[cfg(windows)]
    {
        stripped.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        stripped.to_string()
    }
}

pub fn load_scoped_false_positives(data_dir: &Path) -> Vec<ScopedFalsePositive> {
    crate::data_root::read_typed_in(data_dir, SCOPED_FALSE_POSITIVES_FILE).unwrap_or_default()
}

/// Record a strictly scoped false positive bound to exact verified `(path, sha256, finding_scope)`.
/// Never creates blanket filename or cross-scope exclusions, keeps review separate from confirmed
/// threats, and explicitly returns `FalsePositiveError::Unsupported` whenever a verifiable content
/// digest or supported file finding scope is unavailable.
pub fn mark_scoped_false_positive_ex(
    data_dir: &Path,
    sha256: Option<&str>,
    path: Option<&str>,
    finding_scope: Option<&str>,
    alert_id: Option<&str>,
    reason: &str,
) -> Result<ScopedFalsePositive, FalsePositiveError> {
    let all_alerts = list_unified_alerts(data_dir, true).alerts;

    let mut eff_sha = sha256.map(|s| s.trim().to_string());
    let mut eff_path = path.map(|s| s.trim().to_string());
    let mut eff_scope = finding_scope
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // If an alert_id was referenced, ground path/sha256/scope directly from that alert
    if let Some(aid) = alert_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(matched) = all_alerts
            .iter()
            .find(|a| a.alert_id == aid || a.key == aid)
        {
            if eff_path.as_deref().unwrap_or("").is_empty() {
                eff_path = Some(matched.target.clone());
            }
            if eff_sha.as_deref().unwrap_or("").is_empty() {
                match matched.sha256.as_ref() {
                    Some(digest) if !digest.trim().is_empty() => {
                        eff_sha = Some(digest.clone());
                    }
                    _ => {
                        return Err(FalsePositiveError::Unsupported(format!(
                            "Alert '{}' ({}) has no verified SHA-256 file content digest; scoped false-positive suppression is unsupported for digest-less findings.",
                            matched.alert_id, matched.verdict_kind
                        )));
                    }
                }
            }
            if eff_scope.is_none() {
                eff_scope = Some(matched.verdict_kind.clone());
            }
        } else if eff_path.as_deref().unwrap_or("").is_empty()
            || eff_sha.as_deref().unwrap_or("").is_empty()
        {
            return Err(FalsePositiveError::InvalidArgs(format!(
                "Alert '{aid}' not found and path/sha256 were not supplied."
            )));
        }
    }

    let raw_sha = eff_sha.unwrap_or_default();
    let clean_sha = raw_sha.trim().to_ascii_lowercase();
    if clean_sha.is_empty() || matches!(clean_sha.as_str(), "none" | "null") {
        return Err(FalsePositiveError::Unsupported(
            "Scoped false-positive suppression requires a verified 64-hex SHA-256 content digest; findings without a content digest are unsupported."
                .into(),
        ));
    }
    if clean_sha.len() != 64 || !clean_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(FalsePositiveError::InvalidArgs(
            "Scoped false-positive requires a full 64-hex SHA-256 content hash; bare filenames or malformed digests are rejected."
                .into(),
        ));
    }

    let clean_path = eff_path.unwrap_or_default();
    let clean_path = clean_path.trim();
    if clean_path.is_empty() || (!clean_path.contains('/') && !clean_path.contains('\\')) {
        return Err(FalsePositiveError::InvalidArgs(
            "Scoped false-positive requires a full file path paired with its SHA-256 content hash."
                .into(),
        ));
    }
    if Path::new(clean_path).is_dir() {
        return Err(FalsePositiveError::Unsupported(
            "Scoped false-positive suppression is unsupported for directories; specify a regular file path with a verified SHA-256 content digest."
                .into(),
        ));
    }

    let norm = normalize_scope_path(clean_path);

    // Resolve and validate finding_scope strictly so review and confirmed threats stay separate
    let resolved_scope: String = if let Some(raw_scope) = eff_scope {
        match normalize_finding_scope(&raw_scope) {
            Some(canon) => canon.to_string(),
            None => {
                return Err(FalsePositiveError::Unsupported(format!(
                    "Scoped false-positive suppression is unsupported for finding scope '{raw_scope}'. Supported file scopes: filename_review, heuristic_review, signature_match."
                )));
            }
        }
    } else {
        // Infer exact scope from matching alerts at (normalized_path, sha256)
        let mut matched_scopes: Vec<String> = Vec::new();
        for a in &all_alerts {
            if normalize_scope_path(&a.target) == norm
                && a.sha256
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&clean_sha))
            {
                let vk = if a.verdict_kind.is_empty() {
                    infer_verdict_kind(&a.severity, &a.category, &a.reason)
                } else {
                    a.verdict_kind.clone()
                };
                if !matched_scopes.contains(&vk) {
                    matched_scopes.push(vk);
                }
            }
        }
        if matched_scopes.len() == 1 {
            let only = &matched_scopes[0];
            match normalize_finding_scope(only) {
                Some(canon) => canon.to_string(),
                None => {
                    return Err(FalsePositiveError::Unsupported(format!(
                        "Scoped false-positive suppression is unsupported for finding scope '{only}'."
                    )));
                }
            }
        } else if matched_scopes.len() > 1 {
            return Err(FalsePositiveError::InvalidArgs(format!(
                "Multiple distinct finding scopes ({}) exist for this path and SHA-256; specify 'finding_scope' explicitly so review findings stay separate from confirmed threats.",
                matched_scopes.join(", ")
            )));
        } else {
            // Backward-compatible default when pre-registering a rule without an open alert on disk
            "signature_match".to_string()
        }
    };

    let mut list = load_scoped_false_positives(data_dir);
    if let Some(existing) = list.iter().find(|fp| {
        fp.sha256 == clean_sha
            && fp.normalized_path == norm
            && fp.finding_scope.eq_ignore_ascii_case(&resolved_scope)
    }) {
        return Ok(existing.clone());
    }

    let mut h = Sha256::new();
    h.update(clean_sha.as_bytes());
    h.update(b"|");
    h.update(norm.as_bytes());
    h.update(b"|");
    h.update(resolved_scope.as_bytes());
    let fp_id = format!("fp-{}", &hex::encode(h.finalize())[..12]);
    let rec = ScopedFalsePositive {
        fp_id,
        sha256: clean_sha,
        path: clean_path.to_string(),
        normalized_path: norm,
        finding_scope: resolved_scope,
        reason: if reason.trim().is_empty() {
            "Marked as scoped false positive by user".into()
        } else {
            reason.trim().to_string()
        },
        created_at: crate::data_root::now_iso_utc(),
    };
    list.push(rec.clone());
    crate::data_root::write_typed_in(data_dir, SCOPED_FALSE_POSITIVES_FILE, &list)
        .map_err(|e| FalsePositiveError::Io(e.to_string()))?;
    Ok(rec)
}

/// Backward-compatible wrapper for recording a strictly scoped false positive.
pub fn mark_scoped_false_positive(
    data_dir: &Path,
    sha256: &str,
    path: &str,
    reason: &str,
) -> Result<ScopedFalsePositive, String> {
    mark_scoped_false_positive_ex(data_dir, Some(sha256), Some(path), None, None, reason)
        .map_err(|e| e.message().to_string())
}

pub fn undo_scoped_false_positive(data_dir: &Path, fp_id: &str) -> Result<bool, String> {
    let mut list = load_scoped_false_positives(data_dir);
    let before = list.len();
    list.retain(|fp| fp.fp_id != fp_id);
    if list.len() == before {
        return Ok(false);
    }
    crate::data_root::write_typed_in(data_dir, SCOPED_FALSE_POSITIVES_FILE, &list)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn find_scoped_false_positive_id(
    data_dir: &Path,
    sha256: &str,
    path: &str,
    finding_scope: Option<&str>,
) -> Option<String> {
    let clean_sha = sha256.trim().to_ascii_lowercase();
    let norm = normalize_scope_path(path);
    let scope_norm = finding_scope.and_then(normalize_finding_scope);
    load_scoped_false_positives(data_dir)
        .into_iter()
        .find(|e| {
            e.sha256.eq_ignore_ascii_case(&clean_sha)
                && e.normalized_path == norm
                && scope_norm.is_none_or(|sc| e.finding_scope.eq_ignore_ascii_case(sc))
        })
        .map(|e| e.fp_id)
}

/// Match a finding against active scoped false positives requiring ALL THREE:
/// exact verified SHA-256 content digest, exact normalized path, AND exact finding scope.
pub fn is_scoped_false_positive(
    fps: &[ScopedFalsePositive],
    sha256: Option<&str>,
    target_path: &str,
    verdict_kind: &str,
) -> bool {
    let Some(sha) = sha256 else {
        return false;
    };
    let clean_sha = sha.trim().to_ascii_lowercase();
    if clean_sha.len() != 64 {
        return false;
    }
    let Some(scope) = normalize_finding_scope(verdict_kind) else {
        return false;
    };
    let norm = normalize_scope_path(target_path);
    fps.iter().any(|fp| {
        fp.sha256 == clean_sha
            && fp.normalized_path == norm
            && fp.finding_scope.eq_ignore_ascii_case(scope)
    })
}

pub fn load_alert_history(data_dir: &Path) -> Vec<AlertHistoryEntry> {
    crate::data_root::read_typed_in(data_dir, ALERT_HISTORY_FILE).unwrap_or_default()
}

pub fn append_scan_alerts_to_history(
    data_dir: &Path,
    scan_id: &str,
    source: &str,
    findings: &[ScanFinding],
) {
    if findings.is_empty() {
        return;
    }
    let _fl = acquire_file_lock(data_dir, "alert_history", 5_000);
    let mut hist = load_alert_history(data_dir);
    let ts = crate::data_root::now_iso_utc();
    for (idx, f) in findings.iter().enumerate() {
        let vk = if f.verdict_kind.is_empty() {
            infer_verdict_kind(&f.severity, &f.category, &f.reason)
        } else {
            f.verdict_kind.clone()
        };
        let alert_id = if !f.alert_id.is_empty() {
            f.alert_id.clone()
        } else {
            compute_occurrence_alert_id(scan_id, &f.target, &f.category, &f.reason, idx)
        };
        hist.push(AlertHistoryEntry {
            alert_id,
            scan_id: scan_id.to_string(),
            timestamp: ts.clone(),
            source: source.to_string(),
            severity: f.severity.clone(),
            verdict_kind: vk,
            category: f.category.clone(),
            target: f.target.clone(),
            reason: f.reason.clone(),
            why_flagged: if f.why_flagged.is_empty() {
                f.reason.clone()
            } else {
                f.why_flagged.clone()
            },
            sha256: f.sha256.clone(),
            rule_digest: f.rule_digest.clone(),
            classifier_version: crate::task_core::TASK_CLASSIFIER_VERSION,
            status: "open".into(),
        });
    }
    if hist.len() > MAX_ALERT_HISTORY {
        let drop_n = hist.len() - MAX_ALERT_HISTORY;
        hist.drain(0..drop_n);
    }
    let _ = crate::data_root::write_typed_in(data_dir, ALERT_HISTORY_FILE, &hist);
}

fn collect_raw_alert_candidates(
    data_dir: &Path,
    scoped_fps: &[ScopedFalsePositive],
    history: &[AlertHistoryEntry],
) -> Vec<RawAlertCandidate> {
    let mut raw: Vec<RawAlertCandidate> = Vec::new();
    let mut claimed_history_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    // 1. Live monitor worker alerts (`alerts.json`)
    for a in crate::monitor_core::list_alerts(data_dir) {
        let vk = if a.verdict_kind.is_empty() {
            infer_verdict_kind(&a.severity, &a.category, &a.reason)
        } else {
            a.verdict_kind.clone()
        };
        if is_scoped_false_positive(scoped_fps, a.sha256.as_deref(), &a.path, &vk) {
            continue;
        }
        let row = [
            a.severity.clone(),
            a.category.clone(),
            a.path.clone(),
            a.reason.clone(),
        ];
        let legacy_key = legacy_row_alert_key(&row);
        raw.push(RawAlertCandidate {
            alert: UnifiedAlert {
                key: a.id.clone(),
                alert_id: a.id,
                scan_id: None,
                time: a.when,
                source_mode: "monitor".into(),
                scope: "latest".into(),
                verdict_kind: vk,
                severity: a.severity,
                category: a.category,
                target: a.path,
                reason: a.reason.clone(),
                why_flagged: a.reason,
                sha256: a.sha256,
                rule_digest: a.rule_digest,
                classifier_version: crate::task_core::TASK_CLASSIFIER_VERSION,
                legacy_v1_superseded_candidate: false,
                row,
                dismissed: false,
            },
            legacy_keys: vec![legacy_key],
        });
    }

    // 2. Latest scan reports (`Reports/{mode}.json`)
    for mode in ["folder", "quick", "full", "registry"] {
        let rep = read_json_in(data_dir, &format!("Reports/{mode}.json"));
        if !rep.is_object() {
            continue;
        }
        let when = rep["when"]
            .as_str()
            .or_else(|| rep["date"].as_str())
            .unwrap_or("")
            .to_string();
        let scan_id = rep["scan_id"].as_str().unwrap_or("").to_string();
        let rep_rule_digest = rep["rule_digest"].as_str().map(String::from);

        let structured: Vec<ScanFinding> = rep["structured_findings"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| serde_json::from_value::<ScanFinding>(v.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();

        if !structured.is_empty() {
            for (idx, f) in structured.into_iter().enumerate() {
                if f.severity == "Info" {
                    continue;
                }
                let vk = if f.verdict_kind.is_empty() {
                    infer_verdict_kind(&f.severity, &f.category, &f.reason)
                } else {
                    f.verdict_kind.clone()
                };
                if is_scoped_false_positive(scoped_fps, f.sha256.as_deref(), &f.target, &vk) {
                    continue;
                }
                let row = [
                    f.severity.clone(),
                    f.category.clone(),
                    f.target.clone(),
                    f.reason.clone(),
                ];
                let legacy_key = legacy_row_alert_key(&row);
                let mut legacy_keys = vec![legacy_key];

                // Reconcile canonical ID with persisted alert_history entry if legacy report lacked alert_id
                let canonical_id = if !f.alert_id.is_empty() {
                    claimed_history_ids.insert(f.alert_id.clone());
                    f.alert_id.clone()
                } else if let Some(h) = history.iter().rev().find(|h| {
                    !claimed_history_ids.contains(&h.alert_id)
                        && ((!scan_id.is_empty() && h.scan_id == scan_id) || scan_id.is_empty())
                        && h.target == f.target
                        && h.category == f.category
                        && h.reason == f.reason
                }) {
                    claimed_history_ids.insert(h.alert_id.clone());
                    h.alert_id.clone()
                } else {
                    let seed = if scan_id.is_empty() {
                        format!("legacy-{mode}-{when}")
                    } else {
                        scan_id.clone()
                    };
                    compute_occurrence_alert_id(&seed, &f.target, &f.category, &f.reason, idx)
                };

                // Also track v3.3.1 alert_history key format (without category) as an alias if distinct
                if !scan_id.is_empty() {
                    let mut old_h = Sha256::new();
                    old_h.update(scan_id.as_bytes());
                    old_h.update(b"|");
                    old_h.update(f.target.as_bytes());
                    old_h.update(b"|");
                    old_h.update(f.reason.as_bytes());
                    old_h.update((idx as u64).to_le_bytes());
                    let v331_id = format!("alrt-{}", &hex::encode(old_h.finalize())[..12]);
                    if v331_id != canonical_id {
                        legacy_keys.push(v331_id);
                    }
                }

                let legacy_v1_task =
                    crate::task_core::is_legacy_v1_task_finding(&f.category, &f.reason);
                raw.push(RawAlertCandidate {
                    alert: UnifiedAlert {
                        key: canonical_id.clone(),
                        alert_id: canonical_id,
                        scan_id: if scan_id.is_empty() {
                            None
                        } else {
                            Some(scan_id.clone())
                        },
                        time: when.clone(),
                        source_mode: mode.into(),
                        scope: "latest".into(),
                        verdict_kind: vk,
                        severity: f.severity,
                        category: f.category,
                        target: f.target,
                        why_flagged: if f.why_flagged.is_empty() {
                            f.reason.clone()
                        } else {
                            f.why_flagged
                        },
                        reason: f.reason,
                        sha256: f.sha256,
                        rule_digest: if f.rule_digest.is_empty() {
                            rep_rule_digest.clone()
                        } else {
                            Some(f.rule_digest)
                        },
                        classifier_version: if legacy_v1_task {
                            1
                        } else {
                            crate::task_core::TASK_CLASSIFIER_VERSION
                        },
                        legacy_v1_superseded_candidate: legacy_v1_task,
                        row,
                        dismissed: false,
                    },
                    legacy_keys,
                });
            }
        } else {
            for (idx, row_v) in rep["findings"].as_array().into_iter().flatten().enumerate() {
                let sev = row_v[0].as_str().unwrap_or("").to_string();
                if sev == "Info" || sev.is_empty() {
                    continue;
                }
                let cat = row_v[1].as_str().unwrap_or("").to_string();
                let target_s = row_v[2].as_str().unwrap_or("").to_string();
                let detail = row_v[3].as_str().unwrap_or("").to_string();
                let row = [sev.clone(), cat.clone(), target_s.clone(), detail.clone()];
                let legacy_key = legacy_row_alert_key(&row);
                let mut legacy_keys = vec![legacy_key];

                // Match legacy report row to its exact alert_history occurrence when present
                let matched_hist = history.iter().rev().find(|h| {
                    !claimed_history_ids.contains(&h.alert_id)
                        && ((!scan_id.is_empty() && h.scan_id == scan_id) || scan_id.is_empty())
                        && h.target == target_s
                        && h.category == cat
                        && h.reason == detail
                });

                let (canonical_id, vk, sha, why, rule_dig) = if let Some(h) = matched_hist {
                    claimed_history_ids.insert(h.alert_id.clone());
                    let vk = if h.verdict_kind.is_empty() {
                        infer_verdict_kind(&sev, &cat, &detail)
                    } else {
                        h.verdict_kind.clone()
                    };
                    (
                        h.alert_id.clone(),
                        vk,
                        h.sha256.clone(),
                        if h.why_flagged.is_empty() {
                            detail.clone()
                        } else {
                            h.why_flagged.clone()
                        },
                        if h.rule_digest.is_empty() {
                            rep_rule_digest.clone()
                        } else {
                            Some(h.rule_digest.clone())
                        },
                    )
                } else {
                    let seed = if scan_id.is_empty() {
                        format!("legacy-{mode}-{when}")
                    } else {
                        scan_id.clone()
                    };
                    let cid = compute_occurrence_alert_id(&seed, &target_s, &cat, &detail, idx);
                    (
                        cid,
                        infer_verdict_kind(&sev, &cat, &detail),
                        None,
                        detail.clone(),
                        rep_rule_digest.clone(),
                    )
                };

                if is_scoped_false_positive(scoped_fps, sha.as_deref(), &target_s, &vk) {
                    continue;
                }

                // Also add raw JSON row string hash in case formatting differed
                let raw_row_hash = hex::encode(Sha256::digest(row_v.to_string().as_bytes()));
                if !legacy_keys.contains(&raw_row_hash) {
                    legacy_keys.push(raw_row_hash);
                }

                let legacy_v1_task = crate::task_core::is_legacy_v1_task_finding(&cat, &detail);
                raw.push(RawAlertCandidate {
                    alert: UnifiedAlert {
                        key: canonical_id.clone(),
                        alert_id: canonical_id,
                        scan_id: if scan_id.is_empty() {
                            None
                        } else {
                            Some(scan_id.clone())
                        },
                        time: when.clone(),
                        source_mode: mode.into(),
                        scope: "latest".into(),
                        verdict_kind: vk,
                        severity: sev,
                        category: cat,
                        target: target_s,
                        reason: detail,
                        why_flagged: why,
                        sha256: sha,
                        rule_digest: rule_dig,
                        classifier_version: if legacy_v1_task {
                            1
                        } else {
                            crate::task_core::TASK_CLASSIFIER_VERSION
                        },
                        legacy_v1_superseded_candidate: legacy_v1_task,
                        row,
                        dismissed: false,
                    },
                    legacy_keys,
                });
            }
        }
    }

    // 3. Persistent alert history (`alert_history.json`, newest-first)
    for h in history.iter().rev() {
        let vk = if h.verdict_kind.is_empty() {
            infer_verdict_kind(&h.severity, &h.category, &h.reason)
        } else {
            h.verdict_kind.clone()
        };
        if is_scoped_false_positive(scoped_fps, h.sha256.as_deref(), &h.target, &vk) {
            continue;
        }
        let row = [
            h.severity.clone(),
            h.category.clone(),
            h.target.clone(),
            h.reason.clone(),
        ];
        let legacy_key = legacy_row_alert_key(&row);
        let legacy_v1_task = crate::task_core::is_legacy_v1_task_finding(&h.category, &h.reason);
        raw.push(RawAlertCandidate {
            alert: UnifiedAlert {
                key: h.alert_id.clone(),
                alert_id: h.alert_id.clone(),
                scan_id: if h.scan_id.is_empty() {
                    None
                } else {
                    Some(h.scan_id.clone())
                },
                time: h.timestamp.clone(),
                source_mode: h.source.clone(),
                scope: "historical".into(),
                verdict_kind: vk,
                severity: h.severity.clone(),
                category: h.category.clone(),
                target: h.target.clone(),
                reason: h.reason.clone(),
                why_flagged: if h.why_flagged.is_empty() {
                    h.reason.clone()
                } else {
                    h.why_flagged.clone()
                },
                sha256: h.sha256.clone(),
                rule_digest: if h.rule_digest.is_empty() {
                    None
                } else {
                    Some(h.rule_digest.clone())
                },
                classifier_version: if legacy_v1_task {
                    1
                } else {
                    h.classifier_version
                },
                legacy_v1_superseded_candidate: legacy_v1_task,
                row,
                dismissed: false,
            },
            legacy_keys: vec![legacy_key],
        });
    }

    // 4. Legacy `events.json`
    let events = read_json_in(data_dir, "events.json");
    for ev in events.as_array().into_iter().flatten().rev() {
        let row_v = &ev["row"];
        let sev = row_v[0].as_str().unwrap_or("").to_string();
        if sev.is_empty() || sev == "Info" {
            continue;
        }
        let cat = row_v[1].as_str().unwrap_or("").to_string();
        let target_s = row_v[2].as_str().unwrap_or("").to_string();
        let detail = row_v[3].as_str().unwrap_or("").to_string();
        let row = [sev.clone(), cat.clone(), target_s.clone(), detail.clone()];
        let legacy_key = legacy_row_alert_key(&row);
        let key = ev["key"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| legacy_key.clone());
        let vk = infer_verdict_kind(&sev, &cat, &detail);
        let legacy_v1_task = crate::task_core::is_legacy_v1_task_finding(&cat, &detail);
        raw.push(RawAlertCandidate {
            alert: UnifiedAlert {
                key: key.clone(),
                alert_id: key,
                scan_id: None,
                time: ev["time"].as_str().unwrap_or("").to_string(),
                source_mode: "events".into(),
                scope: "historical".into(),
                verdict_kind: vk,
                severity: sev,
                category: cat,
                target: target_s,
                reason: detail.clone(),
                why_flagged: detail,
                sha256: None,
                rule_digest: None,
                classifier_version: if legacy_v1_task {
                    1
                } else {
                    crate::task_core::TASK_CLASSIFIER_VERSION
                },
                legacy_v1_superseded_candidate: legacy_v1_task,
                row,
                dismissed: false,
            },
            legacy_keys: vec![legacy_key],
        });
    }

    raw
}

/// Shared unified alert collector used across CLI, MCP, and desktop dashboard.
///
/// Key guarantees:
/// 1. One canonical identity (`alert_id`) per finding occurrence across reports & history.
/// 2. Deduplicates occurrences **BEFORE** filtering by dismissal state, so dismissing a
///    `latest` alert NEVER exposes its `alert_history.json` copy under a second ID.
/// 3. Reconciles legacy v3.3.1 saved dismissal IDs (64-hex row hashes) into canonical IDs
///    while preserving genuine separate recurrences across subsequent scans.
pub fn list_unified_alerts(data_dir: &Path, include_dismissed: bool) -> UnifiedAlertsView {
    let mut dismissed: BTreeMap<String, String> =
        crate::data_root::read_typed_in(data_dir, DISMISSED_ALERTS_FILE).unwrap_or_default();
    let scoped_fps = load_scoped_false_positives(data_dir);
    let history = load_alert_history(data_dir);

    let raw_candidates = collect_raw_alert_candidates(data_dir, &scoped_fps, &history);

    // Step 1: DEDUPLICATE BEFORE FILTERING BY DISMISSED
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_scan_occ: std::collections::HashSet<(String, String, String, String)> =
        std::collections::HashSet::new();
    let mut deduped: Vec<RawAlertCandidate> = Vec::new();

    for cand in raw_candidates {
        if !seen_ids.insert(cand.alert.alert_id.clone()) {
            continue;
        }
        if let Some(ref sid) = cand.alert.scan_id {
            if !sid.is_empty()
                && !seen_scan_occ.insert((
                    sid.clone(),
                    cand.alert.target.clone(),
                    cand.alert.category.clone(),
                    cand.alert.reason.clone(),
                ))
            {
                continue;
            }
        }
        deduped.push(cand);
    }

    // Step 2: Reconcile legacy saved dismissal keys -> canonical occurrence IDs
    let mut legacy_keys_to_prune: Vec<String> = Vec::new();
    let mut migrated_any = false;
    for cand in &mut deduped {
        if dismissed.contains_key(&cand.alert.alert_id) {
            cand.alert.dismissed = true;
            continue;
        }
        for lk in &cand.legacy_keys {
            if let Some(label) = dismissed.get(lk).cloned() {
                cand.alert.dismissed = true;
                dismissed.insert(cand.alert.alert_id.clone(), label);
                if lk != &cand.alert.alert_id && !legacy_keys_to_prune.contains(lk) {
                    legacy_keys_to_prune.push(lk.clone());
                }
                migrated_any = true;
                break;
            }
        }
    }
    if migrated_any {
        for lk in &legacy_keys_to_prune {
            dismissed.remove(lk);
        }
        let _ = crate::data_root::write_typed_in(data_dir, DISMISSED_ALERTS_FILE, &dismissed);
    }

    // Step 3: Compute consistent counts and apply dismissal filter AFTER deduplication
    let open_count = deduped.iter().filter(|c| !c.alert.dismissed).count();
    let dismissed_count = dismissed.len();

    let mut alerts = Vec::new();
    let mut latest_alerts = Vec::new();
    let mut historical_alerts = Vec::new();

    for cand in deduped {
        if cand.alert.dismissed && !include_dismissed {
            continue;
        }
        if cand.alert.scope == "latest" {
            latest_alerts.push(cand.alert.clone());
        } else {
            historical_alerts.push(cand.alert.clone());
        }
        alerts.push(cand.alert);
    }

    UnifiedAlertsView {
        alerts,
        latest_alerts,
        historical_alerts,
        open_count,
        dismissed_count,
        scoped_false_positives_count: scoped_fps.len(),
    }
}

/// Shared dashboard badge helper returning `(open_alert_count, dismissed_alert_count)`.
pub fn dashboard_alert_badge_counts(data_dir: &Path) -> (usize, usize) {
    let view = list_unified_alerts(data_dir, true);
    (view.open_count, view.dismissed_count)
}

/// Shared alert dismissal handler resolving legacy alias keys into the canonical occurrence ID.
pub fn dismiss_alert(
    data_dir: &Path,
    key: &str,
    label: &str,
) -> Result<(String, usize), io::Error> {
    let scoped_fps = load_scoped_false_positives(data_dir);
    let history = load_alert_history(data_dir);
    let raw = collect_raw_alert_candidates(data_dir, &scoped_fps, &history);
    let mut dismissed: BTreeMap<String, String> =
        crate::data_root::read_typed_in(data_dir, DISMISSED_ALERTS_FILE).unwrap_or_default();

    let matched = raw
        .iter()
        .find(|c| c.alert.alert_id == key || c.legacy_keys.iter().any(|lk| lk == key));
    let canonical_key = matched
        .map(|c| c.alert.alert_id.clone())
        .unwrap_or_else(|| key.to_string());

    if let Some(c) = matched {
        for lk in &c.legacy_keys {
            if lk != &canonical_key {
                dismissed.remove(lk);
            }
        }
    }
    dismissed.insert(canonical_key.clone(), label.to_string());
    crate::data_root::write_typed_in(data_dir, DISMISSED_ALERTS_FILE, &dismissed)?;
    update_history_alert_status(data_dir, &canonical_key, "dismissed");
    Ok((canonical_key, dismissed.len()))
}

/// Shared alert restoration handler removing canonical ID and any reconciled legacy alias keys.
pub fn restore_alert(data_dir: &Path, key: &str) -> Result<(String, bool), io::Error> {
    // Reconcile any legacy dismissed keys first
    let _ = list_unified_alerts(data_dir, true);
    let scoped_fps = load_scoped_false_positives(data_dir);
    let history = load_alert_history(data_dir);
    let raw = collect_raw_alert_candidates(data_dir, &scoped_fps, &history);
    let mut dismissed: BTreeMap<String, String> =
        crate::data_root::read_typed_in(data_dir, DISMISSED_ALERTS_FILE).unwrap_or_default();

    let matched = raw
        .iter()
        .find(|c| c.alert.alert_id == key || c.legacy_keys.iter().any(|lk| lk == key));
    let canonical_key = matched
        .map(|c| c.alert.alert_id.clone())
        .unwrap_or_else(|| key.to_string());

    let mut existed = dismissed.remove(&canonical_key).is_some();
    if key != canonical_key && dismissed.remove(key).is_some() {
        existed = true;
    }
    if let Some(c) = matched {
        for lk in &c.legacy_keys {
            if dismissed.remove(lk).is_some() {
                existed = true;
            }
        }
    }
    crate::data_root::write_typed_in(data_dir, DISMISSED_ALERTS_FILE, &dismissed)?;
    if existed {
        update_history_alert_status(data_dir, &canonical_key, "open");
    }
    Ok((canonical_key, existed))
}

fn update_history_alert_status(data_dir: &Path, alert_id: &str, new_status: &str) {
    let _fl = acquire_file_lock(data_dir, "alert_history", 5_000);
    let mut hist = load_alert_history(data_dir);
    let mut changed = false;
    for h in &mut hist {
        if h.alert_id == alert_id && h.status != new_status {
            h.status = new_status.to_string();
            changed = true;
        }
    }
    if changed {
        let _ = crate::data_root::write_typed_in(data_dir, ALERT_HISTORY_FILE, &hist);
    }
}

fn path_is_excluded(path: &Path, exclusions: &[PathBuf]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let norm = normalize_scope_path(&path.to_string_lossy());
    for ex in exclusions {
        let ex_norm = normalize_scope_path(&ex.to_string_lossy());
        if ex_norm.is_empty() {
            continue;
        }
        if norm == ex_norm || norm.starts_with(&format!("{ex_norm}/")) {
            return true;
        }
    }
    false
}

fn collect_targets(
    root: &Path,
    depth: usize,
    max_depth: usize,
    exclusions: &[PathBuf],
    out: &mut Vec<(PathBuf, u64, u64)>,
    skipped: &mut u64,
    errors: &mut u64,
    token: &CancelToken,
) {
    if token.is_cancelled() {
        return;
    }
    if path_is_excluded(root, exclusions) {
        *skipped += 1;
        return;
    }
    if depth > max_depth {
        *skipped += 1;
        return;
    }
    let Ok(meta) = fs::symlink_metadata(root) else {
        *errors += 1;
        return;
    };
    if !is_regular_path(&meta) {
        *skipped += 1;
        return;
    }
    if meta.is_file() {
        if is_private_path(root) {
            *skipped += 1;
            return;
        }
        out.push((root.to_path_buf(), meta.len(), file_mtime_ns(&meta)));
        return;
    }
    if meta.is_dir() {
        let Ok(entries) = fs::read_dir(root) else {
            *errors += 1;
            return;
        };
        for entry in entries {
            if token.is_cancelled() {
                return;
            }
            let Ok(entry) = entry else {
                *errors += 1;
                continue;
            };
            collect_targets(
                &entry.path(),
                depth + 1,
                max_depth,
                exclusions,
                out,
                skipped,
                errors,
                token,
            );
        }
    }
}

/// Run a full cross-platform folder/file scan using `RuleSnapshot` + `CleanCacheV2`,
/// honoring cancellation and persisting only verifiably clean entries bound to `rule_digest`.
pub fn scan_path_with_cache(
    target: &Path,
    data_dir: &Path,
    settings: RuleSnapshotSettings,
    cancel: Arc<AtomicBool>,
    progress_cb: Option<&(dyn Fn(u64, u64, u64, &str) + Sync)>,
) -> io::Result<FolderScanSummary> {
    scan_path_with_cache_and_cancel_file(target, data_dir, settings, cancel, None, progress_cb)
}

/// Run a full cross-platform folder/file scan with BOTH in-process `AtomicBool` AND
/// cross-process cancel-flag file polling across traversal, queueing, chunked hashing,
/// and archive expansion. Never persists clean-cache entries from a cancelled scan.
pub fn scan_path_with_cache_and_cancel_file(
    target: &Path,
    data_dir: &Path,
    settings: RuleSnapshotSettings,
    cancel: Arc<AtomicBool>,
    cancel_flag_file: Option<&Path>,
    progress_cb: Option<&(dyn Fn(u64, u64, u64, &str) + Sync)>,
) -> io::Result<FolderScanSummary> {
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Scan target does not exist: {}", target.display()),
        ));
    }
    let start = Instant::now();
    let token = CancelToken::with_flag_file(cancel.clone(), cancel_flag_file.map(PathBuf::from));
    let snap = RuleSnapshot::load_for_data_dir(data_dir, settings);
    let mut cache = if snap.settings.clean_cache_enabled {
        CleanCacheV2::load_from(data_dir)
    } else {
        CleanCacheV2::default()
    };
    let patterns = PatternEngine::new();
    let scoped_fps = load_scoped_false_positives(data_dir);
    let exclusion_paths: Vec<PathBuf> = snap
        .settings
        .exclusions
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .collect();

    let effective_max_depth = snap.settings.max_depth.clamp(1, 64);
    let mut candidates = Vec::new();
    let mut skipped = 0u64;
    let mut walk_errors = 0u64;
    if !token.is_cancelled_now() {
        collect_targets(
            target,
            0,
            effective_max_depth as usize,
            &exclusion_paths,
            &mut candidates,
            &mut skipped,
            &mut walk_errors,
            &token,
        );
    }

    let total_files = candidates.len() as u64;
    let mut to_scan = Vec::new();
    let mut cache_hits = 0u64;

    for (p, sz, mtime) in candidates {
        if token.is_cancelled() {
            break;
        }
        if snap.settings.clean_cache_enabled
            && sz <= snap.settings.max_file_bytes
            && cache.is_clean_hit(&p, sz, mtime, &snap.rule_digest)
        {
            cache_hits += 1;
        } else {
            to_scan.push((p, sz, mtime));
        }
    }

    let done_counter = AtomicU64::new(cache_hits);
    let run_scan_batch = || -> Vec<SingleFileOutcome> {
        to_scan
            .par_iter()
            .map(|(p, sz, mtime)| {
                if token.is_cancelled() {
                    return SingleFileOutcome {
                        path: p.to_path_buf(),
                        size: *sz,
                        mtime_ns: *mtime,
                        cancelled: true,
                        clean: false,
                        ..Default::default()
                    };
                }
                let res = scan_single_file_with_token(p, *sz, *mtime, &snap, &patterns, &token);
                let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(cb) = progress_cb {
                    if done % 8 == 0 || done == total_files || res.cancelled {
                        cb(done, total_files, cache_hits, &p.to_string_lossy());
                    }
                }
                res
            })
            .collect()
    };

    let effective_workers = snap.settings.worker_threads.min(32);
    let outcomes: Vec<SingleFileOutcome> = if token.is_cancelled_now() {
        Vec::new()
    } else if effective_workers > 0 {
        match rayon::ThreadPoolBuilder::new()
            .num_threads(effective_workers as usize)
            .build()
        {
            Ok(pool) => pool.install(run_scan_batch),
            Err(_) => run_scan_batch(),
        }
    } else {
        run_scan_batch()
    };

    let mut files_hashed = 0u64;
    let mut bytes_hashed = 0u64;
    let mut archive_entries = 0u64;
    let mut expanded_bytes = 0u64;
    let mut errors = walk_errors;
    let mut files_locked = 0u64;
    let mut partial = 0u64;
    let mut findings = Vec::new();
    let mut any_cancelled = token.is_cancelled_now();

    for o in outcomes {
        if o.cancelled {
            any_cancelled = true;
            continue;
        }
        if o.skipped {
            skipped += 1;
            continue;
        }
        if o.locked {
            files_locked += 1;
        }
        if o.hashed {
            files_hashed += 1;
        }
        bytes_hashed += o.bytes;
        archive_entries += o.inner;
        expanded_bytes += o.expanded;
        errors += o.errors;
        partial += o.partial;

        if !any_cancelled && snap.settings.clean_cache_enabled && o.is_verifiably_clean() {
            cache.record_clean(&o.path, o.size, o.mtime_ns, &snap.rule_digest);
        }
        // Filter findings suppressed by an active scoped false positive (exact SHA-256 + path + finding scope)
        for f in o.findings {
            let vk = if f.verdict_kind.is_empty() {
                infer_verdict_kind(&f.severity, &f.category, &f.reason)
            } else {
                f.verdict_kind.clone()
            };
            if !is_scoped_false_positive(&scoped_fps, f.sha256.as_deref(), &f.target, &vk) {
                findings.push(f);
            }
        }
    }

    // Never persist cache updates from an unfinished/cancelled scan or when cache is disabled.
    if !any_cancelled && snap.settings.clean_cache_enabled {
        let _ = cache.save_merged_with_limits(
            data_dir,
            &snap.rule_digest,
            snap.settings.clean_cache_max_entries,
            snap.settings.auto_retire_obsolete_cache,
        );
    }

    findings.sort_by_key(|f| match f.severity.as_str() {
        "Match" => 0,
        "Review" => 1,
        "Change" => 2,
        _ => 3,
    });

    let matches = findings.iter().filter(|f| f.severity == "Match").count() as u64;
    let reviews = findings.iter().filter(|f| f.severity == "Review").count() as u64;
    let coverage_status = if any_cancelled {
        "cancelled".to_string()
    } else if files_locked > 0 || errors > 0 || partial > 0 {
        "partial".to_string()
    } else {
        "complete".to_string()
    };
    let retry_hint = if files_locked > 0 {
        Some(format!(
            "{files_locked} file(s) were locked or denied by another process and were NOT marked clean; close the owning application manually and re-run to complete coverage."
        ))
    } else {
        None
    };

    let scan_id = next_scan_id();
    assign_canonical_alert_ids(&scan_id, &mut findings);
    append_scan_alerts_to_history(data_dir, &scan_id, "folder_scan", &findings);

    let reports_dir = data_dir.join("Reports");
    let _ = fs::create_dir_all(&reports_dir);
    let legacy_findings: Vec<[String; 4]> = findings
        .iter()
        .map(|f| {
            [
                f.severity.clone(),
                f.category.clone(),
                f.target.clone(),
                f.reason.clone(),
            ]
        })
        .collect();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let report_json = serde_json::json!({
        "scan_id": scan_id,
        "mode": "folder",
        "when": crate::data_root::now_iso_utc(),
        "count": snap.total_rules(),
        "rule_digest": snap.rule_digest,
        "engine_version": SCAN_ENGINE_VERSION,
        "app_version": APP_VERSION,
        "target": target.to_string_lossy(),
        "cancelled": any_cancelled,
        "coverage_status": coverage_status,
        "retry_hint": retry_hint,
        "findings": legacy_findings,
        "structured_findings": findings,
        "profiles": [],
        "stats": [
            ["File matches", matches],
            ["Review", reviews],
            ["Changes", 0],
            ["Files hashed", files_hashed],
            ["Cache hits", cache_hits],
            ["Files locked", files_locked]
        ],
        "metrics": [
            format!("{:.2} s elapsed", elapsed_ms as f64 / 1000.0),
            format!("{files_hashed} hashed · {cache_hits} cached · {files_locked} locked")
        ],
        "counts": {
            "files_seen": total_files,
            "files_hashed": files_hashed,
            "cache_hits": cache_hits,
            "files_locked": files_locked,
            "errors": errors,
            "denied": files_locked,
            "partial": partial,
            "skipped": skipped,
            "omitted": 0
        }
    });
    {
        let _fl = crate::data_root::acquire_file_lock(data_dir, "scan_reports", 5_000);
        let _ = write_json_in(data_dir, "Reports/folder.json", &report_json);
    }

    Ok(FolderScanSummary {
        target: target.to_string_lossy().into_owned(),
        rules_loaded: snap.total_rules(),
        rule_digest: snap.rule_digest,
        engine_version: SCAN_ENGINE_VERSION.into(),
        app_version: APP_VERSION.into(),
        files_seen: total_files,
        files_hashed,
        cache_hits,
        bytes_hashed,
        archive_entries,
        expanded_bytes,
        matches,
        reviews,
        skipped,
        files_locked,
        errors,
        partial,
        coverage_status,
        retry_hint,
        effective_max_depth,
        effective_worker_threads: effective_workers,
        clean_cache_enabled: snap.settings.clean_cache_enabled,
        cancelled: any_cancelled,
        elapsed_ms,
        findings,
    })
}

/// Produce a summary map of current signature status for UI/CLI/MCP.
pub fn signature_status(data_dir: &Path) -> BTreeMap<String, serde_json::Value> {
    let snap = RuleSnapshot::load_for_data_dir(data_dir, RuleSnapshotSettings::default());
    let mut m = BTreeMap::new();
    m.insert(
        "builtin_count".into(),
        serde_json::json!(snap.builtin_count),
    );
    m.insert("imported_count".into(), serde_json::json!(snap.extra_count));
    m.insert("total_rules".into(), serde_json::json!(snap.total_rules()));
    m.insert("rule_digest".into(), serde_json::json!(snap.rule_digest));
    m.insert(
        "engine_version".into(),
        serde_json::json!(SCAN_ENGINE_VERSION),
    );
    m.insert(
        "cache_entries".into(),
        serde_json::json!(CleanCacheV2::entry_count_in(data_dir)),
    );
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn temp_dir(label: &str) -> PathBuf {
        let p = env::temp_dir().join(format!(
            "rustyscan_scancore_{label}_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn legacy_count_fingerprint_collides_but_v32_content_digest_does_not() {
        let builtin = HashMap::new();
        let hash_a = hex::encode(Sha256::digest(b"harmless fixture alpha"));
        let hash_b = hex::encode(Sha256::digest(b"different harmless entry beta"));
        let extra_a = parse_list(&format!("{hash_a}:*:FixtureMatchA")).unwrap();
        let extra_b = parse_list(&format!("{hash_b}:*:FixtureNonMatchB")).unwrap();

        // Reproduce the exact v3.1.0 bug: counts were equal so v3-{db}-{extra} collided!
        let old_v31_a = format!("v3-{}-{}", builtin.len(), extra_a.len());
        let old_v31_b = format!("v3-{}-{}", builtin.len(), extra_b.len());
        assert_eq!(old_v31_a, old_v31_b, "v3.1 count formula collided");

        // v3.2.0 content digest MUST differ even when counts are identical!
        let settings = RuleSnapshotSettings::default();
        let dig_a = compute_rule_digest(&builtin, &extra_a, &settings);
        let dig_b = compute_rule_digest(&builtin, &extra_b, &settings);
        assert_ne!(dig_a, dig_b);
        assert!(dig_a.starts_with("v4:"));

        // Changing verdict-affecting settings MUST also change the digest.
        let mut settings_no_arch = settings.clone();
        settings_no_arch.archives_enabled = false;
        let dig_a_no_arch = compute_rule_digest(&builtin, &extra_a, &settings_no_arch);
        assert_ne!(dig_a, dig_a_no_arch);
    }

    #[test]
    fn same_count_signature_swap_never_returns_false_clean() {
        let root = temp_dir("swap");
        let data_dir = root.join("data");
        let scan_dir = root.join("fixtures");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();

        let fixture_path = scan_dir.join("harmless-fixture.txt");
        let payload = b"RustyScan harmless cache regression test fixture v3.2.0";
        fs::write(&fixture_path, payload).unwrap();

        let match_hash = hex::encode(Sha256::digest(payload));
        let other_hash = hex::encode(Sha256::digest(b"unrelated non-matching sample"));
        let list_matching = format!("{match_hash}:*:HarmlessFixtureRule\n");
        let list_non_matching = format!("{other_hash}:*:UnrelatedRule\n");

        let cancel = Arc::new(AtomicBool::new(false));

        // Step 1: Import 1-entry matching list -> scan finds match!
        let (cnt1, dig1) = import_signature_list(&data_dir, &list_matching).unwrap();
        assert_eq!(cnt1, 1);
        let r1 = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel.clone(),
            None,
        )
        .unwrap();
        assert_eq!(r1.matches, 1);
        assert_eq!(r1.files_hashed, 1);
        assert_eq!(r1.cache_hits, 0);
        assert_eq!(r1.rule_digest, dig1);

        // Step 2: Import DIFFERENT 1-entry non-matching list (same count = 1!) -> scan clean & cached.
        let (cnt2, dig2) = import_signature_list(&data_dir, &list_non_matching).unwrap();
        assert_eq!(cnt2, 1);
        assert_ne!(dig1, dig2);
        let r2 = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel.clone(),
            None,
        )
        .unwrap();
        assert_eq!(r2.matches, 0);
        assert_eq!(r2.files_hashed, 1);
        assert_eq!(r2.cache_hits, 0);

        // Confirm second run with same non-matching list hits cache cleanly.
        let r2_cached = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel.clone(),
            None,
        )
        .unwrap();
        assert_eq!(r2_cached.matches, 0);
        assert_eq!(r2_cached.files_hashed, 0);
        assert_eq!(r2_cached.cache_hits, 1);

        // Step 3: Restore original 1-entry matching list (same count = 1!) with NO manual cache reset!
        // Previously in v3.1.0, this reported 0 files hashed and 0 matches.
        let (cnt3, dig3) = import_signature_list(&data_dir, &list_matching).unwrap();
        assert_eq!(cnt3, 1);
        assert_eq!(dig3, dig1);

        let r3 = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel.clone(),
            None,
        )
        .unwrap();
        assert_eq!(
            r3.files_hashed, 1,
            "Must re-hash file when rule digest changes"
        );
        assert_eq!(r3.cache_hits, 0, "Must NOT use stale clean cache entry");
        assert_eq!(r3.matches, 1, "Must detect restored matching signature");

        // Step 4: Simulate restart (fresh load from disk) -> still detects match cleanly!
        let r4 = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel,
            None,
        )
        .unwrap();
        assert_eq!(r4.matches, 1);
        assert_eq!(r4.files_hashed, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_v1_cache_retired_and_invalid_import_rejected() {
        let root = temp_dir("legacy");
        let data_dir = root.join("data");
        let scan_dir = root.join("fixtures");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();

        let p = scan_dir.join("doc.txt");
        fs::write(&p, b"clean content").unwrap();
        let meta = fs::metadata(&p).unwrap();

        // Write a legacy v3.1.0 bare-map cache file (no schema_version field)
        let legacy_json = serde_json::json!({
            CleanCacheV2::norm_key(&p): {
                "size": meta.len(),
                "mtime_ns": file_mtime_ns(&meta),
                "db_fingerprint": "v3-3500-0"
            }
        });
        write_json_in(&data_dir, CACHE_FILE, &legacy_json).unwrap();

        let loaded = CleanCacheV2::load_from(&data_dir);
        assert_eq!(loaded.len(), 0, "Legacy v1 entries must be retired");
        assert_eq!(loaded.retired_legacy, 1);

        // Failed import must not corrupt or overwrite valid active rules
        let valid_hash = hex::encode(Sha256::digest(b"clean content"));
        import_signature_list(&data_dir, &format!("{valid_hash}:*:ValidRule")).unwrap();
        let bad = import_signature_list(&data_dir, "NOT_HEX:123:Broken");
        assert!(bad.is_err());

        // Active rule must still match
        let res = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        assert_eq!(res.matches, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skipped_cancelled_unreadable_and_partial_never_cached() {
        let root = temp_dir("never_cache");
        let data_dir = root.join("data");
        let scan_dir = root.join("fixtures");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();

        let big = scan_dir.join("big.bin");
        fs::write(&big, vec![0x41u8; 2048]).unwrap();

        // 1. Skipped by max_file_bytes
        let mut small_limit = RuleSnapshotSettings::default();
        small_limit.max_file_bytes = 512;
        let r_skip = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            small_limit,
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        assert_eq!(r_skip.skipped, 1);
        assert_eq!(CleanCacheV2::entry_count_in(&data_dir), 0);

        // 2. Cancelled scan must never cache
        let cancel_true = Arc::new(AtomicBool::new(true));
        let r_cancel = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            cancel_true,
            None,
        )
        .unwrap();
        assert!(r_cancel.cancelled);
        assert_eq!(CleanCacheV2::entry_count_in(&data_dir), 0);

        // 3. Corrupt ZIP (partial archive error) must never cache
        let bad_zip = scan_dir.join("corrupt.zip");
        fs::write(&bad_zip, b"PK\x03\x04not-a-valid-zip-stream").unwrap();
        let _ = fs::remove_file(&big);
        let r_partial = scan_path_with_cache(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        assert!(r_partial.partial >= 1);
        assert_eq!(CleanCacheV2::entry_count_in(&data_dir), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_cache_writes_remain_valid_and_merged() {
        let root = temp_dir("concurrent");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let digest = "v4:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        let handles: Vec<_> = (0..6)
            .map(|i| {
                let d = data_dir.clone();
                std::thread::spawn(move || {
                    let mut c = CleanCacheV2::load_from(&d);
                    for j in 0..20 {
                        c.record_clean(
                            Path::new(&format!("/tmp/worker_{i}_file_{j}.txt")),
                            100 + j,
                            1000 + j,
                            digest,
                        );
                    }
                    c.save_merged(&d, digest).unwrap();
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        let final_cache = CleanCacheV2::load_from(&data_dir);
        assert_eq!(final_cache.len(), 120);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cooperative_cancel_flag_file_aborts_mid_scan_and_caches_nothing() {
        let root = temp_dir("coop_cancel");
        let data_dir = root.join("data");
        let scan_dir = root.join("fixtures");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();

        // Create 120 files so progress callback fires deterministically mid-scan
        let payload = vec![b'Z'; 4096];
        for i in 0..120 {
            fs::write(scan_dir.join(format!("item_{i:04}.bin")), &payload).unwrap();
        }

        let cancel_flag = data_dir.join("cancel_job_sync.flag");
        let cancel_flag_cb = cancel_flag.clone();
        let triggered = AtomicBool::new(false);

        let summary = scan_path_with_cache_and_cancel_file(
            &scan_dir,
            &data_dir,
            RuleSnapshotSettings::default(),
            Arc::new(AtomicBool::new(false)),
            Some(&cancel_flag),
            Some(&move |done, _total, _hits, _cur| {
                if done >= 8 && !triggered.swap(true, Ordering::SeqCst) {
                    let _ = fs::write(&cancel_flag_cb, b"1");
                }
            }),
        )
        .unwrap();

        assert!(
            summary.cancelled,
            "Cross-client cancel flag file written mid-scan MUST abort the scan"
        );
        assert!(
            summary.files_hashed < summary.files_seen,
            "Cancelled scan should stop early (hashed {} of {})",
            summary.files_hashed,
            summary.files_seen
        );
        assert_eq!(
            CleanCacheV2::entry_count_in(&data_dir),
            0,
            "Cancelled scan must never persist clean-cache entries"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
