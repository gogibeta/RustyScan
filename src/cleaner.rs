//! Windows desktop GUI adapter over the unified `RustyScan::cleanup_core` engine.
//!
//! Shares the exact same candidate discovery, 289-entry catalog, mixed-content purity
//! checks, exclusion/ancestor guards, and safety-tier eligibility policy as the headless
//! CLI (`rustyscanctl`) and MCP (`agent_core`) surfaces.

use super::*;
use std::collections::HashSet;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use RustyScan::cleanup_core::{self, CleanupPolicyContext, CleanupSafetyTier};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyTier {
    Safe,     // Pure, verified, regenerable app-owned cache; auto-selected when category enabled
    Moderate, // Optional caches, crash reports, logs, temp; manual opt-in only
    #[allow(dead_code)]
    Sensitive, // Backups, mixed-content folders, or protected stores; never auto-selected
}

impl SafetyTier {
    pub fn label(self) -> &'static str {
        match self {
            SafetyTier::Safe => "SAFE",
            SafetyTier::Moderate => "MODERATE",
            SafetyTier::Sensitive => "SENSITIVE",
        }
    }

    fn from_core(t: CleanupSafetyTier) -> Self {
        match t {
            CleanupSafetyTier::Safe => SafetyTier::Safe,
            CleanupSafetyTier::Moderate => SafetyTier::Moderate,
            CleanupSafetyTier::Sensitive | CleanupSafetyTier::Protected => SafetyTier::Sensitive,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Item {
    pub key: String,
    pub label: String,
    pub p: PathBuf,
    pub bytes: u64,
    pub count: u64,
    pub check: String,
    pub blocked: bool,
    pub select: bool,
    pub safe: bool,
    pub tier: SafetyTier,
    #[allow(dead_code)]
    pub scope: String,
    #[allow(dead_code)]
    pub reason: String,
}

pub fn catalog() -> Value {
    cleanup_core::catalog_json()
}

pub fn permitted(k: &str) -> bool {
    cleanup_core::permitted_category(k)
}

#[allow(dead_code)]
pub fn wild(pattern: &str, text: &str) -> bool {
    cleanup_core::wild_match(pattern, text)
}

fn active_exes() -> io::Result<HashSet<String>> {
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of_val(&e) as u32;
        let mut set = HashSet::new();
        let mut r = Process32FirstW(h, &mut e);
        while r != 0 {
            let exe = String::from_utf16_lossy(&e.szExeFile)
                .trim_end_matches('\0')
                .to_lowercase();
            if !exe.is_empty() {
                set.insert(exe);
            }
            r = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
        if set.is_empty() {
            return Err(io::Error::other("Cannot verify running apps"));
        }
        Ok(set)
    }
}

fn clean_path(p: &Path) -> bool {
    p.is_absolute()
        && p.ancestors()
            .all(|q| fs::symlink_metadata(q).is_ok_and(|m| normal(&m)))
}

fn current_policy_context() -> io::Result<CleanupPolicyContext> {
    let settings = RustyScan::settings_core::load_settings_in(&crate::desktop::data());
    let mut ctx = CleanupPolicyContext::from_settings(&settings, None, &[]);
    ctx.running_exes = active_exes()?;
    Ok(ctx)
}

/// Preview cleanup candidates via the shared `cleanup_core` host catalog engine,
/// honoring saved settings categories, exclusions, mixed-content purity, and running apps.
pub fn preview() -> io::Result<Vec<Item>> {
    let ctx = current_policy_context()?;
    let res = cleanup_core::preview_windows_host_catalog(&ctx);
    let rows = res
        .items
        .into_iter()
        .map(|c| {
            let tier = SafetyTier::from_core(c.tier);
            let safe = c.tier == CleanupSafetyTier::Safe
                && !c.blocked
                && !c.mixed_content
                && !c.locked_or_active;
            Item {
                key: c.key,
                label: c.label,
                p: PathBuf::from(c.path),
                bytes: c.bytes,
                count: c.file_count,
                check: c.state_fingerprint,
                blocked: c.blocked,
                select: c.preselected,
                safe,
                tier,
                scope: c.scope,
                reason: c.reason,
            }
        })
        .collect();
    Ok(rows)
}

fn recycle(p: &Path) -> Result<(), String> {
    use win::{
        core::PCWSTR,
        Win32::{System::Com::*, UI::Shell::*},
    };
    unsafe {
        let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| e.to_string())?;
        op.SetOperationFlags(
            FOFX_RECYCLEONDELETE | FOFX_ADDUNDORECORD | FOF_ALLOWUNDO | FOF_SILENT | FOF_NOERRORUI,
        )
        .map_err(|e| e.to_string())?;
        let item: IShellItem =
            SHCreateItemFromParsingName(PCWSTR(wide(p.as_os_str()).as_ptr()), None)
                .map_err(|e| e.to_string())?;
        op.DeleteItem(&item, None).map_err(|e| e.to_string())?;
        op.PerformOperations().map_err(|e| e.to_string())?;
        if op
            .GetAnyOperationsAborted()
            .map_err(|e| e.to_string())?
            .as_bool()
            || p.exists()
        {
            return Err("Shell skipped item".into());
        }
    }
    Ok(())
}

fn is_under_allowed_root(p: &Path) -> bool {
    let allowed = [
        env::var_os("LOCALAPPDATA"),
        env::var_os("APPDATA"),
        env::var_os("TEMP"),
        env::var_os("USERPROFILE"),
        env::var_os("ProgramData"),
    ];
    allowed
        .into_iter()
        .flatten()
        .map(PathBuf::from)
        .any(|root| p.starts_with(root))
}

/// Apply cleanup using the shared `cleanup_core` execution revalidation checks
/// (exclusions + ancestor guard, purity, lock/busy state, fingerprint/size match)
/// and Windows Recycle Bin by default.
pub fn apply(rows: Vec<Item>, permanent: bool) -> Result<String, String> {
    use win::Win32::System::Com::*;
    let ctx = current_policy_context().map_err(|e| e.to_string())?;
    let mut moved = 0u64;
    let mut freed = 0u64;
    let mut skipped = 0u64;
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
    }
    let mut ldb_cache = cleanup_core::LevelDbDirCache::new();
    for item in rows.iter().filter(|r| r.select && !r.blocked) {
        let p = &item.p;
        let recheck = cleanup_core::classify_target_with_policy_cached(
            p,
            Some(&item.key),
            &ctx,
            &mut ldb_cache,
        );
        let purity_ok = if p.is_dir()
            && recheck
                .as_ref()
                .is_some_and(|rc| rc.category != "crash_reports")
        {
            cleanup_core::inspect_directory_purity_cached(
                p,
                cleanup_core::CacheFamily::from_dir_path(p),
                &ctx.excluded_paths,
                0,
                &mut ldb_cache,
            )
            .is_ok()
        } else {
            true
        };
        let still_valid = clean_path(p)
            && !cleanup_core::is_protected_user_store_cached(p, &mut ldb_cache)
            && is_under_allowed_root(p)
            && !cleanup_core::path_conflicts_with_exclusions(p, &ctx.excluded_paths)
            && !cleanup_core::is_app_busy(&item.key, None, &ctx.running_exes)
            && purity_ok
            && recheck.is_some_and(|rc| !rc.blocked && !rc.mixed_content && !rc.locked_or_active)
            && cleanup_core::fingerprint_tree_cached(p, &mut ldb_cache)
                .is_some_and(|(h, _, sz)| h == item.check && sz == item.bytes);

        if !still_valid {
            skipped += 1;
            continue;
        }
        let ok = if permanent {
            if p.is_dir() {
                fs::remove_dir_all(p).is_ok()
            } else {
                fs::remove_file(p).is_ok()
            }
        } else {
            recycle(p).is_ok()
        };
        if ok {
            moved += 1;
            freed += item.bytes;
        } else {
            skipped += 1;
        }
    }
    unsafe {
        CoUninitialize();
    }
    let verb = if permanent {
        "Permanently removed"
    } else {
        "Sent to Recycle Bin"
    };
    Ok(format!(
        "{verb}: {moved} locations ({}). Skipped {skipped} locked, excluded, or changed items.",
        fmtbytes(freed)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_wildcard_glob_works() {
        assert!(wild("*cache*", "gpucache"));
        assert!(wild("thumbcache_*.db", "thumbcache_256.db"));
        assert!(wild("*.log.*", "app.log.1"));
        assert!(wild("a?c*z", "abchelloz"));
        assert!(!wild("*.tmp", "file.txt"));
    }

    #[test]
    fn built_in_safety() {
        assert_eq!(catalog().as_object().unwrap().len(), 289);
        assert!(!permitted("brave.passwords"));
        assert!(!permitted("firefox.cookies"));
        assert!(permitted("windows.thumbnails"));
        assert!(permitted("windows.shader_cache"));
    }

    #[test]
    fn review_preview_safety_invariants() {
        let list = preview().unwrap();
        for r in list.iter().filter(|x| x.select) {
            assert!(!r.blocked);
            assert!(r.safe);
            assert_eq!(r.tier, SafetyTier::Safe);
            assert!(clean_path(&r.p));
        }
    }
}
