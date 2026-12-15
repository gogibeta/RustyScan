use super::*;
use std::collections::HashSet;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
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
}
pub fn catalog() -> Value {
    serde_json::from_str(include_str!("../cleaners.json")).unwrap()
}
fn active() -> io::Result<HashSet<String>> {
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
            set.insert(
                String::from_utf16_lossy(&e.szExeFile)
                    .trim_end_matches('\0')
                    .to_lowercase(),
            );
            r = Process32NextW(h, &mut e)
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
fn wild(pattern: &str, s: &str) -> bool {
    if let Some((pre, suf)) = pattern.split_once('*') {
        s.starts_with(pre) && s.ends_with(suf)
    } else {
        pattern == s
    }
}
fn expand(rule: &str) -> Vec<PathBuf> {
    let mut seg = rule.split('/');
    let root = match seg.next().unwrap_or("").to_ascii_lowercase().as_str() {
        "%localappdata%" => home("LOCALAPPDATA"),
        "%appdata%" => home("APPDATA"),
        _ => return vec![],
    };
    let mut out = vec![root];
    for token in seg {
        if token.is_empty() || token == ".." || token == "." || token.contains(['\\', ':', '?']) {
            return vec![];
        }
        let mut next = vec![];
        for parent in out {
            if token.contains('*') {
                for p in names(&parent) {
                    if wild(&token.to_lowercase(), &file(&p).to_lowercase()) {
                        next.push(p)
                    }
                }
            } else {
                let p = parent.join(token);
                if fs::symlink_metadata(&p).is_ok_and(|m| normal(&m)) {
                    next.push(p)
                }
            }
        }
        out = next;
    }
    out
}
fn inspect(p: &Path, h: &mut Sha256, n: &mut u64, size: &mut u64, depth: u32) -> Option<()> {
    let m = fs::symlink_metadata(p).ok()?;
    if depth > 20 || !normal(&m) || *n > 200000 {
        return None;
    }
    if m.is_file() {
        if scan::private(p)
            || matches!(
                file(p).to_ascii_lowercase().as_str(),
                "bookmarks" | "prefs.js" | "preferences" | "secure preferences"
            )
        {
            return None;
        }
        *n += 1;
        *size += m.len();
        h.update(p.as_os_str().as_encoded_bytes());
        h.update(m.len().to_le_bytes());
        h.update(m.last_write_time().to_le_bytes());
    } else if m.is_dir() {
        for e in fs::read_dir(p).ok()? {
            inspect(&e.ok()?.path(), h, n, size, depth + 1)?
        }
    } else {
        return None;
    }
    Some(())
}
fn fingerprint(p: &Path) -> Option<(String, u64, u64)> {
    if !clean_path(p) {
        return None;
    }
    let (mut h, mut n, mut size) = (Sha256::new(), 0, 0);
    inspect(p, &mut h, &mut n, &mut size, 0)?;
    Some((hex::encode(h.finalize()), n, size))
}
fn policy(key: &str, p: &Path) -> Option<bool> {
    let n = file(p).to_lowercase();
    if !permitted(key) {
        return None;
    }
    let cat = key.split_once('.')?.1;
    if p.is_dir()
        && matches!(
            cat,
            "cache" | "ide_cache" | "gradle_cache" | "temporary_files"
        )
    {
        if [
            "gpucache",
            "shadercache",
            "grshadercache",
            "dawngraphitecache",
            "dawnwebgpucache",
            "graphitedawncache",
            "gpupersistentcache",
            "code cache",
            "shader-cache",
        ]
        .contains(&n.as_str())
        {
            return Some(true);
        }
        if [
            "cache",
            "cache2",
            "cacheddata",
            "mediacache",
            "media cache",
            "cache_data",
            "cache_storage",
            "caches",
            "jumplistcache",
            "component_crx_cache",
            "extensions_crx_cache",
            "cachewritableadoberoot",
            "cachedextensions",
            "cachedvsixs",
            "cachedextensionvsixs",
            "js cache",
            "webcache",
            "web cache",
        ]
        .contains(&n.as_str())
        {
            return Some(false);
        }
    }
    if p.is_dir()
        && cat == "crash_reports"
        && matches!(
            n.as_str(),
            "crash reports" | "crashpad" | "crashes" | "minidumps" | "crash dumps"
        )
    {
        return Some(false);
    }
    if p.is_file()
        && matches!(
            cat,
            "logs" | "debug_logs" | "log" | "tmp" | "temp" | "temporary_files" | "crash_reports"
        )
        && (n.ends_with(".log") || n.ends_with(".tmp") || n.ends_with(".dmp"))
        && age(&fs::metadata(p).ok()?) >= 14
    {
        return Some(false);
    }
    None
}
pub fn permitted(k: &str) -> bool {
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
            )
        )
}
fn locked(key: &str, rule: &Value, set: &HashSet<String>) -> bool {
    let app = key.split_once('.').unwrap().0;
    let busy = rule["exe"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|v| set.contains(&v.to_ascii_lowercase()));
    busy || match app {
        "firefox" => set.contains("firefox.exe"),
        "google_chrome" | "chromium" => set.contains("chrome.exe"),
        "brave" => set.contains("brave.exe"),
        "zen" => set.contains("zen.exe"),
        "vscode" => set.contains("code.exe") || set.contains("cursor.exe"),
        _ => false,
    }
}
pub fn preview() -> io::Result<Vec<Item>> {
    let set = active()?;
    let rules = catalog();
    let aliases = crate::browser::profile_labels();
    let mut seen = HashSet::new();
    let mut rows = vec![];
    for (key, rule) in rules.as_object().unwrap() {
        if !permitted(key) {
            continue;
        }
        let blocked = locked(key, rule, &set);
        let mut patterns = rule["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if key == "system.tmp" {
            patterns.push("%LocalAppData%/Temp/*.tmp")
        }
        for pat in patterns {
            for p in expand(pat) {
                let Some(generated) = policy(key, &p) else {
                    continue;
                };
                if !seen.insert(p.clone()) {
                    continue;
                }
                let Some((check, count, bytes)) = fingerprint(&p) else {
                    continue;
                };
                if count == 0 {
                    continue;
                }
                let safe =
                    generated && !blocked && rule["exe"].as_array().is_some_and(|v| !v.is_empty());
                rows.push(Item {
                    key: key.clone(),
                    label: format!(
                        "{} • {} • {}",
                        rule["name"].as_str().unwrap_or(key),
                        p.ancestors()
                            .find_map(|root| aliases.get(root))
                            .map(|s| s.as_str())
                            .unwrap_or("Shared"),
                        file(&p)
                    ),
                    p,
                    bytes,
                    count,
                    check,
                    blocked,
                    select: safe,
                    safe,
                })
            }
        }
    }
    rows.sort_by_key(|x| (!x.select, x.blocked, std::cmp::Reverse(x.bytes)));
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
pub fn apply(rows: Vec<Item>) -> Result<String, String> {
    use win::Win32::System::Com::*;
    let rules = catalog();
    let mut moved = 0;
    let mut skipped = 0;
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
    }
    for item in rows.iter().filter(|r| r.select && !r.blocked) {
        let p = &item.p;
        if !p.starts_with(home("LOCALAPPDATA")) && !p.starts_with(home("APPDATA"))
            || policy(&item.key, p).is_none()
            || !fingerprint(p).is_some_and(|(h, _, _)| h == item.check)
            || !active().is_ok_and(|set| !locked(&item.key, &rules[&item.key], &set))
            || recycle(p).is_err()
        {
            skipped += 1
        } else {
            moved += 1
        }
    }
    unsafe {
        CoUninitialize();
    }
    Ok(format!("Sent {moved} items to the Recycle Bin. Skipped {skipped} locked, changed or unavailable items."))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn built_in() {
        assert_eq!(catalog().as_object().unwrap().len(), 289);
        assert!(!permitted("brave.passwords"));
        assert!(expand("%APPDATA%/../Windows").is_empty());
        assert!(!permitted("firefox.cookies"));
    }
    #[test]
    fn changed() {
        let d = env::temp_dir().join(format!("RustyScanGuard{}", std::process::id()));
        fs::create_dir(&d).unwrap();
        let p = d.join("sample.tmp");
        fs::write(&p, b"a").unwrap();
        let a = fingerprint(&d).unwrap();
        fs::write(&p, b"changed").unwrap();
        assert_ne!(a, fingerprint(&d).unwrap());
        assert!(policy("system.tmp", &p).is_none());
        fs::remove_file(&p).unwrap();
        fs::remove_dir(&d).unwrap();
    }
}

pub fn footprints(rule: &Value) -> Vec<PathBuf> {
    let mut out = vec![];
    for pat in rule["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        for p in expand(pat) {
            if clean_path(&p) && !out.contains(&p) {
                out.push(p)
            }
            if out.len() >= 256 {
                return out;
            }
        }
    }
    out
}
#[cfg(test)]
#[test]
fn review_preview() {
    let list = preview().unwrap();
    for r in list.iter().filter(|x| x.select) {
        assert!(!r.blocked);
        assert_eq!(policy(&r.key, &r.p), Some(true));
        assert!(clean_path(&r.p))
    }
    println!(
        "{} items · {} preselected · {} active caches locked",
        list.len(),
        list.iter().filter(|x| x.select).count(),
        list.iter().filter(|x| x.blocked).count()
    );
}

#[cfg(test)]
#[test]
fn recycle_only_generated_fixture() {
    use win::Win32::System::Com::*;
    let p = env::temp_dir().join(format!(
        "RustyScan-safe-test-{}-{}.txt",
        std::process::id(),
        desktop::stamp()
    ));
    use io::Write;
    let mut f = fs::File::create_new(&p).unwrap();
    f.write_all(b"Disposable RustyScan recycle test, created by unit test")
        .unwrap();
    drop(f);
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
    }
    let result = recycle(&p);
    unsafe {
        CoUninitialize();
    }
    assert!(result.is_ok(), "{result:?}");
    assert!(!p.exists());
}
