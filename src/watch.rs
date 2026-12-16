use super::*;
use crate::desktop::*;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

fn locations() -> Vec<PathBuf> {
    let l = home("LOCALAPPDATA");
    let a = home("APPDATA");
    let mut list = vec![
        home("USERPROFILE").join("Downloads"),
        home("USERPROFILE").join("Desktop"),
        l.join("Programs"),
        a.join("Microsoft/Windows/Start Menu/Programs/Startup"),
        home("ProgramData").join("Microsoft/Windows/Start Menu/Programs/Startup"),
    ];
    let canary_dir = data().join("Canaries");
    if canary_dir.is_dir() {
        list.push(canary_dir);
    }
    for base in [
        "BraveSoftware/Brave-Browser",
        "BraveSoftware/Brave-Browser-Beta",
        "BraveSoftware/Brave-Browser-Nightly",
        "Google/Chrome",
        "Google/Chrome Beta",
        "Google/Chrome SxS",
        "Google/Chrome for Testing",
        "Chromium",
        "imput/Helium",
        "Microsoft/Edge",
        "Microsoft/Edge Beta",
        "Vivaldi",
        "Yandex/YandexBrowser",
    ] {
        let d = l.join(base).join("User Data");
        for p in names(&d) {
            let ex = p.join("Extensions");
            if ex.is_dir() {
                list.push(ex)
            }
        }
    }
    for b in ["Mozilla/Firefox", "zen", "librewolf", "Waterfox", "Floorp"] {
        for p in names(&a.join(b).join("Profiles")) {
            let ex = p.join("extensions");
            if ex.is_dir() {
                list.push(ex)
            }
        }
    }
    for b in [
        "Opera Software/Opera Stable/Extensions",
        "Opera Software/Opera GX Stable/Extensions",
        "Opera Software/Opera Stable/Default/Extensions",
        "Opera Software/Opera GX Stable/Default/Extensions",
    ] {
        list.push(a.join(b))
    }
    let extra = get("folders.json");
    for p in extra
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(12)
    {
        list.push(PathBuf::from(p))
    }
    list.retain(|d| d.is_dir() && fs::symlink_metadata(d).is_ok_and(|m| normal(&m)));
    list.sort();
    list.dedup();
    list
}

fn consider(p: &Path) -> bool {
    if honeypot::is_canary_path(p).is_some() {
        return true;
    }
    let n = file(p).to_ascii_lowercase();
    if n.starts_with("rustyscan") && p == exe() {
        return false;
    }
    if n.ends_with(".crdownload")
        || n.ends_with(".part")
        || n.ends_with(".tmp")
        || n.starts_with("~$")
        || n == "desktop.ini"
        || scan::private(p)
    {
        return false;
    }
    if p.ancestors()
        .any(|s| file(s).eq_ignore_ascii_case("extensions"))
    {
        return n == "manifest.json" || n.ends_with(".xpi") || n.ends_with(".crx");
    }
    if p.starts_with(home("LOCALAPPDATA").join("Programs")) {
        return n.ends_with(".exe") || n.ends_with(".msi");
    }
    true
}

fn extension(p: &Path) -> Option<String> {
    let n = file(p).to_ascii_lowercase();
    if n == "manifest.json" {
        let j = readjson(p, MB)?;
        if j["manifest_version"].is_null() {
            return None;
        }
        let name = browser::manifest_name(p.parent()?, &j);
        let perms = ["permissions", "optional_permissions", "host_permissions"]
            .iter()
            .flat_map(|k| j[*k].as_array().into_iter().flatten())
            .filter_map(|v| v.as_str().map(String::from))
            .collect::<Vec<_>>();
        return Some(format!(
            "{} · {}",
            name,
            browser::categories(&name, &perms)
                .unwrap_or("Extension installed or updated. Verify the publisher.")
        ));
    }
    if n.ends_with(".xpi") || n.ends_with(".crx") {
        return Some("Browser extension package added or updated.".into());
    }
    None
}

fn examine(a: &mut Audit, p: &Path, size: u64) -> Vec<Value> {
    if let Some(canary) = honeypot::is_canary_path(p) {
        let procs = honeypot::find_accessing_processes(p);
        let proc_desc = if procs.is_empty() {
            "Canary file touched or modified by an external process.".into()
        } else {
            let list: Vec<String> = procs
                .iter()
                .map(|(pid, path)| format!("PID {pid} ({path})"))
                .collect();
            format!("Canary '{}' accessed by: {}", canary.label, list.join(", "))
        };
        return vec![json!([
            "Match",
            "Canary Tripwire",
            p.to_string_lossy(),
            proc_desc
        ])];
    }

    let mut out = vec![];
    let label = p.to_string_lossy();
    let n = file(p).to_ascii_lowercase();
    let suspicious = scan::suspicious(&n) || n.contains('\u{202e}');
    let mut basic = extension(p);
    if basic.is_none()
        && [
            "exe", "msi", "msix", "scr", "bat", "cmd", "js", "ps1", "hta", "lnk", "vbs", "com",
            "dll", "pyd",
        ]
        .contains(&n.rsplit('.').next().unwrap_or(""))
    {
        basic = Some("New executable, installer or script. Check its source before opening.".into())
    }
    if ["exe", "dll", "msi", "msix", "scr"].contains(&n.rsplit('.').next().unwrap_or(""))
        && size <= 512 * MB
    {
        basic = Some(format!("New executable or installer. {}", trust(p)))
    }
    if suspicious {
        basic = Some("Unusual name or double extension. Check before opening.".into())
    }
    if size > 512 * MB {
        return vec![json!([
            "Review",
            "Limit",
            label,
            "Over 512 MiB. Run a manual file scan."
        ])];
    }
    a.findings.clear();
    a.used.clear();
    a.expanded = 0;
    a.errors = 0;
    a.partial = 0;
    a.check_file(p, size, true);
    for f in &a.findings {
        out.push(json!(f))
    }
    if a.errors + a.partial > 0 {
        out.push(json!([
            "Review",
            "Incomplete",
            label,
            "File was locked, unsupported or only partially readable. Scan again manually."
        ]))
    }
    if let Some(msg) = basic {
        let sig = fs::metadata(p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        out.push(json!([
            "Review",
            if n == "manifest.json" || n.ends_with(".xpi") || n.ends_with(".crx") {
                "Extension"
            } else {
                "Download"
            },
            label,
            msg,
            format!("{size}:{sig}")
        ]));
    }
    out
}

type Events = std::sync::mpsc::Receiver<PathBuf>;

fn listen(
    roots: &[PathBuf],
    drops: Arc<AtomicUsize>,
) -> io::Result<(RecommendedWatcher, Events, usize)> {
    let (tx, rx) = mpsc::sync_channel(2048);
    let mut w = notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
        let Ok(e) = ev else {
            drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if e.need_rescan() {
            drops.fetch_add(1, Ordering::Relaxed);
        }
        if e.kind.is_create() || e.kind.is_modify() || e.kind.is_access() {
            for p in e.paths {
                if consider(&p) && tx.try_send(p).is_err() {
                    drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    })
    .map_err(io::Error::other)?;
    let mut active = 0;
    for p in roots {
        if w.watch(p, RecursiveMode::Recursive).is_ok() {
            active += 1
        }
    }
    Ok((w, rx, active))
}

fn windows_snapshot() -> BTreeMap<String, String> {
    let mut a = Audit::default();
    a.windows();
    a.inventory
}

pub fn run() -> io::Result<()> {
    let mut a = Audit {
        dir: data().join("Reports"),
        ..Default::default()
    };
    a.load_db();
    let (tx, rx) = mpsc::channel::<tray::TrayNotice>();
    let mut mem_monitor = memory::BackgroundMemoryMonitor::new();
    thread::spawn(move || tray::serve(rx));
    let mut roots = locations();
    let mut base = windows_snapshot();
    let mut aliases = browser::profile_labels();
    let drops = Arc::new(AtomicUsize::new(0));
    let mut sub = listen(&roots, drops.clone())?;
    let mut log = get("events.json").as_array().cloned().unwrap_or_default();
    let mut pending = HashMap::<PathBuf, (Instant, u64)>::new();
    let mut scanned = 0u64;
    let mut tick = Instant::now() - Duration::from_secs(10);
    let mut refresh = Instant::now();
    let mut balloon = Instant::now() - Duration::from_secs(30);

    loop {
        if tick.elapsed().as_secs() >= 3 {
            if get("monitor.json") == false {
                break;
            }
            if let Some(ev) = mem_monitor.poll_if_due() {
                let _ = tx.send(tray::TrayNotice::memory(ev.summary));
            }
            put(
                "status.json",
                &json!({
                    "time": stamp(),
                    "active": true,
                    "watched": sub.2,
                    "requested": roots.len(),
                    "processed": scanned,
                    "lost": drops.load(Ordering::Relaxed),
                    "pending": pending.len(),
                    "rss_bytes": current_rss_bytes(),
                    "rule_digest": a.db_fingerprint,
                }),
            )?;
            tick = Instant::now();
        }
        if refresh.elapsed().as_secs() >= 45 {
            // Recompute content-based rule digest whenever extra signatures reload.
            if let Some(raw) = get("fingerprints.json").as_str() {
                if let Ok(parsed) = scan::parse_list(raw) {
                    a.extra = parsed;
                }
            } else {
                a.extra.clear();
            }
            a.recompute_rule_digest();
            let new = windows_snapshot();
            let mut changed = 0;
            for (name, digest) in &new {
                if base.get(name) == Some(digest) {
                    continue;
                }
                let row = json!([
                    "Change",
                    "Windows",
                    name,
                    "A Windows startup, task, service or privacy setting changed while the monitor was running. Verify recent installations.",
                    digest
                ]);
                let key = id(&row);
                if !ignored(&key) {
                    changed += 1
                }
                log.push(json!({"time": date(), "key": key, "row": row}));
                if log.len() > 300 {
                    log.remove(0);
                }
            }
            if new != base {
                put("events.json", &json!(&log))?;
            }
            if changed > 0 {
                let _ = tx.send(tray::TrayNotice::security(format!(
                    "{changed} Windows configuration changes. Open Alerts to review."
                )));
            }
            base = new;
            let next = locations();
            if next != roots {
                let new = listen(&next, drops.clone())?;
                sub = new;
                roots = next;
                aliases = browser::profile_labels();
            }
            refresh = Instant::now();
        }
        if let Ok(p) = sub.1.recv_timeout(Duration::from_millis(350)) {
            if honeypot::is_canary_path(&p).is_some() {
                let results = examine(&mut a, &p, 0);
                for row in results {
                    let key = id(&row);
                    let _ = tx.send(tray::TrayNotice::security(format!(
                        "CANARY TRIPWIRE — {}",
                        row[3].as_str().unwrap_or("")
                    )));
                    log.push(json!({"time": date(), "key": key, "row": row}));
                    if log.len() > 300 {
                        log.remove(0);
                    }
                    let _ = put("events.json", &json!(&log));
                }
            } else if pending.len() >= 1024 {
                drops.fetch_add(1, Ordering::Relaxed);
            } else {
                let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                pending.insert(p, (Instant::now(), len));
            }
        }
        let ready = pending
            .iter()
            .filter(|(_, t)| t.0.elapsed().as_millis() > 1400)
            .map(|(p, _)| p.clone())
            .take(12)
            .collect::<Vec<_>>();
        for p in ready {
            let (_, len) = pending.remove(&p).unwrap();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !m.is_file() || !normal(&m) || p.starts_with(data()) || p == exe() {
                continue;
            }
            if len != m.len() {
                pending.insert(p, (Instant::now(), m.len()));
                continue;
            }
            let results = examine(&mut a, &p, len);
            scanned += 1;
            for mut row in results {
                if let Some(alias) = p.ancestors().find_map(|k| aliases.get(k)) {
                    row[3] = json!(format!(
                        "Profile {} · {}",
                        alias,
                        row[3].as_str().unwrap_or("")
                    ))
                }
                let key = id(&row);
                if log.last().is_some_and(|x| x["key"] == key) {
                    continue;
                }
                if !ignored(&key) && (row[0] == "Match" || balloon.elapsed().as_secs() > 12) {
                    let _ = tx.send(tray::TrayNotice::security(format!(
                        "{} — {}",
                        file(&p),
                        row[3].as_str().unwrap_or("")
                    )));
                    balloon = Instant::now();
                }
                log.push(json!({"time": date(), "key": key, "row": row}));
                if log.len() > 300 {
                    log.remove(0);
                }
                put("events.json", &json!(&log))?;
            }
            if tick.elapsed().as_secs() >= 3 {
                break;
            }
        }
    }
    put("status.json", &json!({"active": false, "time": stamp()}))
}

pub fn trust(p: &Path) -> String {
    use windows_sys::Win32::Security::WinTrust::*;
    let path = wide(p.as_os_str());
    let mut input = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        ..Default::default()
    };
    let mut v = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut input },
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let code = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut guid,
            (&mut v as *mut WINTRUST_DATA).cast(),
        )
    };
    v.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut guid,
            (&mut v as *mut WINTRUST_DATA).cast(),
        );
    }
    match code as u32 {
        0 => "Signature verified locally.".into(),
        0x800B0100 => "Unsigned binary — verify source before opening.".into(),
        _ => format!("Signature unverified offline (0x{code:08X})."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_download_event() {
        let d = env::temp_dir().join(format!("RustyScanNotifyTest{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        let w = listen(std::slice::from_ref(&d), Arc::new(AtomicUsize::new(0))).unwrap();
        assert_eq!(w.2, 1);
        let p = d.join("test.pdf.exe");
        fs::write(&p, b"RustyScan harmless test").unwrap();
        let got = w.1.recv_timeout(Duration::from_secs(6)).unwrap();
        assert_eq!(got, p);
        let mut a = Audit::default();
        a.load_db();
        let hits = examine(&mut a, &p, 23);
        assert!(hits
            .iter()
            .any(|v| v[3].as_str().unwrap().contains("double extension")));
        drop(w);
        let _ = fs::remove_file(p);
        let _ = fs::remove_dir(d);
    }

    #[test]
    fn manifest_permissions() {
        let p = env::temp_dir().join(format!("RustyScanMock{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        let f = p.join("manifest.json");
        fs::write(
            &f,
            br#"{"name":"Test","manifest_version":3,"permissions":["proxy"]}"#,
        )
        .unwrap();
        assert!(extension(&f).unwrap().contains("proxy"));
        let _ = fs::remove_file(f);
        let _ = fs::remove_dir(p);
    }

    #[test]
    fn verify_unsigned() {
        assert!(!trust(&exe()).starts_with("Signature verified"));
    }
}
