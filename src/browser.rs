use super::*;
fn fmt_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(90).collect()
}
fn json_string(j: &Value, k: &str) -> String {
    j.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}
pub(crate) fn categories(name: &str, permissions: &[String]) -> Option<&'static str> {
    let low = name.to_lowercase();
    if permissions.iter().any(|p| p == "proxy")
        || ["vpn", "oxylabs", "proxy switcher", "urnetwork"]
            .iter()
            .any(|p| low.contains(p))
    {
        Some("VPN or proxy capability. Installation does not show whether traffic is routed.")
    } else if permissions.iter().any(|p| p == "debugger") {
        Some("Debugger access requested. Confirm this extension is trusted.")
    } else if permissions.iter().any(|p| p == "nativeMessaging")
        && permissions
            .iter()
            .any(|p| p == "<all_urls>" || p == "*://*/*")
    {
        Some("Broad website access and native messaging requested. Check the publisher.")
    } else {
        None
    }
}
pub(crate) fn manifest_name(dir: &Path, m: &Value) -> String {
    let name = json_string(m, "name");
    if let Some(msg) = name
        .strip_prefix("__MSG_")
        .and_then(|v| v.strip_suffix("__"))
    {
        for lang in ["en", "en_US", &json_string(m, "default_locale")] {
            if lang.is_empty()
                || !lang
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                continue;
            }
            if let Some(Value::Object(o)) =
                readjson(&dir.join("_locales").join(lang).join("messages.json"), MB)
            {
                for (k, v) in o {
                    if k.eq_ignore_ascii_case(msg) {
                        return json_string(&v, "message");
                    }
                }
            }
        }
    }
    name
}
#[derive(Default)]
struct Store {
    bytes: u64,
    old: u64,
    files: u64,
    retained: u64,
}
impl Audit {
    fn store(&mut self, p: &Path, stats: &mut Store, d: usize, cache: bool) {
        if !p.exists() {
            return;
        }
        if d > 18 {
            self.skips += 1;
            return;
        }
        if !fs::symlink_metadata(p).is_ok_and(|m| normal(&m)) {
            self.links += 1;
            return;
        }
        let Ok(children) = fs::read_dir(p) else {
            self.errors += 1;
            return;
        };
        for e in children {
            let Ok(e) = e else {
                self.errors += 1;
                continue;
            };
            let Ok(m) = e.metadata() else {
                self.errors += 1;
                continue;
            };
            if !normal(&m) {
                self.links += 1;
                continue;
            }
            if m.is_dir() {
                self.store(&e.path(), stats, d + 1, cache)
            } else if m.is_file() {
                if cache {
                    stats.files += 1;
                    stats.bytes += m.len();
                    if age(&m) >= 30 {
                        stats.old += m.len()
                    }
                    if !self.full {
                        self.files += 1;
                        if age(&m) < 2
                            && m.len() <= 8 * MB
                            && self.cache <= 300 * MB
                            && self.hashed < 5500
                        {
                            self.cache += m.len();
                            self.check_file(&e.path(), m.len(), false);
                        } else {
                            self.limited += 1
                        }
                    }
                } else {
                    stats.retained += m.len()
                }
            }
        }
    }
    fn addext(
        &mut self,
        id: &str,
        name: &str,
        v: &str,
        key: &str,
        perms: Vec<String>,
        raw: &[u8],
        state: &str,
    ) {
        self.ext += 1;
        let display = format!("{id} · {}", fmt_name(name));
        self.stamp(format!("Extension {id} · {key}"), raw);
        let warning = categories(name, &perms);
        self.note(
            if warning.is_some() && state != "Disabled" {
                "Review"
            } else {
                "Info"
            },
            "Extension",
            &display,
            &format!(
                "v{} · {}. {}",
                fmt_name(v),
                state,
                warning.unwrap_or("No selected permission flags.")
            ),
        );
    }
    fn profile(&mut self, browser: &str, name: &str, dir: &Path, cache: &Path, moz: bool) {
        let name = fmt_name(name);
        let id = format!("{browser} / {name}");
        let ext0 = self.ext;
        let mut stats = Store::default();
        let mut flags = Vec::new();
        if moz {
            let path = dir.join("extensions.json");
            if let Some(j) = readjson(&path, 5 * MB) {
                for item in j["addons"].as_array().into_iter().flatten() {
                    if item["type"] != "extension"
                        || item["isSystem"] == true
                        || item["isBuiltin"] == true
                    {
                        continue;
                    }
                    let name = json_string(&item["defaultLocale"], "name");
                    let key = json_string(item, "id");
                    let perms = ["permissions", "origins"]
                        .iter()
                        .flat_map(|k| item["userPermissions"][*k].as_array().into_iter().flatten())
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect::<Vec<_>>();
                    let v = json_string(item, "version");
                    let state = if item["active"] == true {
                        "Enabled"
                    } else {
                        "Disabled"
                    };
                    self.addext(
                        &id,
                        &name,
                        &v,
                        &key,
                        perms.clone(),
                        format!("{v}{perms:?}{state}").as_bytes(),
                        state,
                    );
                }
            } else if path.exists() {
                self.partial += 1
            }
            if let Some(data) = bounded(&dir.join("prefs.js"), 4 * MB) {
                for line in String::from_utf8_lossy(&data).lines() {
                    for (key, msg) in [
                        ("privacy.sanitize.sanitizeOnShutdown", "Clear on exit"),
                        ("places.history.enabled", "History"),
                        (
                            "datareporting.healthreport.uploadEnabled",
                            "Health data upload",
                        ),
                        ("browser.privatebrowsing.autostart", "Always private"),
                    ] {
                        if line.starts_with(&format!("user_pref(\"{key}\", "))
                            && (line.ends_with("true);") || line.ends_with("false);"))
                        {
                            flags.push(format!(
                                "{msg} {}",
                                if line.ends_with("true);") {
                                    "on"
                                } else {
                                    "off"
                                }
                            ))
                        }
                    }
                }
            }
        } else {
            for parent in names(&dir.join("Extensions")) {
                if !parent.is_dir() {
                    continue;
                }
                let mut versions = names(&parent);
                versions.sort();
                for app in versions.into_iter().rev() {
                    let path = app.join("manifest.json");
                    if !path.exists() {
                        continue;
                    }
                    let Some(raw) = bounded(&path, MB) else {
                        self.partial += 1;
                        continue;
                    };
                    let Ok(m) = serde_json::from_slice::<Value>(&raw) else {
                        self.partial += 1;
                        continue;
                    };
                    let perms = ["permissions", "optional_permissions", "host_permissions"]
                        .iter()
                        .flat_map(|k| m[*k].as_array().into_iter().flatten())
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    self.addext(
                        &id,
                        &manifest_name(&app, &m),
                        &json_string(&m, "version"),
                        &file(&parent),
                        perms,
                        &raw,
                        "On disk",
                    );
                    break;
                }
            }
            let pref = dir.join("Preferences");
            if let Some(j) = readjson(&pref, 3 * MB) {
                for (k, msg) in [
                    (
                        "/browser/clear_data/browsing_history",
                        "History deletion selection",
                    ),
                    ("/enable_do_not_track", "Do Not Track"),
                    ("/safebrowsing/enabled", "Safe Browsing"),
                    ("/browser/clear_data/cache", "Cache deletion selection"),
                ] {
                    if let Some(b) = j.pointer(k).and_then(Value::as_bool) {
                        flags.push(format!("{msg} {}", if b { "on" } else { "off" }))
                    }
                }
            } else if pref.exists() {
                self.partial += 1
            }
        }
        for k in if moz {
            vec!["cache2", "startupCache", "shader-cache"]
        } else {
            vec![
                "Cache",
                "Code Cache",
                "GPUCache",
                "Service Worker/CacheStorage",
            ]
        } {
            self.store(&cache.join(k), &mut stats, 0, true)
        }
        for k in if moz {
            vec!["storage/default"]
        } else {
            vec!["IndexedDB", "Local Storage", "Service Worker/Database"]
        } {
            self.store(&dir.join(k), &mut stats, 0, false)
        }
        for k in [
            "places.sqlite",
            "History",
            "Network/Cookies",
            "cookies.sqlite",
            "formhistory.sqlite",
        ] {
            if let Ok(m) = fs::symlink_metadata(dir.join(k)) {
                if normal(&m) {
                    stats.retained += m.len()
                }
            }
        }
        self.old += stats.old;
        self.stamp(
            format!("Profile {id} · {}", file(dir)),
            flags.join("|").as_bytes(),
        );
        if !flags.is_empty() {
            self.note("Info", "Privacy", &id, &flags.join(" · "))
        }
        self.profiles.push([
            browser.into(),
            name,
            (self.ext - ext0).to_string(),
            stats.bytes.to_string(),
            stats.old.to_string(),
            stats.retained.to_string(),
        ]);
    }
    pub fn browsers(&mut self) {
        let local = home("LOCALAPPDATA");
        let roaming = home("APPDATA");
        for (browser, suffix) in [
            ("Brave", "BraveSoftware/Brave-Browser"),
            ("Brave Beta", "BraveSoftware/Brave-Browser-Beta"),
            ("Brave Nightly", "BraveSoftware/Brave-Browser-Nightly"),
            ("Chrome", "Google/Chrome"),
            ("Chrome Beta", "Google/Chrome Beta"),
            ("Chrome Canary", "Google/Chrome SxS"),
            ("Chrome Testing", "Google/Chrome for Testing"),
            ("Chromium", "Chromium"),
            ("Helium", "imput/Helium"),
            ("Edge", "Microsoft/Edge"),
            ("Edge Beta", "Microsoft/Edge Beta"),
            ("Edge Dev", "Microsoft/Edge Dev"),
            ("Vivaldi", "Vivaldi"),
            ("Yandex", "Yandex/YandexBrowser"),
            ("Arc", "The Browser Company/Arc"),
        ] {
            let root = local.join(suffix).join("User Data");
            if !root.is_dir() {
                continue;
            }
            let state = readjson(&root.join("Local State"), 5 * MB).unwrap_or_default();
            for dir in names(&root) {
                if !dir.is_dir() {
                    continue;
                }
                let k = file(&dir);
                let v = &state["profile"]["info_cache"][&k];
                if v.is_null()
                    && (!dir.join("Preferences").is_file()
                        || matches!(k.as_str(), "System Profile" | "Guest Profile"))
                {
                    continue;
                }
                let mut name = json_string(v, "name");
                if name.is_empty() {
                    name = k
                }
                self.profile(browser, &name, &dir, &dir, false)
            }
        }
        for (browser, suffix) in [
            ("Opera", "Opera Software/Opera Stable"),
            ("Opera GX", "Opera Software/Opera GX Stable"),
        ] {
            let root = roaming.join(suffix);
            if !root.exists() {
                continue;
            }
            for dir in [root.clone(), root.join("Default")] {
                if dir.join("Preferences").is_file() {
                    self.profile(browser, "Default", &dir, &local.join(suffix), false);
                    break;
                }
            }
        }
        for (browser, suffix) in [
            ("Firefox", "Mozilla/Firefox"),
            ("Zen", "zen"),
            ("Waterfox", "Waterfox"),
            ("LibreWolf", "librewolf"),
            ("Floorp", "Floorp"),
        ] {
            let root = roaming.join(suffix);
            let mut map = HashMap::new();
            if let Some(ini) = bounded(&root.join("profiles.ini"), MB) {
                for sec in String::from_utf8_lossy(&ini)
                    .split('[')
                    .filter(|s| s.starts_with("Profile"))
                {
                    let get = |k: &str| {
                        sec.lines()
                            .find_map(|l| l.strip_prefix(k))
                            .map(str::to_string)
                    };
                    if let (Some(n), Some(p)) = (get("Name="), get("Path=")) {
                        map.insert(file(Path::new(&p)), n);
                    }
                }
            }
            for dir in names(&root.join("Profiles")) {
                if !dir.join("prefs.js").exists() && !dir.join("extensions.json").exists() {
                    continue;
                }
                let k = file(&dir);
                let n = map
                    .get(&k)
                    .map(|s| s.as_str())
                    .unwrap_or_else(|| k.split_once('.').map(|x| x.1).unwrap_or(&k));
                self.profile(
                    browser,
                    n,
                    &dir,
                    &local.join(suffix).join("Profiles").join(&k),
                    true,
                );
            }
        }
    }
}
#[test]
fn flags() {
    assert!(categories("Example", &["proxy".into()]).is_some());
    assert!(categories("Ordinary", &[]).is_none())
}

pub fn profile_labels() -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    for b in [
        "BraveSoftware/Brave-Browser",
        "Google/Chrome",
        "Microsoft/Edge",
        "Chromium",
        "Vivaldi",
        "imput/Helium",
        "Google/Chrome for Testing",
    ] {
        let root = home("LOCALAPPDATA").join(b).join("User Data");
        if let Some(v) = readjson(&root.join("Local State"), 5 * MB) {
            if let Some(o) = v["profile"]["info_cache"].as_object() {
                for (k, profile) in o {
                    let name = fmt_name(&json_string(profile, "name"));
                    if !name.is_empty() {
                        map.insert(root.join(k), name);
                    }
                }
            }
        }
    }
    for b in ["Mozilla/Firefox", "zen", "Waterfox", "librewolf"] {
        let path = home("APPDATA").join(b);
        if let Some(ini) = bounded(&path.join("profiles.ini"), MB) {
            for sec in String::from_utf8_lossy(&ini)
                .split('[')
                .filter(|s| s.starts_with("Profile"))
            {
                let get = |k: &str| {
                    sec.lines()
                        .find_map(|l| l.strip_prefix(k))
                        .map(str::to_string)
                };
                if let (Some(n), Some(p)) = (get("Name="), get("Path=")) {
                    for var in ["APPDATA", "LOCALAPPDATA"] {
                        map.insert(
                            home(var).join(b).join("Profiles").join(file(Path::new(&p))),
                            n.clone(),
                        );
                    }
                }
            }
        }
    }
    map
}
