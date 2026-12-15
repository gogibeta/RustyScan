#![windows_subsystem = "windows"]
#![allow(non_snake_case)]
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    env, fs,
    io::{self, Read},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{ProcessStatus::*, Threading::*},
};
mod browser;
mod cleaner;
mod desktop;
mod hold;
mod install;
mod report;
mod scan;
mod tray;
mod ui;
mod watch;
mod windows;
const MB: u64 = 1 << 20;
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}
fn home(var: &str) -> PathBuf {
    PathBuf::from(env::var_os(var).expect("missing Windows environment path"))
}
fn fmtbytes(n: u64) -> String {
    if n >= 1024 * MB {
        format!("{:.2} GiB", n as f64 / (1024 * MB) as f64)
    } else if n >= MB {
        format!("{:.1} MiB", n as f64 / MB as f64)
    } else {
        format!("{} KiB", n.div_ceil(1024))
    }
}
fn normal(m: &fs::Metadata) -> bool {
    m.file_attributes() & (0x400 | 0x1000 | 0x40000 | 0x400000) == 0
}
fn age(m: &fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0)
}
fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn bounded(p: &Path, n: u64) -> Option<Vec<u8>> {
    let m = fs::symlink_metadata(p).ok()?;
    if !normal(&m) || !m.is_file() || m.len() > n {
        return None;
    }
    let mut v = Vec::new();
    fs::File::open(p)
        .ok()?
        .take(n + 1)
        .read_to_end(&mut v)
        .ok()?;
    (v.len() as u64 <= n).then_some(v)
}
fn readjson(p: &Path, limit: u64) -> Option<Value> {
    serde_json::from_slice(&bounded(p, limit)?).ok()
}
fn names(d: &Path) -> Vec<PathBuf> {
    fs::read_dir(d)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| e.metadata().ok().filter(normal).map(|_| e.path()))
        .collect()
}
fn file(p: &Path) -> String {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
fn date() -> String {
    unsafe {
        let mut st: SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}
fn metric() -> (u64, f64) {
    unsafe {
        let h = GetCurrentProcess();
        let mut pm: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        K32GetProcessMemoryInfo(h, &mut pm, std::mem::size_of_val(&pm) as u32);
        let [mut a, mut b, mut c, mut d]: [FILETIME; 4] = std::mem::zeroed();
        GetProcessTimes(h, &mut a, &mut b, &mut c, &mut d);
        let val = |v: FILETIME| ((v.dwHighDateTime as u64) << 32) + v.dwLowDateTime as u64;
        (pm.PeakWorkingSetSize as u64, (val(c) + val(d)) as f64 / 1e7)
    }
}
#[derive(Default)]
struct Audit {
    mode: String,
    dir: PathBuf,
    fast: bool,
    full: bool,
    deep: bool,
    db: HashMap<Vec<u8>, String>,
    extra: HashMap<Vec<u8>, (Option<u64>, String)>,
    inventory: BTreeMap<String, String>,
    findings: Vec<[String; 4]>,
    profiles: Vec<[String; 6]>,
    files: u64,
    hashed: u64,
    bytes: u64,
    inner: u64,
    expanded: u64,
    skips: u64,
    links: u64,
    errors: u64,
    sensitive: u64,
    reg: u64,
    vals: u64,
    denied: u64,
    processes: u64,
    ext: u64,
    cache: u64,
    old: u64,
    limited: u64,
    issues: u64,
    matches: u64,
    changes: u64,
    overflow: u64,
    partial: u64,
    used: BTreeMap<String, u64>,
}
impl Audit {
    fn note(&mut self, level: &str, section: &str, label: &str, why: &str) {
        match level {
            "Review" => self.issues += 1,
            "Match" => self.matches += 1,
            "Change" => self.changes += 1,
            _ => {}
        }
        let count = self.used.entry(level.into()).or_default();
        if *count >= 600 {
            self.overflow += 1;
            return;
        }
        *count += 1;
        self.findings.push([
            level.into(),
            section.into(),
            label.chars().take(550).collect(),
            why.chars().take(550).collect(),
        ]);
    }
    fn stamp(&mut self, k: String, v: &[u8]) {
        if self.inventory.len() < 25000 {
            self.inventory.insert(k, hash(v));
        } else {
            self.overflow += 1
        }
    }
    fn compare(&mut self) -> io::Result<()> {
        let f = self.dir.join(if self.mode == "registry" {
            "registry-baseline.json"
        } else {
            "baseline.json"
        });
        if f.exists() {
            let old: BTreeMap<String, String> = serde_json::from_slice(
                &bounded(&f, 12 * MB).ok_or_else(|| io::Error::other("Baseline unreadable"))?,
            )?;
            let now = std::mem::take(&mut self.inventory);
            for (k, v) in &now {
                match old.get(k) {
                    None => self.note("Change", "Baseline", k, "New since the first inventory."),
                    Some(x) if x != v => self.note(
                        "Change",
                        "Baseline",
                        k,
                        "Fingerprint changed. Updates can cause this.",
                    ),
                    _ => {}
                }
            }
            for k in old.keys() {
                if !now.contains_key(k) {
                    self.note("Change", "Baseline", k, "Missing or inaccessible this run.")
                }
            }
            self.inventory = now;
        } else {
            use io::Write;
            fs::File::create_new(&f)?.write_all(&serde_json::to_vec(&self.inventory)?)?;
            self.note("Info","Baseline","First inventory","Saved locally for later comparisons. This is an observation, not a guarantee of safety.");
        }
        Ok(())
    }
}
fn run() -> io::Result<i32> {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let dropped = args.len() == 1 && Path::new(&args[0]).is_absolute();
    if dropped {
        args.insert(0, "--folder".into());
    }
    let show = dropped || args.is_empty() || args.last().is_some_and(|a| a == "--show");
    if args.last().is_some_and(|a| a == "--show") {
        args.pop();
    }
    let m = args.first().and_then(|s| s.to_str()).unwrap_or("--quick");
    if m == "--help" || m == "-h" {
        println!("RustyScan [--quick | --full | --registry | --folder PATH] [--fast]\nNo arguments starts a daily scan. --fast removes the default pauses. Reports are saved beside the EXE.");
        return Ok(0);
    }
    let n = if m == "--folder" { 2 } else { 1 };
    if !matches!(m, "--quick" | "--full" | "--registry" | "--folder")
        || args.len() > n + 1
        || (args.len() > n && args[n] != "--fast")
        || (m == "--folder" && args.len() < 2)
    {
        return Err(io::Error::other("Invalid arguments. See --help"));
    }
    let dir = desktop::data().join("Reports");
    fs::create_dir_all(&dir)?;
    if !normal(&fs::symlink_metadata(&dir)?) {
        return Err(io::Error::other("Reports folder is a link or offline"));
    }
    let start = Instant::now();
    let mut s = Audit {
        dir,
        mode: m[2..].to_owned(),
        full: m == "--full",
        deep: matches!(m, "--full" | "--registry"),
        fast: args.iter().any(|a| a == "--fast"),
        ..Default::default()
    };
    unsafe {
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    }
    s.load_db();
    println!(
        "RustyScan  |  {}  |  {} indicators  |  {}\nRead-only scan. Press Ctrl+C to stop.",
        s.mode,
        s.db.len() + s.extra.len(),
        date()
    );
    if m == "--folder" {
        let p = PathBuf::from(&args[1]);
        if !p.is_dir() && !p.is_file() {
            return Err(io::Error::other("Target does not exist"));
        }
        s.walk(&p, 0);
    } else {
        println!("Checking Windows settings and launch points...");
        s.windows();
        if m == "--registry" {
            s.compare()?;
        }
        if m != "--registry" {
            println!("Checking browser profiles and local storage...");
            s.browsers();
            s.compare()?;
            if s.full {
                unsafe {
                    let mask = GetLogicalDrives();
                    if mask == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    for i in 0..26 {
                        if mask & (1 << i) == 0 {
                            continue;
                        }
                        let p = PathBuf::from(format!("{}:\\", (b'A' + i) as char));
                        if GetDriveTypeW(wide(p.as_os_str()).as_ptr()) == 3 {
                            println!("Scanning {}", p.display());
                            s.walk(&p, 0)
                        }
                    }
                }
            } else {
                for (p, depth) in [
                    (home("USERPROFILE").join("Downloads"), 3),
                    (home("USERPROFILE").join("Desktop"), 4),
                    (home("TEMP"), 2),
                    (
                        home("APPDATA").join("Microsoft/Windows/Start Menu/Programs/Startup"),
                        3,
                    ),
                    (
                        home("ProgramData").join("Microsoft/Windows/Start Menu/Programs/Startup"),
                        3,
                    ),
                ] {
                    if p.is_dir() {
                        s.quick_root(&p, depth)
                    }
                }
            }
        }
    }
    s.report(start)?;
    let (peak, cpu) = metric();
    println!("{} hashed | {} matches | {} for review | {} changes | {:.2}s elapsed | {:.2}s CPU | {} peak\n{}",s.hashed,s.matches,s.issues,s.changes,start.elapsed().as_secs_f64(),cpu,fmtbytes(peak),s.dir.join(format!("{}.html",s.mode)).display());
    if show {
        report::open(&s.dir.join(format!("{}.html", s.mode)))
    }
    Ok(if s.matches > 0 || s.issues > 0 || s.changes > 0 {
        1
    } else if s.errors + s.denied + s.partial > 0 {
        3
    } else {
        0
    })
}
fn cli() {
    match run() {
        Ok(c) => std::process::exit(c),
        Err(e) => {
            eprintln!("RustyScan stopped: {e}");
            std::process::exit(2)
        }
    }
}

fn main() {
    if let Err(e) = desktop::entry() {
        desktop::error(&e.to_string());
        std::process::exit(2)
    }
}
