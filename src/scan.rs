use super::*;
use crate::cache::CleanCache;
use crate::heuristics::{analyze_sample, PatternEngine};
use md5::Md5;
use rayon::prelude::*;
use sha1::Sha1;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};
use RustyScan::scan_core::{
    compute_rule_digest_with_fps, infer_verdict_kind, is_scoped_false_positive,
    load_scoped_false_positives, RuleSnapshotSettings, ScopedFalsePositive,
};

const TEST: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub(crate) fn private(p: &Path) -> bool {
    let name = file(p).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "cookies"
            | "login data"
            | "logins.json"
            | "key4.db"
            | "cookies.sqlite"
            | "web data"
            | "leakedpasswords.json"
            | "formhistory.sqlite"
            | "local state"
            | "places.sqlite"
            | "history"
            | "history-journal"
            | "sessionstore.jsonlz4"
            | "credentials"
            | "id_rsa"
            | "id_ed25519"
            | "ntuser.dat"
            | "sam"
            | "security"
            | "hiberfil.sys"
            | "pagefile.sys"
            | "swapfile.sys"
            | "vault"
            | "sessions"
            | "session storage"
            | "sessionstore-backups"
            | ".ssh"
            | ".gnupg"
            | ".aws"
    ) || name.starts_with("login data-")
        || name.starts_with("cookies-")
        || name.starts_with("cookies.sqlite-")
        || name.starts_with(".env")
        || name.ends_with(".kdbx")
        || name.ends_with(".pfx")
        || name.ends_with(".pem")
}

pub(crate) fn suspicious(n: &str) -> bool {
    let (base, ext) = n.rsplit_once('.').unwrap_or(("", ""));
    ["exe", "scr", "com", "bat", "js", "vbs", "cmd", "lnk", "ps1"].contains(&ext)
        && [
            ".pdf", ".jpg", ".png", ".doc", ".docx", ".txt", ".xlsx", ".mp4",
        ]
        .iter()
        .any(|e| base.ends_with(e))
}

#[derive(Default)]
struct FileResult {
    path: PathBuf,
    size: u64,
    mtime: u64,
    bytes: u64,
    hashed: bool,
    cache_hit: bool,
    errors: u64,
    partial: u64,
    inner: u64,
    expanded: u64,
    notes: Vec<[String; 4]>,
    clean: bool,
}

impl Audit {
    pub fn recompute_rule_digest(&mut self) {
        let settings = RuleSnapshotSettings {
            full_mode: self.full,
            ..Default::default()
        };
        let fps = load_scoped_false_positives(&desktop::data());
        self.db_fingerprint = compute_rule_digest_with_fps(&self.db, &self.extra, &settings, &fps);
    }

    pub fn load_db(&mut self) {
        self.db.clear();
        self.extra = desktop::get("fingerprints.json")
            .as_str()
            .and_then(|s| parse_list(s).ok())
            .unwrap_or_default();
        for line in include_str!("../hash-iocs.txt").lines() {
            if let Some((h, msg)) = line.split_once(';') {
                if matches!(h.len(), 32 | 40 | 64) {
                    if let Ok(k) = hex::decode(h) {
                        self.db.insert(k, format!("LOKI signature-base · {msg}"));
                    }
                }
            }
        }
        self.db.insert(
            hex::decode(TEST).unwrap(),
            "Harmless EICAR antivirus test file.".into(),
        );
        let custom = self
            .dir
            .parent()
            .unwrap_or(&self.dir)
            .join("extra-sha256.txt");
        if custom.exists() {
            if let Some(buf) = bounded(&custom, 16 * MB) {
                for line in String::from_utf8_lossy(&buf).lines().take(250_000) {
                    let h = line.split_whitespace().next().unwrap_or("");
                    if h.len() == 64 {
                        if let Ok(k) = hex::decode(h) {
                            self.db
                                .entry(k)
                                .or_insert("Local extra SHA-256 list".into());
                        }
                    }
                }
            } else {
                self.errors += 1
            }
        }
        self.recompute_rule_digest();
    }

    pub fn quick_root(&mut self, p: &Path, depth: u32) {
        let mut queue = Vec::new();
        self.collect(p, 0, Some(depth), &mut queue);
        self.scan_batch(queue, true);
    }

    pub fn walk(&mut self, p: &Path, depth: u32) {
        let mut queue = Vec::new();
        self.collect(p, depth, None, &mut queue);
        self.scan_batch(queue, true);
    }

    fn collect(
        &mut self,
        p: &Path,
        d: u32,
        limit: Option<u32>,
        out: &mut Vec<(PathBuf, u64, u64)>,
    ) {
        if d > 96 || limit.is_some_and(|x| d > x) {
            self.skips += 1;
            return;
        }
        if p == self.dir || p.starts_with(desktop::data().join("Vault")) {
            return;
        }
        let Ok(m) = fs::symlink_metadata(p) else {
            self.errors += 1;
            return;
        };
        if !normal(&m) {
            self.links += 1;
            return;
        }
        if private(p) {
            self.sensitive += 1;
            return;
        }
        if m.is_dir() {
            let Ok(it) = fs::read_dir(p) else {
                self.errors += 1;
                return;
            };
            for entry in it {
                if let Ok(e) = entry {
                    self.collect(&e.path(), d + 1, limit, out)
                } else {
                    self.errors += 1
                }
            }
        } else if m.is_file() {
            let n = file(p).to_lowercase();
            let bad_name = suspicious(&n) || n.contains('\u{202e}');
            let runnable = matches!(
                p.extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str(),
                "exe"
                    | "dll"
                    | "msi"
                    | "sys"
                    | "com"
                    | "pyd"
                    | "vbs"
                    | "vbe"
                    | "ps1"
                    | "bat"
                    | "cmd"
                    | "scr"
                    | "js"
                    | "hta"
                    | "zip"
                    | "jar"
                    | "xpi"
                    | "crx"
                    | "docm"
                    | "xlsm"
                    | "lnk"
                    | "html"
                    | "htm"
                    | "iso"
                    | "gz"
            );
            self.files += 1;
            if m.len() == 0 {
                if bad_name {
                    self.note(
                        "Review",
                        "Filename",
                        &p.display().to_string(),
                        "Double extension or right-to-left override character in filename (review only; not a signature match).",
                    );
                }
                self.skips += 1;
                return;
            }
            if limit.is_some()
                && ((!runnable && age(&m) > 2) || m.len() > 128 * MB || out.len() >= 16_000)
            {
                if bad_name {
                    self.note(
                        "Review",
                        "Filename",
                        &p.display().to_string(),
                        "Double extension or right-to-left override character in filename (review only; not a signature match).",
                    );
                }
                self.skips += 1;
                return;
            }
            out.push((p.to_path_buf(), m.len(), m.last_write_time()));
        }
    }

    /// Bounded parallel file scanner with rule-snapshot-bound Clean-File Cache (v2) and live progress.
    fn scan_batch(&mut self, queue: Vec<(PathBuf, u64, u64)>, archives: bool) {
        if queue.is_empty() {
            return;
        }
        if self.db_fingerprint.is_empty() {
            self.recompute_rule_digest();
        }
        let rule_digest = self.db_fingerprint.clone();
        let total_files = queue.len() as u64;
        let threads = std::thread::available_parallelism()
            .map(|n| (n.get() / 2).clamp(1, 4))
            .unwrap_or(2);
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build();

        let cache = CleanCache::load();
        let patterns = PatternEngine::new();
        let scoped_fps = load_scoped_false_positives(&desktop::data());
        let done = AtomicU64::new(0);
        let cache_hits = AtomicU64::new(0);
        let bytes_done = AtomicU64::new(0);
        let start = Instant::now();
        let last_prog = Mutex::new(Instant::now() - std::time::Duration::from_secs(1));
        let mode = self.mode.clone();

        let db = &self.db;
        let extra = &self.extra;
        let full = self.full;
        let digest_ref = rule_digest.as_str();

        let work = || {
            queue
                .par_iter()
                .map(|(path, size, mtime)| {
                    let count = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Ok(mut lp) = last_prog.try_lock() {
                        if lp.elapsed().as_millis() >= 250 {
                            *lp = Instant::now();
                            let elapsed = start.elapsed().as_secs_f64().max(0.01);
                            let _ = desktop::put(
                                "progress.json",
                                &json!({
                                    "active": true,
                                    "mode": mode,
                                    "done": count,
                                    "total": total_files,
                                    "cache_hits": cache_hits.load(Ordering::Relaxed),
                                    "bytes": bytes_done.load(Ordering::Relaxed),
                                    "files_per_sec": (count as f64 / elapsed) as u64,
                                    "current": path.to_string_lossy(),
                                    "elapsed": elapsed as u64,
                                    "rule_digest": digest_ref,
                                }),
                            );
                        }
                    }

                    if cache.is_clean_hit(path, *size, *mtime, digest_ref) {
                        cache_hits.fetch_add(1, Ordering::Relaxed);
                        return FileResult {
                            path: path.clone(),
                            size: *size,
                            mtime: *mtime,
                            bytes: 0,
                            hashed: false,
                            cache_hit: true,
                            errors: 0,
                            partial: 0,
                            inner: 0,
                            expanded: 0,
                            notes: vec![],
                            clean: true,
                        };
                    }

                    let res = scan_single_file(
                        path,
                        *size,
                        *mtime,
                        archives,
                        full,
                        db,
                        extra,
                        &patterns,
                        &scoped_fps,
                    );
                    bytes_done.fetch_add(res.bytes, Ordering::Relaxed);
                    res
                })
                .collect::<Vec<_>>()
        };

        let results = match pool {
            Ok(p) => p.install(work),
            Err(_) => work(),
        };

        let mut updated_cache = cache;
        for r in results {
            if r.cache_hit {
                self.cache_hits += 1;
                continue;
            }
            self.bytes += r.bytes;
            if r.hashed {
                self.hashed += 1;
            }
            self.errors += r.errors;
            self.partial += r.partial;
            self.inner += r.inner;
            self.expanded += r.expanded;
            let has_notes = !r.notes.is_empty();
            for n in r.notes {
                self.note(&n[0], &n[1], &n[2], &n[3]);
            }
            // Strict gate: never cache skipped, incomplete, partial, errored, or flagged files.
            if r.clean && r.hashed && r.errors == 0 && r.partial == 0 && !has_notes {
                updated_cache.record_clean(&r.path, r.size, r.mtime, &rule_digest);
            }
        }
        updated_cache.save_for_digest(&rule_digest);
        let _ = desktop::put("progress.json", &json!({"active": false}));
    }

    pub fn check_file(&mut self, p: &Path, size: u64, archives: bool) {
        if size == 0 {
            self.skips += 1;
            return;
        }
        let patterns = PatternEngine::new();
        let scoped_fps = load_scoped_false_positives(&desktop::data());
        let mtime = fs::symlink_metadata(p)
            .map(|m| m.last_write_time())
            .unwrap_or(0);
        let r = scan_single_file(
            p,
            size,
            mtime,
            archives,
            self.full,
            &self.db,
            &self.extra,
            &patterns,
            &scoped_fps,
        );
        self.bytes += r.bytes;
        if r.hashed {
            self.hashed += 1;
        }
        self.errors += r.errors;
        self.partial += r.partial;
        self.inner += r.inner;
        self.expanded += r.expanded;
        for n in r.notes {
            self.note(&n[0], &n[1], &n[2], &n[3]);
        }
    }
}

fn scan_single_file(
    p: &Path,
    size: u64,
    mtime: u64,
    archives: bool,
    full: bool,
    db: &HashMap<Vec<u8>, String>,
    extra: &HashMap<Vec<u8>, (Option<u64>, String)>,
    patterns: &PatternEngine,
    scoped_fps: &[ScopedFalsePositive],
) -> FileResult {
    let mut res = FileResult {
        path: p.to_path_buf(),
        size,
        mtime,
        bytes: 0,
        hashed: false,
        cache_hit: false,
        errors: 0,
        partial: 0,
        inner: 0,
        expanded: 0,
        notes: vec![],
        clean: true,
    };

    let label = p.to_string_lossy().into_owned();
    let lower_name = file(p).to_lowercase();
    let has_bad_name = suspicious(&lower_name) || lower_name.contains('\u{202e}');
    let Ok(mut f) = fs::File::open(p) else {
        if has_bad_name {
            res.notes.push([
                "Review".into(),
                "Filename".into(),
                label,
                "Double extension or right-to-left override character in filename (review only; not a signature match).".into(),
            ]);
        }
        res.errors += 1;
        res.clean = false;
        return res;
    };

    let (mut a, mut b, mut c) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buf = [0u8; 65536];
    let mut sample = Vec::<u8>::new();
    let mut total = 0u64;
    let mut kind = 0u8;

    loop {
        let Ok(n) = f.read(&mut buf) else {
            res.errors += 1;
            res.clean = false;
            return res;
        };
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
        // Keep up to 1.5 MiB prefix in memory for PE/heuristic/Aho-Corasick analysis
        if sample.len() < 1_572_864 {
            let take = n.min(1_572_864 - sample.len());
            sample.extend_from_slice(&buf[..take]);
        }
        total += n as u64;
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        c.update(&buf[..n]);
    }

    res.bytes = total;
    if total != size {
        res.partial += 1;
        res.clean = false;
        return res;
    }
    res.hashed = true;

    let (x, y, z) = (a.finalize(), b.finalize(), c.finalize());
    let sha_hex = hex::encode(x);
    if has_bad_name {
        res.clean = false;
        if !is_scoped_false_positive(scoped_fps, Some(&sha_hex), &label, "filename_review") {
            res.notes.push([
                "Review".into(),
                "Filename".into(),
                label.clone(),
                "Double extension or right-to-left override character in filename (review only; not a signature match).".into(),
            ]);
        }
    }
    for key in [&x[..], &y[..], &z[..]] {
        if let Some(reason) = db.get(key).or_else(|| {
            extra
                .get(key)
                .filter(|(sz, _)| sz.is_none_or(|n| n == total))
                .map(|(_, name)| name)
        }) {
            res.clean = false;
            if !is_scoped_false_positive(scoped_fps, Some(&sha_hex), &label, "signature_match") {
                res.notes.push([
                    "Match".into(),
                    "File fingerprint".into(),
                    label.clone(),
                    format!("{reason} · SHA-256 {sha_hex}"),
                ]);
            }
            break;
        }
    }

    // Layer 2 & 3: PE static heuristics + Aho-Corasick pattern IOCs
    let heur = analyze_sample(p, &sample, patterns);
    if heur.is_flagged() {
        res.clean = false;
        let sev = if heur.score >= 70 { "Match" } else { "Review" };
        let vk = infer_verdict_kind(sev, "Heuristic", &heur.summary());
        if !is_scoped_false_positive(scoped_fps, Some(&sha_hex), &label, &vk) {
            res.notes.push([
                sev.into(),
                "Heuristic".into(),
                label.clone(),
                format!("{} · SHA-256 {sha_hex}", heur.summary()),
            ]);
        }
    }

    // Layer 4: Streaming ZIP / Gzip member inspection
    if archives && kind != 0 {
        use io::Seek;
        let mut budget = (32 * MB, 256usize);
        let max_exp = if full { 256 * MB } else { 64 * MB };
        if f.rewind().is_err()
            || unpack_stream(
                &mut f,
                kind,
                &label,
                0,
                &mut budget,
                max_exp,
                db,
                extra,
                &mut res,
            )
            .is_none()
        {
            res.partial += 1;
            res.clean = false;
        }
    }

    res
}

fn unpack_stream(
    r: &mut dyn Read,
    kind: u8,
    label: &str,
    depth: u8,
    b: &mut (u64, usize),
    max_exp: u64,
    db: &HashMap<Vec<u8>, String>,
    extra: &HashMap<Vec<u8>, (Option<u64>, String)>,
    res: &mut FileResult,
) -> Option<()> {
    if depth >= 2 {
        return None;
    }
    let mut input = r.take(64 * MB);
    if kind == 2 {
        b.1 = b.1.checked_sub(1)?;
        return inspect_member(
            &mut flate2::read::MultiGzDecoder::new(input),
            &format!("{label} > gzip"),
            depth,
            b,
            max_exp,
            db,
            extra,
            res,
        );
    }
    while let Some(mut z) = zip::read::read_zipfile_from_stream(&mut input).ok()? {
        b.1 = b.1.checked_sub(1)?;
        if z.is_dir() {
            continue;
        }
        if z.size() > b.0.min(16 * MB) {
            return None;
        }
        let name = format!(
            "{label} > {}",
            z.name().chars().take(180).collect::<String>()
        );
        inspect_member(&mut z, &name, depth, b, max_exp, db, extra, res)?;
    }
    Some(())
}

fn inspect_member(
    r: &mut dyn Read,
    label: &str,
    depth: u8,
    b: &mut (u64, usize),
    max_exp: u64,
    db: &HashMap<Vec<u8>, String>,
    extra: &HashMap<Vec<u8>, (Option<u64>, String)>,
    res: &mut FileResult,
) -> Option<()> {
    use io::BufRead;
    let cap = b.0.min(16 * MB).min(max_exp.saturating_sub(res.expanded));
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
            res.expanded += bytes.len() as u64;
            return None;
        }
        let (n, k) = hash_inner(&mut &bytes[..], label, cap, db, extra, res)?;
        b.0 -= n;
        res.inner += 1;
        unpack_stream(
            &mut &bytes[..],
            k,
            label,
            depth + 1,
            b,
            max_exp,
            db,
            extra,
            res,
        )
    } else {
        let (n, _) = hash_inner(&mut reader, label, cap, db, extra, res)?;
        b.0 -= n;
        res.inner += 1;
        Some(())
    }
}

fn hash_inner<R: Read>(
    r: &mut R,
    label: &str,
    cap: u64,
    db: &HashMap<Vec<u8>, String>,
    extra: &HashMap<Vec<u8>, (Option<u64>, String)>,
    res: &mut FileResult,
) -> Option<(u64, u8)> {
    let (mut a, mut b, mut c) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buf = [0u8; 32768];
    let mut total = 0u64;
    let mut kind = 0u8;
    loop {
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
        res.expanded += n as u64;
        if total > cap {
            return None;
        }
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        c.update(&buf[..n]);
    }
    let (x, y, z) = (a.finalize(), b.finalize(), c.finalize());
    for key in [&x[..], &y[..], &z[..]] {
        if let Some(reason) = db.get(key).or_else(|| {
            extra
                .get(key)
                .filter(|(sz, _)| sz.is_none_or(|n| n == total))
                .map(|(_, name)| name)
        }) {
            res.notes.push([
                "Match".into(),
                "Archive fingerprint".into(),
                label.into(),
                format!("{reason} · SHA-256 {}", hex::encode(x)),
            ]);
            res.clean = false;
            break;
        }
    }
    Some((total, kind))
}

pub fn parse_list(text: &str) -> Result<HashMap<Vec<u8>, (Option<u64>, String)>, String> {
    RustyScan::scan_core::parse_list(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_stream_limits() {
        let mut s = Audit::default();
        s.load_db();
        assert!(s.db.len() > 3000);
        s.db.insert(Sha256::digest(b"benign unit test").to_vec(), "test".into());
        let mut res = FileResult::default();
        inspect_member(
            &mut &b"benign unit test"[..],
            "mock",
            0,
            &mut (100, 2),
            1024,
            &s.db,
            &s.extra,
            &mut res,
        )
        .unwrap();
        assert_eq!(res.notes.iter().filter(|f| f[0] == "Match").count(), 1);
        assert!(inspect_member(
            &mut &b"over"[..],
            "mock",
            0,
            &mut (2, 2),
            1024,
            &s.db,
            &s.extra,
            &mut res,
        )
        .is_none());
        assert_eq!(res.notes.iter().filter(|f| f[0] == "Match").count(), 1);
    }

    #[test]
    fn privacy_and_double_extension() {
        assert!(private(Path::new("Cookies")));
        assert!(private(Path::new("Login Data")));
        assert!(suspicious("invoice.pdf.exe"));
        assert!(!suspicious("file.exe"));
    }

    #[test]
    fn nested_gzip_and_imported_fingerprint_size_matching() {
        use io::Write;
        let pack = |bytes: &[u8]| {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(bytes).unwrap();
            gz.finish().unwrap()
        };
        let bytes = pack(&pack(b"safe"));
        let db = HashMap::new();
        for size in ["4", "5", "*"] {
            let extra = parse_list(&format!("{}:{size}:fixture", hash(b"safe"))).unwrap();
            let mut res = FileResult::default();
            unpack_stream(
                &mut &bytes[..],
                2,
                "fixture",
                0,
                &mut (1024, 2),
                4096,
                &db,
                &extra,
                &mut res,
            )
            .unwrap();
            assert_eq!(res.inner, 2);
            assert_eq!(
                res.notes.iter().filter(|f| f[0] == "Match").count(),
                if size == "5" { 0 } else { 1 }
            );
            assert!(unpack_stream(
                &mut &bytes[..],
                2,
                "fixture",
                0,
                &mut (1024, 1),
                4096,
                &db,
                &extra,
                &mut res,
            )
            .is_none());
            assert!(unpack_stream(
                &mut &bytes[..],
                2,
                "fixture",
                0,
                &mut (3, 2),
                4096,
                &db,
                &extra,
                &mut res,
            )
            .is_none());
        }
        assert!(parse_list("bad:*:fixture").is_err());
    }

    #[test]
    fn nested_zip_depth_and_budget_limits() {
        use io::{Cursor, Write};
        let make = |data: &[u8], method| {
            let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
            w.start_file(
                "entry",
                zip::write::SimpleFileOptions::default().compression_method(method),
            )
            .unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap().into_inner()
        };
        let inner = make(b"fixture", zip::CompressionMethod::Stored);
        let outer = make(&inner, zip::CompressionMethod::Deflated);
        let db = HashMap::new();
        let extra = parse_list(&hash(b"fixture")).unwrap();
        let mut res = FileResult::default();
        unpack_stream(
            &mut &outer[..],
            1,
            "zip",
            0,
            &mut (4096, 2),
            8192,
            &db,
            &extra,
            &mut res,
        )
        .unwrap();
        assert_eq!(
            (
                res.notes.iter().filter(|f| f[0] == "Match").count(),
                res.inner
            ),
            (1, 2)
        );
        let third = make(&outer, zip::CompressionMethod::Stored);
        assert!(unpack_stream(
            &mut &third[..],
            1,
            "zip",
            0,
            &mut (4096, 4),
            8192,
            &db,
            &extra,
            &mut res,
        )
        .is_none());
        assert_eq!(res.notes.iter().filter(|f| f[0] == "Match").count(), 1);
    }

    #[test]
    fn audit_same_count_signature_swap_invalidates_clean_cache() {
        let root =
            env::temp_dir().join(format!("RustyScanCacheSwapWinTest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let scan_dir = root.join("target");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();
        env::set_var("RUSTYSCAN_DATA_DIR", &data_dir);

        let fixture = scan_dir.join("harmless.txt");
        let payload = b"rustyscan-windows-same-count-swap-regression";
        fs::write(&fixture, payload).unwrap();
        let match_hash = hash(payload);
        let other_hash = hash(b"non-matching-other-signature");

        // 1) Import matching 1-entry list -> match found
        desktop::put(
            "fingerprints.json",
            &json!(format!("{match_hash}:*:FixtureMatch")),
        )
        .unwrap();
        let mut a1 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a1.load_db();
        a1.walk(&scan_dir, 0);
        assert_eq!(a1.matches, 1);

        // 2) Swap to different 1-entry list -> clean and cached under digest B
        desktop::put(
            "fingerprints.json",
            &json!(format!("{other_hash}:*:OtherOne")),
        )
        .unwrap();
        let mut a2 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a2.load_db();
        assert_ne!(a1.db_fingerprint, a2.db_fingerprint);
        a2.walk(&scan_dir, 0);
        assert_eq!(a2.matches, 0);
        assert_eq!(a2.hashed, 1);

        // 3) Restore original 1-entry list -> MUST re-hash and detect match without manual cache reset
        desktop::put(
            "fingerprints.json",
            &json!(format!("{match_hash}:*:FixtureMatch")),
        )
        .unwrap();
        let mut a3 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a3.load_db();
        assert_eq!(a3.db_fingerprint, a1.db_fingerprint);
        a3.walk(&scan_dir, 0);
        assert_eq!(a3.hashed, 1);
        assert_eq!(a3.cache_hits, 0);
        assert_eq!(a3.matches, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn audit_filename_scoped_false_positive_keeps_signature_match_separate() {
        let root =
            env::temp_dir().join(format!("RustyScanFilenameFpWinTest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let scan_dir = root.join("target");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&scan_dir).unwrap();
        env::set_var("RUSTYSCAN_DATA_DIR", &data_dir);

        let fixture = scan_dir.join("lecture.pdf.exe");
        let payload = b"harmless windows desktop lecture.pdf.exe";
        fs::write(&fixture, payload).unwrap();
        let sha = hash(payload);

        // 1. Initial scan flags Filename review
        let mut a1 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a1.load_db();
        a1.walk(&scan_dir, 0);
        assert_eq!(a1.issues, 1);
        assert_eq!(a1.matches, 0);

        // 2. Mark filename_review scoped FP -> rescan suppresses Filename review
        let fp = RustyScan::scan_core::mark_scoped_false_positive_ex(
            &data_dir,
            Some(&sha),
            Some(&fixture.to_string_lossy()),
            Some("filename_review"),
            None,
            "Desktop filename review FP",
        )
        .unwrap();
        let mut a2 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a2.load_db();
        a2.walk(&scan_dir, 0);
        assert_eq!(a2.issues, 0);

        // 3. Importing the same SHA-256 as a signature MUST still fire Match even while filename_review is suppressed
        desktop::put(
            "fingerprints.json",
            &json!(format!("{sha}:*:DesktopThreatRule")),
        )
        .unwrap();
        let mut a3 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a3.load_db();
        a3.walk(&scan_dir, 0);
        assert_eq!(a3.issues, 0);
        assert_eq!(a3.matches, 1);

        // 4. Clearing signature + undoing FP restores Filename review
        desktop::put("fingerprints.json", &Value::Null).unwrap();
        RustyScan::scan_core::undo_scoped_false_positive(&data_dir, &fp.fp_id).unwrap();
        let mut a4 = Audit {
            dir: data_dir.join("Reports"),
            mode: "folder".into(),
            ..Default::default()
        };
        a4.load_db();
        a4.walk(&scan_dir, 0);
        assert_eq!(a4.issues, 1);
        assert_eq!(a4.matches, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
