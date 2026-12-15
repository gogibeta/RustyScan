use super::*;
use md5::Md5;
use sha1::Sha1;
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
impl Audit {
    pub fn load_db(&mut self) {
        self.extra = desktop::get("fingerprints.json")
            .as_str()
            .and_then(|s| parse_list(s).ok())
            .unwrap_or_default();
        for line in include_str!("../hash-iocs.txt").lines() {
            if let Some((h, msg)) = line.split_once(';') {
                if matches!(h.len(), 32 | 40 | 64) {
                    if let Ok(k) = hex::decode(h) {
                        self.db.insert(
                            k,
                            format!("LOKI signature-base, Neo23x0 and contributors · {msg}"),
                        );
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
            if let Some(buf) = bounded(&custom, 2 * MB) {
                for line in String::from_utf8_lossy(&buf).lines().take(20000) {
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
    }
    pub fn quick_root(&mut self, p: &Path, depth: u32) {
        self.visit(p, 0, Some(depth))
    }
    pub fn walk(&mut self, p: &Path, depth: u32) {
        self.visit(p, depth, None)
    }
    fn visit(&mut self, p: &Path, d: u32, limit: Option<u32>) {
        if d > 96 || limit.is_some_and(|x| d > x) {
            self.skips += 1;
            return;
        }
        if p == self.dir {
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
                    self.visit(&e.path(), d + 1, limit)
                } else {
                    self.errors += 1
                }
            }
        } else if m.is_file() {
            let n = file(p).to_lowercase();
            if n == "rookie_cookies.pyd" {
                self.note("Review","Local history",&p.display().to_string(),"Same filename as the previous Python detection. The name alone cannot confirm malware.")
            }
            if suspicious(&n) || n.contains('\u{202e}') {
                self.note("Review","Filename",&p.display().to_string(),"Misleading extension or right-to-left filename. Verify its origin before opening.")
            }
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
            if limit.is_some()
                && (!runnable && age(&m) > 2
                    || m.len() > 128 * MB
                    || self.bytes > 1536 * MB
                    || self.hashed >= 16000)
            {
                self.skips += 1;
                return;
            }
            self.check_file(p, m.len(), true);
        }
    }
    pub fn check_file(&mut self, p: &Path, size: u64, archives: bool) {
        if size == 0 {
            self.skips += 1;
            return;
        }
        let Ok(mut f) = fs::File::open(p) else {
            self.errors += 1;
            return;
        };
        let label = p.to_string_lossy();
        let Some((n, kind)) = self.stream(&mut f, &label, false, u64::MAX) else {
            self.errors += 1;
            return;
        };
        if n != size {
            self.partial += 1;
            return;
        }
        self.hashed += 1;
        if !self.fast && self.hashed % 128 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(4))
        }
        if self.hashed % 25000 == 0 {
            println!(
                "{} files hashed · {} · {} matches",
                self.hashed,
                fmtbytes(self.bytes),
                self.matches
            )
        }

        if archives && kind != 0 {
            use io::Seek;
            let mut budget = (32 * MB, 256usize);
            if f.rewind().is_err() || self.unpack(&mut f, kind, &label, 0, &mut budget).is_none() {
                self.partial += 1;
            }
        }
    }
    fn unpack(
        &mut self,
        r: &mut dyn Read,
        kind: u8,
        label: &str,
        depth: u8,
        b: &mut (u64, usize),
    ) -> Option<()> {
        if depth >= 2 {
            return None;
        }
        let mut input = r.take(64 * MB);
        if kind == 2 {
            b.1 = b.1.checked_sub(1)?;
            return self.member(
                &mut flate2::read::MultiGzDecoder::new(input),
                &format!("{label} > gzip"),
                depth,
                b,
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
            self.member(&mut z, &name, depth, b)?;
        }
        Some(())
    }
    fn member(
        &mut self,
        r: &mut dyn Read,
        label: &str,
        depth: u8,
        b: &mut (u64, usize),
    ) -> Option<()> {
        use io::BufRead;
        let cap =
            b.0.min(16 * MB)
                .min((if self.full { 4096 * MB } else { 256 * MB }).saturating_sub(self.expanded));
        if cap == 0 {
            return None;
        }
        let mut reader = io::BufReader::new(r);
        let head = reader.fill_buf().ok()?;
        if head.starts_with(b"PK\x03\x04") || head.starts_with(&[31, 139, 8]) {
            let mut bytes = Vec::new();
            reader
                .take(cap.min(4 * MB) + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > cap.min(4 * MB) {
                self.expanded += bytes.len() as u64;
                return None;
            }
            let (n, k) = self.stream(&mut &bytes[..], label, true, cap)?;
            b.0 -= n;
            self.inner += 1;
            self.unpack(&mut &bytes[..], k, label, depth + 1, b)
        } else {
            let (n, _) = self.stream(&mut reader, label, true, cap)?;
            self.inner += 1;
            b.0 -= n;
            Some(())
        }
    }
    fn stream<R: Read>(
        &mut self,
        r: &mut R,
        label: &str,
        inner: bool,
        cap: u64,
    ) -> Option<(u64, u8)> {
        let (mut a, mut b, mut c) = (Sha256::new(), Sha1::new(), Md5::new());
        let mut buf = [0u8; 65536];
        let mut total = 0;
        let mut kind = 0;
        loop {
            let n = r.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            if total == 0 {
                if buf[..n].starts_with(b"PK\x03\x04") {
                    kind = 1
                } else if buf[..n].starts_with(&[31, 139, 8]) {
                    kind = 2
                }
                if buf[..n].starts_with(b"MZ")
                    && [
                        "jpg", "jpeg", "png", "gif", "pdf", "txt", "docx", "xlsx", "mp3", "mp4",
                    ]
                    .contains(
                        &label
                            .rsplit_once('.')
                            .map(|x| x.1.to_ascii_lowercase())
                            .unwrap_or_default()
                            .as_str(),
                    )
                {
                    self.note(
                        "Review",
                        "File format",
                        label,
                        "Executable header under a non-executable extension. Inspect before opening.",
                    )
                }
            }
            total += n as u64;
            if inner {
                self.expanded += n as u64
            } else {
                self.bytes += n as u64
            }
            if total > cap {
                return None;
            }
            a.update(&buf[..n]);
            b.update(&buf[..n]);
            c.update(&buf[..n]);
            if !self.fast && total % (2 * MB) == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
        }
        let (x, y, z) = (a.finalize(), b.finalize(), c.finalize());
        for key in [&x[..], &y[..], &z[..]] {
            if let Some(reason) = self.db.get(key).or_else(|| {
                self.extra
                    .get(key)
                    .filter(|(size, _)| size.is_none_or(|n| n == total))
                    .map(|(_, name)| name)
            }) {
                self.note(
                    "Match",
                    "File fingerprint",
                    label,
                    &format!("{} · SHA-256 {}", reason, hex::encode(x)),
                );
                break;
            }
        }
        Some((total, kind))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes() {
        let mut s = Audit::default();
        s.load_db();
        assert!(s.db.len() > 3000);
        s.db.insert(Sha256::digest(b"benign unit test").to_vec(), "test".into());
        s.stream(&mut &b"benign unit test"[..], "mock", false, 100)
            .unwrap();
        assert_eq!(s.matches, 1);
        assert!(s.stream(&mut &b"over"[..], "mock", true, 2).is_none());
        assert_eq!(s.matches, 1)
    }
    #[test]
    fn privacy() {
        assert!(private(Path::new("Cookies")));
        assert!(private(Path::new("Login Data")));
        assert!(suspicious("invoice.pdf.exe"));
        assert!(!suspicious("file.exe"))
    }
}

pub fn parse_list(text: &str) -> Result<HashMap<Vec<u8>, (Option<u64>, String)>, String> {
    let mut out = HashMap::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let error = || format!("Invalid or duplicate fingerprint on line {}", i + 1);
        let mut fields = l.splitn(3, ':');
        let key = hex::decode(fields.next().unwrap()).map_err(|_| error())?;
        if !matches!(key.len(), 16 | 32) {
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
        if out.len() > 20000 {
            return Err("Maximum 20,000 fingerprints".into());
        }
    }
    if out.is_empty() {
        return Err("Empty list".into());
    }
    Ok(out)
}
#[test]
fn nested_and_size() {
    use io::Write;
    let pack = |bytes: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    };
    let bytes = pack(&pack(b"safe"));
    for size in ["4", "5", "*"] {
        let mut a = Audit::default();
        a.extra = parse_list(&format!("{}:{size}:fixture", hash(b"safe"))).unwrap();
        a.unpack(&mut &bytes[..], 2, "fixture", 0, &mut (1024, 2))
            .unwrap();
        assert_eq!(a.inner, 2);
        assert_eq!(a.matches, if size == "5" { 0 } else { 1 });
        assert!(a
            .unpack(&mut &bytes[..], 2, "fixture", 0, &mut (1024, 1))
            .is_none());
        assert!(a
            .unpack(&mut &bytes[..], 2, "fixture", 0, &mut (3, 2))
            .is_none());
    }
    assert!(parse_list("bad:*:fixture").is_err());
}

#[test]
fn nested_zip() {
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
    let mut a = Audit::default();
    a.extra = parse_list(&hash(b"fixture")).unwrap();
    a.unpack(&mut &outer[..], 1, "zip", 0, &mut (4096, 2))
        .unwrap();
    assert_eq!((a.matches, a.inner), (1, 2));
    let third = make(&outer, zip::CompressionMethod::Stored);
    assert!(a
        .unpack(&mut &third[..], 1, "zip", 0, &mut (4096, 4))
        .is_none());
    assert_eq!(a.matches, 1);
}
