use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct HeuristicResult {
    pub score: u32,
    pub reasons: Vec<String>,
}

impl HeuristicResult {
    pub fn add(&mut self, points: u32, reason: impl Into<String>) {
        self.score = (self.score + points).min(100);
        self.reasons.push(reason.into());
    }

    pub fn is_flagged(&self) -> bool {
        self.score >= 35
    }

    pub fn summary(&self) -> String {
        format!("Risk {}/100 · {}", self.score, self.reasons.join(" | "))
    }
}

const PATTERN_SPECS: [(&str, &str, u32); 20] = [
    ("-encodedcommand", "Encoded PowerShell command", 30),
    ("frombase64string", "Base64 payload decoding", 25),
    (
        "invoke-expression",
        "Dynamic PowerShell execution (IEX)",
        25,
    ),
    ("downloadstring(", "Remote script download cradle", 30),
    ("amsiutils", "AMSI bypass attempt", 45),
    ("amsiinitfailed", "AMSI bypass attempt", 45),
    (
        "vssadmin delete shadows",
        "Shadow copy deletion (ransomware indicator)",
        55,
    ),
    (
        "wbadmin delete catalog",
        "Backup catalog deletion (ransomware indicator)",
        50,
    ),
    (
        "bcdedit /set {default} recoveryenabled no",
        "Recovery disable command",
        45,
    ),
    (
        "discord.com/api/webhooks/",
        "Discord webhook exfiltration URL",
        30,
    ),
    ("api.telegram.org/bot", "Telegram bot exfiltration URL", 30),
    (
        "cryptunprotectdata",
        "Windows DPAPI credential decryption API",
        25,
    ),
    ("virtualallocex", "Remote process memory allocation API", 25),
    (
        "writeprocessmemory",
        "Remote process memory injection API",
        25,
    ),
    ("createremotethread", "Remote thread injection API", 30),
    ("ntunmapviewofsection", "Process hollowing API", 35),
    (
        "setwindowshookex",
        "Keyboard/input hook API (keylogger indicator)",
        25,
    ),
    (
        "add-mppreference -exclusionpath",
        "Defender exclusion tampering",
        50,
    ),
    (
        "reg add \"hkcu\\software\\microsoft\\windows\\currentversion\\run",
        "Registry persistence command",
        30,
    ),
    ("schtasks /create", "Scheduled task persistence command", 25),
];

/// Fast multi-pattern byte/string IOC scanner using Aho-Corasick.
pub struct PatternEngine {
    ac: AhoCorasick,
    rules: Vec<(&'static str, u32)>,
}

impl PatternEngine {
    pub fn new() -> Self {
        let patterns: Vec<&str> = PATTERN_SPECS.iter().map(|s| s.0).collect();
        let rules: Vec<(&'static str, u32)> = PATTERN_SPECS.iter().map(|s| (s.1, s.2)).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .expect("valid pattern set");
        Self { ac, rules }
    }

    /// Stable content digest over all built-in heuristic patterns and weights.
    pub fn rule_digest() -> String {
        let mut h = Sha256::new();
        h.update(b"rustyscan-heuristics-v1\0");
        for (pat, label, weight) in PATTERN_SPECS {
            h.update(pat.as_bytes());
            h.update(b"\0");
            h.update(label.as_bytes());
            h.update(weight.to_le_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn scan_bytes(&self, data: &[u8], out: &mut HeuristicResult) {
        let mut seen = vec![false; self.rules.len()];
        for mat in self.ac.find_iter(data) {
            let idx = mat.pattern().as_usize();
            if !seen[idx] {
                seen[idx] = true;
                let (label, weight) = self.rules[idx];
                out.add(weight, label);
            }
        }
    }
}

impl Default for PatternEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute Shannon entropy (0.0 ..= 8.0 bits per byte).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Pure-Rust static PE32 / PE32+ analyzer: section entropy, RWX sections, known packer names.
pub fn analyze_pe(data: &[u8], out: &mut HeuristicResult) {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return;
    }
    let Some(pe_off) = read_u32(data, 0x3C).map(|v| v as usize) else {
        return;
    };
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return;
    }
    let Some(num_sections) = read_u16(data, pe_off + 6) else {
        return;
    };
    let Some(opt_size) = read_u16(data, pe_off + 20) else {
        return;
    };
    let sec_table = pe_off + 24 + opt_size as usize;
    let mut high_entropy_exec = 0u32;
    let mut rwx_sections = 0u32;
    let mut packer_hit: Option<String> = None;

    for i in 0..(num_sections as usize).min(64) {
        let off = sec_table + i * 40;
        let Some(hdr) = data.get(off..off + 40) else {
            break;
        };
        let raw_name = &hdr[0..8];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        let raw_size = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
        let raw_ptr = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
        let chars = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

        let is_exec = (chars & 0x2000_0000) != 0;
        let is_write = (chars & 0x8000_0000) != 0;
        let is_read = (chars & 0x4000_0000) != 0;

        if is_exec && is_write && is_read {
            rwx_sections += 1;
        }
        if name.starts_with("upx")
            || name.contains("themida")
            || name.contains("vmp")
            || name.contains("aspack")
            || name.contains("mpress")
        {
            packer_hit = Some(name.clone());
        }

        if is_exec && raw_size >= 4096 {
            let end = raw_ptr.saturating_add(raw_size).min(data.len());
            if raw_ptr < end {
                let sample_end = end.min(raw_ptr + 262_144);
                let ent = shannon_entropy(&data[raw_ptr..sample_end]);
                if ent >= 7.25 {
                    high_entropy_exec += 1;
                }
            }
        }
    }

    if let Some(p) = packer_hit {
        out.add(30, format!("Packed PE section detected ({p})"));
    }
    if high_entropy_exec > 0 {
        out.add(
            35,
            format!("High-entropy executable PE section ({high_entropy_exec} packed/encrypted)"),
        );
    }
    if rwx_sections > 0 {
        out.add(
            25,
            format!("Writable + executable (RWX) PE section ({rwx_sections})"),
        );
    }
}

/// Analyze a file's path + sampled content (up to 2 MiB) for PE heuristics and script/binary IOCs.
pub fn analyze_sample(path: &Path, sample: &[u8], patterns: &PatternEngine) -> HeuristicResult {
    let mut res = HeuristicResult::default();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower_path = path.to_string_lossy().to_ascii_lowercase();

    if sample.starts_with(b"MZ")
        && matches!(
            ext.as_str(),
            "jpg" | "jpeg" | "png" | "gif" | "pdf" | "txt" | "docx" | "xlsx" | "mp3" | "mp4"
        )
    {
        res.add(
            60,
            "PE executable header hidden under non-executable extension",
        );
    }

    if sample.starts_with(b"MZ")
        && matches!(ext.as_str(), "exe" | "dll" | "scr" | "sys" | "com" | "pyd")
    {
        analyze_pe(sample, &mut res);
        if res.score >= 25
            && (lower_path.contains("\\temp\\")
                || lower_path.contains("/temp/")
                || lower_path.contains("\\appdata\\roaming\\")
                || lower_path.contains("\\downloads\\")
                || lower_path.contains("/downloads/"))
        {
            res.add(15, "Located in high-risk user-writable folder");
        }
        patterns.scan_bytes(sample, &mut res);
    } else if matches!(
        ext.as_str(),
        "ps1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "hta" | "py" | "lnk"
    ) {
        patterns.scan_bytes(sample, &mut res);
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_and_patterns_work() {
        assert!(shannon_entropy(&[0u8; 4096]) < 0.01);
        let pseudo_random: Vec<u8> = (0..4096u32).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        assert!(shannon_entropy(&pseudo_random) > 7.9);

        let pe = PatternEngine::new();
        let script = b"powershell -EncodedCommand SQBFAFgA ; vssadmin delete shadows /all /quiet";
        let res = analyze_sample(Path::new(r"C:\Temp\drop.ps1"), script, &pe);
        assert!(res.is_flagged());
        assert!(res.score >= 80);
    }

    #[test]
    fn masqueraded_pe_flagged() {
        let pe = PatternEngine::new();
        let fake_jpg = b"MZ\x90\x00fake-pe-payload";
        let res = analyze_sample(Path::new(r"C:\Users\me\Downloads\photo.jpg"), fake_jpg, &pe);
        assert!(res.is_flagged());
        assert!(res.score >= 60);
    }
}
