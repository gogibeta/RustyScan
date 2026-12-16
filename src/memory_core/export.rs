use crate::memory_core::model::*;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct SanitizedProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub parent_status: String,
    pub age_secs: Option<u64>,
    pub private_ws_bytes: Option<u64>,
    pub private_ws_is_estimate: bool,
    pub total_ws_bytes: Option<u64>,
    pub private_commit_bytes: Option<u64>,
    pub cpu_pct: Option<f64>,
    pub private_ws_delta_bytes: Option<i64>,
    pub has_visible_window: bool,
    pub sanitized_image_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SanitizedSnapshotExport {
    pub schema_version: u32,
    pub note: &'static str,
    pub breakdown: SystemMemoryBreakdown,
    pub groups: Vec<AppGroupRow>,
    pub processes: Vec<SanitizedProcessRecord>,
    pub findings: Vec<MemoryFinding>,
}

/// Strips user profile directories and usernames so exports contain no personal paths or secrets.
pub fn sanitize_path(path: &str, user_profile: Option<&str>) -> String {
    let mut s = path.to_string();
    if let Some(profile) = user_profile {
        if !profile.is_empty() {
            let p_lower = profile.to_ascii_lowercase();
            let s_lower = s.to_ascii_lowercase();
            if s_lower.starts_with(&p_lower) {
                s = format!("<USER_PROFILE>{}", &s[profile.len()..]);
            }
        }
    }
    // Generic fallback for C:\Users\<name>\...
    let lower = s.to_ascii_lowercase();
    if let Some(idx) = lower.find(":\\users\\") {
        let after_users = idx + ":\\users\\".len();
        if let Some(rel_slash) = s[after_users..].find('\\') {
            let end_user = after_users + rel_slash;
            s = format!("{}\\<USER>{}", &s[..idx + 7], &s[end_user..]);
        }
    }
    s
}

pub fn build_sanitized_export(
    snapshot: &MemorySnapshot,
    user_profile: Option<&str>,
) -> SanitizedSnapshotExport {
    let processes = snapshot
        .processes
        .iter()
        .map(|p| SanitizedProcessRecord {
            pid: p.pid,
            parent_pid: p.parent_pid,
            name: p.name.clone(),
            parent_status: p.parent_status.label(),
            age_secs: p.age_secs,
            private_ws_bytes: p.private_ws_bytes,
            private_ws_is_estimate: p.private_ws_is_estimate,
            total_ws_bytes: p.total_ws_bytes,
            private_commit_bytes: p.private_commit_bytes,
            cpu_pct: p.cpu_pct,
            private_ws_delta_bytes: p.private_ws_delta_bytes,
            has_visible_window: p.has_visible_window,
            sanitized_image_path: p
                .image_path
                .as_deref()
                .map(|path| sanitize_path(path, user_profile)),
        })
        .collect();

    // Strip window titles from group export to avoid leaking document titles.
    let groups = snapshot
        .groups
        .iter()
        .map(|g| {
            let mut clean = g.clone();
            clean.primary_window_title = None;
            clean
        })
        .collect();

    SanitizedSnapshotExport {
        schema_version: 1,
        note: "Sanitized local Memory Manager snapshot. No command lines, window titles, or user profile paths are included.",
        breakdown: snapshot.breakdown.clone(),
        groups,
        processes,
        findings: snapshot.findings.clone(),
    }
}

pub fn export_json(
    snapshot: &MemorySnapshot,
    user_profile: Option<&str>,
) -> Result<String, String> {
    let payload = build_sanitized_export(snapshot, user_profile);
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

pub fn export_csv(snapshot: &MemorySnapshot, user_profile: Option<&str>) -> String {
    let mut out = String::from(
        "pid,parent_pid,name,parent_status,age_secs,private_ws_bytes,private_ws_is_estimate,total_ws_bytes,private_commit_bytes,cpu_pct,private_ws_delta_bytes,image_path\n",
    );
    for p in &snapshot.processes {
        let img = p
            .image_path
            .as_deref()
            .map(|s| sanitize_path(s, user_profile))
            .unwrap_or_default()
            .replace('"', "\"\"");
        let name = p.name.replace('"', "\"\"");
        let status = p.parent_status.label().replace('"', "\"\"");
        out.push_str(&format!(
            "{},{},\"{}\",\"{}\",{},{},{},{},{},{},{},\"{}\"\n",
            p.pid,
            p.parent_pid,
            name,
            status,
            p.age_secs.map(|v| v.to_string()).unwrap_or_default(),
            p.private_ws_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            p.private_ws_is_estimate,
            p.total_ws_bytes.map(|v| v.to_string()).unwrap_or_default(),
            p.private_commit_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            p.cpu_pct.map(|v| format!("{v:.2}")).unwrap_or_default(),
            p.private_ws_delta_bytes
                .map(|v| v.to_string())
                .unwrap_or_default(),
            img
        ));
    }
    out
}
