//! Structured Windows Task Scheduler XML action parser & capability reviewer (v2).
//!
//! Replaces the legacy v1 raw-XML substring check (which falsely flagged standard
//! `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"` namespace URLs
//! and `<Description>` metadata links as suspicious commands).
//!
//! Guarantees:
//! - Full XML continues to be SHA-256 hashed for change tracking.
//! - Only `<Actions>` children (`<Exec>`, `<ComHandler>`, `<SendEmail>`, `<ShowMessage>`,
//!   or unknown action tags) are evaluated as task actions.
//! - XML namespaces, `<Author>`, `<Description>`, `<URI>`, and `<Documentation>` are
//!   treated strictly as metadata, never as executable commands.
//! - Explicitly distinguishes `Running` vs `Enabled` vs `Disabled` vs `Unavailable`,
//!   observed capabilities vs maliciousness, and `Review` vs `SignatureMatch`.
//! - Versions assessments (`classifier_version = 2`) so historical v1 findings can be
//!   superseded cleanly without erasing history.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TASK_CLASSIFIER_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Running,
    Enabled,
    Disabled,
    Unavailable,
}

impl TaskState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Unavailable => "State unavailable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskActionKind {
    Exec,
    ComHandler,
    SendEmail,
    ShowMessage,
    Unknown(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskReviewSeverity {
    Info,
    Review,
}

impl TaskReviewSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Review => "Review",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParsedTaskAction {
    pub index: usize,
    pub kind: TaskActionKind,
    pub command: Option<String>,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
    pub class_id: Option<String>,
    pub data: Option<String>,
    pub observed_capabilities: Vec<String>,
    pub review_recommended: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskAssessment {
    pub classifier_version: u32,
    pub task_path: String,
    pub state: TaskState,
    pub xml_sha256: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    pub actions_parse_status: String,
    pub actions: Vec<ParsedTaskAction>,
    pub observed_capabilities: Vec<String>,
    pub severity: TaskReviewSeverity,
    /// Explicitly `"task_review"`, `"task_info"`, or `"task_unavailable"` — never `"signature_match"`.
    pub finding_kind: String,
    pub is_signature_match: bool,
    pub xml_namespace_ignored: bool,
    pub summary: String,
}

/// Unescape common XML character entities inside element text.
fn unescape_xml(s: &str) -> String {
    let mut out = s
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    // Strip CDATA wrapper if present
    if let Some(inner) = out
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|v| v.strip_suffix("]]>"))
    {
        out = inner.to_string();
    }
    out.trim().to_string()
}

/// Strip XML comments (`<!-- ... -->`) so commented-out blocks are not mistaken for active actions.
fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Find the inner text of the first matching XML tag (local name, case-insensitive, supports namespace prefix).
fn extract_first_tag_inner(xml: &str, local_tag: &str) -> Option<String> {
    extract_all_tags(xml, local_tag)
        .into_iter()
        .next()
        .map(|(_, inner)| inner)
}

/// Extract all non-nested occurrences of a tag by local name (ignoring optional `ns:` prefix).
fn extract_all_tags(xml: &str, local_tag: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    let target_low = local_tag.to_ascii_lowercase();

    while pos < bytes.len() {
        let Some(rel_lt) = xml[pos..].find('<') else {
            break;
        };
        let open_start = pos + rel_lt;
        if xml[open_start..].starts_with("</")
            || xml[open_start..].starts_with("<?")
            || xml[open_start..].starts_with("<!")
        {
            pos = open_start + 1;
            continue;
        }
        let Some(rel_gt) = xml[open_start..].find('>') else {
            break;
        };
        let open_end = open_start + rel_gt;
        let tag_header = xml[open_start + 1..open_end].trim();
        let self_closing = tag_header.ends_with('/');
        let raw_name = tag_header
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = raw_name
            .rsplit_once(':')
            .map(|(_, l)| l)
            .unwrap_or(raw_name);
        if local.to_ascii_lowercase() == target_low {
            if self_closing {
                results.push((raw_name.to_string(), String::new()));
                pos = open_end + 1;
                continue;
            }
            let close_pat = format!("</{raw_name}>");
            let close_low = close_pat.to_ascii_lowercase();
            let rest = &xml[open_end + 1..];
            if let Some(close_rel) = find_ascii_case_insensitive(rest, &close_low) {
                let inner = rest[..close_rel].to_string();
                results.push((raw_name.to_string(), inner));
                pos = open_end + 1 + close_rel + close_pat.len();
                continue;
            } else {
                // Unclosed tag: stop scanning
                break;
            }
        }
        pos = open_end + 1;
    }
    results
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.to_ascii_lowercase();
    h.find(needle_lower)
}

/// Parse immediate child elements inside an `<Actions>...</Actions>` block.
fn parse_direct_child_elements(block: &str) -> Vec<(String, String)> {
    let mut children = Vec::new();
    let mut pos = 0usize;
    let len = block.len();
    while pos < len {
        let Some(rel_lt) = block[pos..].find('<') else {
            break;
        };
        let start = pos + rel_lt;
        if block[start..].starts_with("</")
            || block[start..].starts_with("<?")
            || block[start..].starts_with("<!")
        {
            pos = start + 2;
            continue;
        }
        let Some(rel_gt) = block[start..].find('>') else {
            break;
        };
        let open_end = start + rel_gt;
        let header = block[start + 1..open_end].trim();
        let self_closing = header.ends_with('/');
        let raw_name = header
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if raw_name.is_empty() {
            pos = open_end + 1;
            continue;
        }
        let local = raw_name
            .rsplit_once(':')
            .map(|(_, l)| l)
            .unwrap_or(raw_name)
            .to_string();
        if self_closing {
            children.push((local, String::new()));
            pos = open_end + 1;
            continue;
        }
        let close_tag = format!("</{raw_name}>");
        let close_low = close_tag.to_ascii_lowercase();
        let rest = &block[open_end + 1..];
        if let Some(close_rel) = find_ascii_case_insensitive(rest, &close_low) {
            children.push((local, rest[..close_rel].to_string()));
            pos = open_end + 1 + close_rel + close_tag.len();
        } else {
            // Malformed unclosed child element
            children.push((format!("__unclosed_{local}"), rest.to_string()));
            break;
        }
    }
    children
}

fn exe_basename(command: &str) -> String {
    let trimmed = command.trim().trim_matches('"').trim_matches('\'');
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Evaluate ONLY an extracted executable `<Command>` and `<Arguments>` pair
/// (never XML namespaces, descriptions, or author metadata).
pub fn assess_exec_action(
    index: usize,
    command: &str,
    arguments: Option<&str>,
    working_dir: Option<&str>,
) -> ParsedTaskAction {
    let cmd_clean = command.trim().to_string();
    let args_clean = arguments
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let wd_clean = working_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let base = exe_basename(&cmd_clean);
    let cmd_low = cmd_clean.to_ascii_lowercase();
    let args_low = args_clean.as_deref().unwrap_or("").to_ascii_lowercase();
    let combined_low = format!("{cmd_low} {args_low}");

    let mut caps = Vec::new();

    let is_script_host = matches!(
        base.as_str(),
        "powershell.exe"
            | "powershell"
            | "pwsh.exe"
            | "pwsh"
            | "cmd.exe"
            | "cmd"
            | "wscript.exe"
            | "wscript"
            | "cscript.exe"
            | "cscript"
            | "mshta.exe"
            | "mshta"
    );
    if is_script_host {
        caps.push(format!("script_host:{base}"));
    }

    let is_lolbin = matches!(
        base.as_str(),
        "rundll32.exe"
            | "rundll32"
            | "regsvr32.exe"
            | "regsvr32"
            | "certutil.exe"
            | "certutil"
            | "bitsadmin.exe"
            | "bitsadmin"
    );
    if is_lolbin {
        caps.push(format!("system_proxy_binary:{base}"));
    }

    if combined_low.contains("\\temp\\")
        || combined_low.contains("/temp/")
        || combined_low.contains("%temp%")
        || combined_low.contains("%tmp%")
        || combined_low.contains("\\downloads\\")
        || combined_low.contains("/downloads/")
    {
        caps.push("temp_or_downloads_path".into());
    }

    if combined_low.contains("http://") || combined_low.contains("https://") {
        caps.push("network_url_in_action".into());
    }

    if args_low.contains("-enc")
        || args_low.contains("-encodedcommand")
        || args_low.contains("-w hidden")
        || args_low.contains("-windowstyle hidden")
        || args_low.contains("frombase64string")
        || args_low.contains("downloadstring")
        || args_low.contains("invoke-webrequest")
        || args_low.contains("iwr ")
    {
        caps.push("obfuscated_or_hidden_invocation".into());
    }

    let review_recommended = !caps.is_empty();
    let reason = if caps.is_empty() {
        format!("Standard executable action `{cmd_clean}` with no script-host, download-URL, or temp-path indicators.")
    } else if caps.len() == 1 && is_script_host {
        format!(
            "Observed script-host capability (`{base}` with local arguments). Script hosts are used by both legitimate maintenance tasks and scripts; review publisher and script path (not a signature match)."
        )
    } else {
        format!(
            "Observed capabilities [{}] in executable action `{cmd_clean}` (review recommended; capability observation is not a malware signature match).",
            caps.join(", ")
        )
    };

    ParsedTaskAction {
        index,
        kind: TaskActionKind::Exec,
        command: Some(cmd_clean),
        arguments: args_clean,
        working_directory: wd_clean,
        class_id: None,
        data: None,
        observed_capabilities: caps,
        review_recommended,
        reason,
    }
}

/// Parse and assess a Windows scheduled task from its state and optional raw XML.
///
/// Full XML is hashed for change tracking; only `<Actions>` children are evaluated
/// as executable behavior.
pub fn parse_and_assess_task_xml(
    task_path: &str,
    state: TaskState,
    raw_xml: Option<&str>,
) -> TaskAssessment {
    let Some(xml) = raw_xml else {
        return TaskAssessment {
            classifier_version: TASK_CLASSIFIER_VERSION,
            task_path: task_path.to_string(),
            state,
            xml_sha256: None,
            author: None,
            description: None,
            actions_parse_status: "unavailable".into(),
            actions: vec![],
            observed_capabilities: vec![],
            severity: TaskReviewSeverity::Info,
            finding_kind: "task_unavailable".into(),
            is_signature_match: false,
            xml_namespace_ignored: false,
            summary: format!(
                "{} · Task XML unavailable (access denied or unreadable); actions could not be inspected.",
                state.label()
            ),
        };
    };

    let xml_sha256 = Some(hex::encode(Sha256::digest(xml.as_bytes())));
    let xml_namespace_ignored =
        xml.contains("schemas.microsoft.com/windows/2004/02/mit/task") || xml.contains("xmlns=");
    let cleaned = strip_xml_comments(xml);

    // Registration metadata (strictly provenance — NEVER fed into command classifier)
    let reg_block = extract_first_tag_inner(&cleaned, "RegistrationInfo");
    let author = reg_block
        .as_deref()
        .and_then(|b| extract_first_tag_inner(b, "Author"))
        .map(|s| unescape_xml(&s))
        .filter(|s| !s.is_empty());
    let description = reg_block
        .as_deref()
        .and_then(|b| extract_first_tag_inner(b, "Description"))
        .map(|s| unescape_xml(&s))
        .filter(|s| !s.is_empty());

    // Effective enabled state fallback from `<Settings><Enabled>` if caller only passed XML
    let effective_state = if state == TaskState::Unavailable {
        match extract_first_tag_inner(&cleaned, "Settings")
            .as_deref()
            .and_then(|b| extract_first_tag_inner(b, "Enabled"))
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("false") => TaskState::Disabled,
            Some("true") => TaskState::Enabled,
            _ => state,
        }
    } else {
        state
    };

    let Some(actions_block) = extract_first_tag_inner(&cleaned, "Actions") else {
        let looks_like_xml = cleaned.contains('<') && cleaned.contains('>');
        let status = if looks_like_xml {
            "no_actions"
        } else {
            "xml_unparseable"
        };
        return TaskAssessment {
            classifier_version: TASK_CLASSIFIER_VERSION,
            task_path: task_path.to_string(),
            state: effective_state,
            xml_sha256,
            author,
            description,
            actions_parse_status: status.into(),
            actions: vec![],
            observed_capabilities: vec![],
            severity: TaskReviewSeverity::Info,
            finding_kind: if status == "xml_unparseable" {
                "task_unavailable".into()
            } else {
                "task_info".into()
            },
            is_signature_match: false,
            xml_namespace_ignored,
            summary: format!(
                "{} · {}",
                effective_state.label(),
                if status == "xml_unparseable" {
                    "Task XML could not be parsed; actions uninspected."
                } else {
                    "Task defines no <Actions> block."
                }
            ),
        };
    };

    let raw_children = parse_direct_child_elements(&actions_block);
    let mut actions = Vec::new();
    let mut all_caps = Vec::new();
    let mut has_unknown = false;
    let mut any_review = false;

    for (idx, (tag, inner)) in raw_children.into_iter().enumerate() {
        let low = tag.to_ascii_lowercase();
        let parsed = match low.as_str() {
            "exec" => {
                let cmd = extract_first_tag_inner(&inner, "Command")
                    .map(|s| unescape_xml(&s))
                    .unwrap_or_default();
                let args = extract_first_tag_inner(&inner, "Arguments").map(|s| unescape_xml(&s));
                let wd =
                    extract_first_tag_inner(&inner, "WorkingDirectory").map(|s| unescape_xml(&s));
                if cmd.is_empty() {
                    has_unknown = true;
                    ParsedTaskAction {
                        index: idx,
                        kind: TaskActionKind::Exec,
                        command: None,
                        arguments: args,
                        working_directory: wd,
                        class_id: None,
                        data: None,
                        observed_capabilities: vec!["exec_missing_command".into()],
                        review_recommended: false,
                        reason: "Exec action has no <Command> element; action unreadable.".into(),
                    }
                } else {
                    assess_exec_action(idx, &cmd, args.as_deref(), wd.as_deref())
                }
            }
            "comhandler" => {
                let clsid = extract_first_tag_inner(&inner, "ClassId").map(|s| unescape_xml(&s));
                let data = extract_first_tag_inner(&inner, "Data").map(|s| unescape_xml(&s));
                ParsedTaskAction {
                    index: idx,
                    kind: TaskActionKind::ComHandler,
                    command: None,
                    arguments: None,
                    working_directory: None,
                    class_id: clsid.clone(),
                    data,
                    observed_capabilities: vec!["com_handler".into()],
                    review_recommended: false,
                    reason: format!(
                        "COM handler action ({}) — executable target is resolved via Windows COM registration rather than a direct command line.",
                        clsid.as_deref().unwrap_or("unknown CLSID")
                    ),
                }
            }
            "sendemail" => ParsedTaskAction {
                index: idx,
                kind: TaskActionKind::SendEmail,
                command: None,
                arguments: None,
                working_directory: None,
                class_id: None,
                data: None,
                observed_capabilities: vec![],
                review_recommended: false,
                reason: "Legacy SendEmail task action.".into(),
            },
            "showmessage" => ParsedTaskAction {
                index: idx,
                kind: TaskActionKind::ShowMessage,
                command: None,
                arguments: None,
                working_directory: None,
                class_id: None,
                data: None,
                observed_capabilities: vec![],
                review_recommended: false,
                reason: "Legacy ShowMessage task action.".into(),
            },
            _ => {
                has_unknown = true;
                ParsedTaskAction {
                    index: idx,
                    kind: TaskActionKind::Unknown(tag.clone()),
                    command: None,
                    arguments: None,
                    working_directory: None,
                    class_id: None,
                    data: None,
                    observed_capabilities: vec![format!("unknown_action:{tag}")],
                    review_recommended: false,
                    reason: format!(
                        "Unrecognized or unreadable task action element <{tag}>; reported honestly without guessing."
                    ),
                }
            }
        };

        if parsed.review_recommended {
            any_review = true;
        }
        for c in &parsed.observed_capabilities {
            if !all_caps.contains(c) {
                all_caps.push(c.clone());
            }
        }
        actions.push(parsed);
    }

    let actions_parse_status = if actions.is_empty() {
        "no_actions".to_string()
    } else if has_unknown {
        "partial_unknown".to_string()
    } else {
        "parsed".to_string()
    };

    let severity = if any_review {
        TaskReviewSeverity::Review
    } else {
        TaskReviewSeverity::Info
    };

    let finding_kind = if any_review {
        "task_review".to_string()
    } else {
        "task_info".to_string()
    };

    let summary = if any_review {
        let flagged_idx: Vec<String> = actions
            .iter()
            .filter(|a| a.review_recommended)
            .map(|a| format!("#{}", a.index + 1))
            .collect();
        format!(
            "{} · {} action(s) parsed; action {} observed [{}] (capability review, not a signature match).",
            effective_state.label(),
            actions.len(),
            flagged_idx.join(", "),
            all_caps.join(", ")
        )
    } else if has_unknown {
        format!(
            "{} · {} action(s) parsed with unrecognized/unreadable action element(s); inspect manually if unfamiliar.",
            effective_state.label(),
            actions.len()
        )
    } else {
        format!(
            "{} · {} action(s) parsed cleanly with no review triggers.",
            effective_state.label(),
            actions.len()
        )
    };

    TaskAssessment {
        classifier_version: TASK_CLASSIFIER_VERSION,
        task_path: task_path.to_string(),
        state: effective_state,
        xml_sha256,
        author,
        description,
        actions_parse_status,
        actions,
        observed_capabilities: all_caps,
        severity,
        finding_kind,
        is_signature_match: false,
        xml_namespace_ignored,
        summary,
    }
}

/// Identify legacy v1 scheduled-task review rows that were emitted by the raw-XML
/// substring check (`src/windows.rs` pre-v3.3.1), so callers can version and supersede
/// them while preserving historical records.
pub fn is_legacy_v1_task_finding(category: &str, detail: &str) -> bool {
    category == "Task"
        && detail.contains("Task action uses a script host, temp path, or download URL.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const STD_NS_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Contoso Software</Author>
    <Description>Routine updater check.</Description>
    <URI>\ContosoUpdater</URI>
  </RegistrationInfo>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Program Files\Contoso\Updater.exe</Command>
      <Arguments>--silent-check</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    const DESC_URL_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Vendor Corp</Author>
    <Description>See https://vendor.example.com/help and powershell docs for details.</Description>
  </RegistrationInfo>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Program Files\Vendor\Helper.exe"</Command>
      <Arguments>--mode=background</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    const DISABLED_SCRIPT_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>-NoProfile -File "C:\Scripts\cleanup.ps1"</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    const MULTI_ACTION_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <Exec>
      <Command>C:\Program Files\App\launcher.exe</Command>
      <Arguments>--init</Arguments>
    </Exec>
    <Exec>
      <Command>C:\Windows\System32\wscript.exe</Command>
      <Arguments>C:\Users\Public\Temp\sync.vbs https://cdn.example.invalid/job</Arguments>
    </Exec>
  </Actions>
</Task>"#;

    const COM_AND_UNKNOWN_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author">
    <ComHandler>
      <ClassId>{01234567-89AB-CDEF-0123-456789ABCDEF}</ClassId>
    </ComHandler>
    <CustomVendorAction>
      <Payload>opaque</Payload>
    </CustomVendorAction>
  </Actions>
</Task>"#;

    #[test]
    fn namespace_only_and_description_url_never_false_positive() {
        let a = parse_and_assess_task_xml("\\ContosoUpdater", TaskState::Enabled, Some(STD_NS_XML));
        assert_eq!(a.classifier_version, 2);
        assert_eq!(a.severity, TaskReviewSeverity::Info);
        assert!(a.xml_namespace_ignored);
        assert!(a.xml_sha256.is_some());
        assert_eq!(a.actions.len(), 1);
        assert!(!a.actions[0].review_recommended);
        assert!(!a.is_signature_match);

        let b = parse_and_assess_task_xml("\\VendorHelper", TaskState::Enabled, Some(DESC_URL_XML));
        assert_eq!(b.severity, TaskReviewSeverity::Info);
        assert!(b.observed_capabilities.is_empty());
        assert!(b
            .description
            .as_deref()
            .unwrap()
            .contains("https://vendor.example.com"));
    }

    #[test]
    fn disabled_legitimate_script_multi_action_com_and_unavailable_handled_truthfully() {
        // Disabled legitimate script distinguishes Disabled state and capability != malware
        let dis = parse_and_assess_task_xml(
            "\\MaintenanceScript",
            TaskState::Disabled,
            Some(DISABLED_SCRIPT_XML),
        );
        assert_eq!(dis.state, TaskState::Disabled);
        assert_eq!(dis.severity, TaskReviewSeverity::Review);
        assert!(!dis.is_signature_match);
        assert!(dis.summary.starts_with("Disabled"));
        assert!(dis.summary.contains("not a signature match"));

        // Multi-action task parses BOTH actions; action 0 clean, action 1 flagged
        let multi =
            parse_and_assess_task_xml("\\MultiTask", TaskState::Running, Some(MULTI_ACTION_XML));
        assert_eq!(multi.state, TaskState::Running);
        assert_eq!(multi.actions.len(), 2);
        assert!(!multi.actions[0].review_recommended);
        assert!(multi.actions[1].review_recommended);
        assert!(multi
            .observed_capabilities
            .iter()
            .any(|c| c.contains("script_host")));
        assert!(multi
            .observed_capabilities
            .iter()
            .any(|c| c == "network_url_in_action"));
        assert!(multi
            .observed_capabilities
            .iter()
            .any(|c| c == "temp_or_downloads_path"));

        // COM handler + unknown action reported honestly without false-positive malicious claim
        let com =
            parse_and_assess_task_xml("\\ComCustom", TaskState::Enabled, Some(COM_AND_UNKNOWN_XML));
        assert_eq!(com.actions.len(), 2);
        assert_eq!(com.actions_parse_status, "partial_unknown");
        assert_eq!(com.actions[0].kind, TaskActionKind::ComHandler);
        assert!(matches!(com.actions[1].kind, TaskActionKind::Unknown(_)));
        assert_eq!(com.severity, TaskReviewSeverity::Info);

        // Unavailable task XML reported honestly
        let unavail = parse_and_assess_task_xml("\\LockedTask", TaskState::Unavailable, None);
        assert_eq!(unavail.actions_parse_status, "unavailable");
        assert_eq!(unavail.finding_kind, "task_unavailable");
        assert_eq!(unavail.severity, TaskReviewSeverity::Info);
        assert!(unavail.xml_sha256.is_none());

        // Legacy v1 row detection works
        assert!(is_legacy_v1_task_finding(
            "Task",
            "Enabled · Task action uses a script host, temp path, or download URL."
        ));
        assert!(!is_legacy_v1_task_finding("Task", &multi.summary));
    }
}
