//! Shared typed command engine, opt-in Agent Access policy, expiring state-bound
//! approval plans, redacted audit logging, cooperative async job engine, full typed
//! settings control, native headless collectors, doctor diagnostics, isolated
//! self-test runner, and MCP stdio protocol for `rustyscanctl` and RustyScan.
//!
//! Security & Headless-First Model (v3.3.0):
//! - Strictly local current-user-only state/IPC (no HTTP listener, no remote access).
//! - Headless-first: every supported capability works with the desktop GUI closed,
//!   creating zero visible windows and requiring zero screenshots or UI automation.
//! - Disabled by default (`agent_policy.json` -> `enabled: false`).
//! - Separate `allow_read` and `allow_scoped_write` scopes.
//! - Consequential mutations require creating an expiring, state-bound `ActionPlan`
//!   which MUST be independently approved by the user in the desktop app or via
//!   an interactive human TTY (`rustyscanctl plans approve-interactive <plan_id>`).
//! - Agents cannot enable their own access, widen permissions, or self-approve plans.

use crate::{
    canary_core,
    cleanup_core::{self, CleanupCandidate},
    data_root::{
        acquire_file_lock, append_jsonl_in, now_iso_utc, now_unix_ms, now_unix_secs, read_bounded,
        read_json_in, read_typed_in, redact_text, write_json_in, write_typed_in,
    },
    layout_audit,
    memory_core::{
        export::{export_csv, export_json},
        model::MemorySettings,
    },
    monitor_core,
    native_collectors::{self, MemoryQueryOptions},
    routes::{resolve_route, resolve_subtab, ROUTE_SPECS},
    scan_core::{self, CleanCacheV2, RuleSnapshot, RuleSnapshotSettings},
    settings_core,
    vault_core::{self, RestoreConflictPolicy},
    version::{
        APP_NAME, APP_VERSION, CLI_NAME, CLI_SCHEMA_VERSION, MCP_PROTOCOL_VERSION,
        SCAN_ENGINE_VERSION, SUPPORTED_CLI_SCHEMAS,
    },
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

pub const POLICY_FILE: &str = "agent_policy.json";
pub const PLANS_FILE: &str = "agent_plans.json";
pub const JOBS_FILE: &str = "agent_jobs.json";
pub const AUDIT_LOG_FILE: &str = "agent_audit.jsonl";
pub const UI_STATE_FILE: &str = "ui_state.json";
pub const UI_CMD_FILE: &str = "ui_commands.json";
pub const DESKTOP_HEARTBEAT_FILE: &str = "desktop_heartbeat.json";
pub const MEMORY_SNAPSHOT_FILE: &str = "memory_snapshot.json";

static JOBS_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn jobs_lock() -> &'static Mutex<()> {
    JOBS_IO_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSession {
    pub session_id: String,
    pub client_name: String,
    pub transport: String,
    pub pid: u32,
    pub created_at: String,
    pub last_seen_at: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub allow_read: bool,
    pub allow_scoped_write: bool,
    pub approval_ttl_secs: u64,
    pub sessions: Vec<AgentSession>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_read: true,
            allow_scoped_write: false,
            approval_ttl_secs: 600,
            sessions: Vec::new(),
        }
    }
}

impl AgentPolicy {
    pub fn load(data_dir: &Path) -> Self {
        let _fl = acquire_file_lock(data_dir, "agent_policy", 5_000);
        read_typed_in::<Self>(data_dir, POLICY_FILE).unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> io::Result<()> {
        let _fl = acquire_file_lock(data_dir, "agent_policy", 5_000);
        write_typed_in(data_dir, POLICY_FILE, self)
    }

    fn save_unlocked(&self, data_dir: &Path) -> io::Result<()> {
        write_typed_in(data_dir, POLICY_FILE, self)
    }

    pub fn is_session_revoked(&self, session_id: &str) -> bool {
        self.sessions
            .iter()
            .any(|s| s.session_id == session_id && s.revoked)
    }

    pub fn touch_session(&mut self, session_id: &str, client_name: &str, transport: &str) {
        let now = now_iso_utc();
        if let Some(s) = self
            .sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
        {
            s.last_seen_at = now;
            s.pid = std::process::id();
        } else {
            self.sessions.push(AgentSession {
                session_id: session_id.to_string(),
                client_name: client_name.to_string(),
                transport: transport.to_string(),
                pid: std::process::id(),
                created_at: now.clone(),
                last_seen_at: now,
                revoked: false,
            });
            if self.sessions.len() > 64 {
                self.sessions.remove(0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Pending,
    Approved,
    Executed,
    Rejected,
    Expired,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionPlan {
    pub plan_id: String,
    pub action: String,
    pub summary: String,
    pub targets: Vec<String>,
    pub params: Value,
    pub state_fingerprint: String,
    pub created_at: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub status: PlanStatus,
    pub created_by_session: String,
    pub decision_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_result: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    CancelRequested,
    Cancelled,
    Completed,
    Failed,
    Interrupted,
}

impl JobStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Completed | Self::Failed | Self::Interrupted
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub kind: String,
    pub status: JobStatus,
    pub target: Option<String>,
    pub rule_digest: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
    pub progress_done: u64,
    pub progress_total: u64,
    #[serde(default)]
    pub worker_pid: Option<u32>,
    #[serde(default)]
    pub scan_options: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub session_id: String,
    pub client: String,
    pub transport: String,
    pub command: String,
    pub scope: String,
    pub decision: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DesktopHeartbeat {
    pub pid: u32,
    pub active_page: String,
    #[serde(default)]
    pub active_subtab: Option<String>,
    pub updated_at_unix: u64,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiStateSync {
    pub desktop_running: bool,
    pub saved_route: String,
    #[serde(default)]
    pub saved_subtab: Option<String>,
    pub active_page: Option<String>,
    #[serde(default)]
    pub active_subtab: Option<String>,
    pub theme: String,
    pub open_alerts: usize,
    pub pending_plans: usize,
    pub monitor_active: bool,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandContext {
    pub data_dir: PathBuf,
    pub session_id: String,
    pub client_name: String,
    pub transport: String,
    #[serde(default)]
    pub isolated: bool,
    #[serde(skip)]
    pub isolation_audit: Option<std::sync::Arc<crate::data_root::IsolationAuditCounters>>,
}

impl CommandContext {
    pub fn new(
        data_dir: PathBuf,
        client_name: impl Into<String>,
        transport: impl Into<String>,
    ) -> Self {
        let mut r = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut r);
        Self {
            data_dir,
            session_id: format!("sess-{}-{}", std::process::id(), hex::encode(r)),
            client_name: client_name.into(),
            transport: transport.into(),
            isolated: crate::data_root::is_env_test_mode(),
            isolation_audit: None,
        }
    }

    pub fn new_isolated(
        data_dir: PathBuf,
        client_name: impl Into<String>,
        transport: impl Into<String>,
    ) -> Self {
        let mut ctx = Self::new(data_dir, client_name, transport);
        ctx.isolated = true;
        ctx.isolation_audit = Some(std::sync::Arc::new(
            crate::data_root::IsolationAuditCounters::default(),
        ));
        ctx
    }

    fn new_isolated_with_audit(
        data_dir: PathBuf,
        client_name: impl Into<String>,
        transport: impl Into<String>,
        audit: Option<std::sync::Arc<crate::data_root::IsolationAuditCounters>>,
    ) -> Self {
        let mut ctx = Self::new(data_dir, client_name, transport);
        ctx.isolated = true;
        ctx.isolation_audit = audit;
        ctx
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    PublicDiscovery,
    Read,
    ScopedWrite,
    PlanOnly,
    HumanOnly,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicDiscovery => "public_discovery",
            Self::Read => "read",
            Self::ScopedWrite => "scoped_write",
            Self::PlanOnly => "plan_requires_human_approval",
            Self::HumanOnly => "human_ui_only",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiResponse {
    pub ok: bool,
    pub schema_version: String,
    pub app_version: String,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiResponse {
    pub fn ok(command: &str, data: Value) -> Self {
        Self {
            ok: true,
            schema_version: CLI_SCHEMA_VERSION.into(),
            app_version: APP_VERSION.into(),
            command: command.into(),
            data: Some(data),
            error: None,
        }
    }

    pub fn err(command: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            schema_version: CLI_SCHEMA_VERSION.into(),
            app_version: APP_VERSION.into(),
            command: command.into(),
            data: None,
            error: Some(ApiError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}-{}-{}", now_unix_ms(), hex::encode(b))
}

fn sha256_str(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn load_plans(data_dir: &Path) -> Vec<ActionPlan> {
    let _fl = acquire_file_lock(data_dir, "agent_plans", 5_000);
    let mut plans: Vec<ActionPlan> = read_typed_in(data_dir, PLANS_FILE).unwrap_or_default();
    let now = now_unix_secs();
    let mut changed = false;
    for p in &mut plans {
        if p.status == PlanStatus::Pending && now > p.expires_at_unix {
            p.status = PlanStatus::Expired;
            p.decision_note = Some("Plan expired before user approval.".into());
            changed = true;
        }
    }
    if changed {
        let _ = write_typed_in(data_dir, PLANS_FILE, &plans);
    }
    plans
}

pub fn save_plans(data_dir: &Path, plans: &[ActionPlan]) -> io::Result<()> {
    let _fl = acquire_file_lock(data_dir, "agent_plans", 5_000);
    write_typed_in(data_dir, PLANS_FILE, &plans)
}

pub fn load_jobs(data_dir: &Path) -> Vec<JobRecord> {
    let _g = jobs_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _fl = acquire_file_lock(data_dir, "agent_jobs", 5_000);
    let mut jobs: Vec<JobRecord> = read_typed_in(data_dir, JOBS_FILE).unwrap_or_default();
    let mut changed = false;
    for j in &mut jobs {
        if matches!(j.status, JobStatus::Running | JobStatus::CancelRequested) {
            if let Some(pid) = j.worker_pid {
                if pid != std::process::id() && !monitor_core::is_pid_alive(pid) {
                    let cancel_flag = data_dir.join(format!("cancel_{}.flag", j.job_id));
                    j.status = if j.status == JobStatus::CancelRequested || cancel_flag.exists() {
                        JobStatus::Cancelled
                    } else {
                        JobStatus::Interrupted
                    };
                    if j.finished_at.is_none() {
                        j.finished_at = Some(now_iso_utc());
                    }
                    changed = true;
                }
            }
        }
    }
    if changed {
        let _ = write_typed_in(data_dir, JOBS_FILE, &jobs);
    }
    jobs
}

pub fn save_jobs(data_dir: &Path, jobs: &[JobRecord]) -> io::Result<()> {
    let _g = jobs_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _fl = acquire_file_lock(data_dir, "agent_jobs", 5_000);
    write_typed_in(data_dir, JOBS_FILE, &jobs)
}

/// Atomic state-machine update for a single job that enforces terminal-state safety:
/// late worker writes can NEVER overwrite an already-terminal `Cancelled` state.
fn mutate_job<F>(data_dir: &Path, job_id: &str, f: F) -> Option<JobRecord>
where
    F: FnOnce(&mut JobRecord),
{
    let _g = jobs_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _fl = acquire_file_lock(data_dir, "agent_jobs", 5_000);
    let mut jobs: Vec<JobRecord> = read_typed_in(data_dir, JOBS_FILE).unwrap_or_default();
    let job = jobs.iter_mut().find(|j| j.job_id == job_id)?;
    f(job);
    let out = job.clone();
    if jobs.len() > 200 {
        jobs.drain(0..jobs.len() - 200);
    }
    let _ = write_typed_in(data_dir, JOBS_FILE, &jobs);
    Some(out)
}

fn insert_job(data_dir: &Path, job: JobRecord) {
    let _g = jobs_lock().lock().unwrap_or_else(|e| e.into_inner());
    let _fl = acquire_file_lock(data_dir, "agent_jobs", 5_000);
    let mut jobs: Vec<JobRecord> = read_typed_in(data_dir, JOBS_FILE).unwrap_or_default();
    jobs.push(job);
    if jobs.len() > 200 {
        jobs.drain(0..jobs.len() - 200);
    }
    let _ = write_typed_in(data_dir, JOBS_FILE, &jobs);
}

pub fn load_audit_entries(data_dir: &Path, limit: usize) -> Vec<AuditEntry> {
    let path = data_dir.join(AUDIT_LOG_FILE);
    let Some(bytes) = read_bounded(&path, 8 * 1024 * 1024) else {
        return vec![];
    };
    let mut rows: Vec<AuditEntry> = String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
        .collect();
    if rows.len() > limit {
        rows.drain(0..rows.len() - limit);
    }
    rows
}

fn log_audit(ctx: &CommandContext, command: &str, scope: Scope, decision: &str, detail: &str) {
    let entry = AuditEntry {
        timestamp: now_iso_utc(),
        session_id: ctx.session_id.clone(),
        client: ctx.client_name.clone(),
        transport: ctx.transport.clone(),
        command: command.to_string(),
        scope: scope.as_str().to_string(),
        decision: decision.to_string(),
        detail: redact_text(detail),
    };
    let _ = append_jsonl_in(&ctx.data_dir, AUDIT_LOG_FILE, &json!(entry));
}

pub fn command_scope(cmd: &str) -> Option<Scope> {
    match cmd {
        "capabilities" | "health" | "doctor" => Some(Scope::PublicDiscovery),
        "settings.schema"
        | "settings.get"
        | "settings.defaults"
        | "settings.validate"
        | "settings.diff"
        | "settings.export"
        | "settings.import_preview"
        | "scan.results"
        | "jobs.list"
        | "jobs.status"
        | "jobs.wait"
        | "monitor.status"
        | "alerts.list"
        | "alerts.list_false_positives"
        | "signatures.status"
        | "cache.status"
        | "quarantine.list"
        | "startup.list"
        | "network.snapshot"
        | "browsers.list"
        | "canary.status"
        | "cleanup.preview"
        | "cleanup.catalog"
        | "memory.snapshot"
        | "memory.groups"
        | "memory.tree"
        | "memory.history"
        | "memory.findings"
        | "memory.alerts"
        | "memory.processes"
        | "memory.spikes"
        | "memory.browser_attribution"
        | "activity.list"
        | "ui.state"
        | "ui.layout_audit"
        | "plans.list"
        | "plans.status"
        | "agent.status"
        | "agent.audit" => Some(Scope::Read),
        "settings.apply"
        | "settings.reset"
        | "settings.rollback"
        | "scan.start"
        | "scan.cancel"
        | "jobs.cancel"
        | "monitor.start"
        | "monitor.stop"
        | "monitor.restart"
        | "monitor.set"
        | "alerts.dismiss"
        | "alerts.restore"
        | "alerts.mark_false_positive"
        | "alerts.undo_false_positive"
        | "cache.reset"
        | "canary.arm"
        | "canary.disarm"
        | "report.export"
        | "ui.navigate" => Some(Scope::ScopedWrite),
        "settings.plan_update"
        | "signatures.plan_import"
        | "signatures.plan_clear"
        | "quarantine.plan_add"
        | "quarantine.plan_restore"
        | "quarantine.plan_delete"
        | "startup.plan_toggle"
        | "cleanup.plan_apply"
        | "memory.plan_close"
        | "memory.plan_force_end"
        | "memory.plan_tab_action" => Some(Scope::PlanOnly),
        "plans.approve" | "plans.reject" | "agent.enable" | "agent.disable"
        | "agent.set_policy" => Some(Scope::HumanOnly),
        _ => None,
    }
}

/// Complete capability catalog exposed by `capabilities --json` and MCP `tools/list`.
/// Every listed capability MUST have a real handler in `dispatch_authorized` and a
/// matching `command_scope` entry (enforced by automated capability-coverage tests).
pub fn capability_definitions() -> Vec<Value> {
    let mem_query_props = json!({
        "type": "object",
        "properties": {
            "refresh": {"type": "boolean"},
            "max_age_secs": {"type": "integer"},
            "samples": {"type": "integer"},
            "interval_ms": {"type": "integer"}
        }
    });

    let specs: Vec<(&str, &str, &str, Value)> = vec![
        ("capabilities", "public_discovery", "List RustyScan CLI/MCP capabilities, scopes, schema versions, and approval boundaries.", json!({"type":"object","properties":{}})),
        ("health", "public_discovery", "Return product version, rule digest, live monitor status, desktop status, and agent access state.", json!({"type":"object","properties":{}})),
        ("doctor", "public_discovery", "Run a single per-module diagnostic health report with statuses, causes, and fixes.", json!({"type":"object","properties":{}})),

        // Full typed settings control
        ("settings.schema", "read", "Return the full typed settings schema, defaults, value ranges, mutability boundaries, and GUI control mapping.", json!({"type":"object","properties":{}})),
        ("settings.get", "read", "Read full typed AppSettings, current revision, and backward-compatible preference summary.", json!({"type":"object","properties":{}})),
        ("settings.defaults", "read", "Return default AppSettings values across all product modules.", json!({"type":"object","properties":{}})),
        ("settings.validate", "read", "Validate a settings patch without writing; rejects unknown keys, invalid enums, out-of-range values, and forbidden policy keys.", json!({"type":"object","properties":{"changes":{"type":"object"}},"required":["changes"]})),
        ("settings.diff", "read", "Compute field-level diff between current persisted settings and a proposed patch.", json!({"type":"object","properties":{"changes":{"type":"object"}},"required":["changes"]})),
        ("settings.apply", "scoped_write", "Atomically apply validated safe application preferences with optional revision check and {old, requested, persisted, effective} receipt.", json!({"type":"object","properties":{"changes":{"type":"object"},"expected_rev":{"type":"integer"}},"required":["changes"]})),
        ("settings.plan_update", "plan_requires_human_approval", "Validate and propose a state-bound human-approval plan for system/protection settings updates.", json!({"type":"object","properties":{"changes":{"type":"object"},"expected_rev":{"type":"integer"}},"required":["changes"]})),
        ("settings.reset", "scoped_write", "Reset settings to typed defaults with optional revision check and rollback history entry.", json!({"type":"object","properties":{"expected_rev":{"type":"integer"}}})),
        ("settings.export", "read", "Export versioned AppSettings JSON bundle for backup or migration.", json!({"type":"object","properties":{}})),
        ("settings.import_preview", "read", "Validate and preview an imported settings bundle without applying changes.", json!({"type":"object","properties":{"bundle":{"type":"object"}},"required":["bundle"]})),
        ("settings.rollback", "scoped_write", "Roll back settings to the previous or specified target revision.", json!({"type":"object","properties":{"target_rev":{"type":"integer"}}})),

        // Scans & cooperative async jobs
        ("scan.start", "scoped_write", "Start a local file or folder scan bound to the active rule snapshot digest (supports sync or async: true returning job_id immediately).", json!({"type":"object","properties":{"path":{"type":"string"},"archives":{"type":"boolean"},"heuristics":{"type":"boolean"},"async":{"type":"boolean"}},"required":["path"]})),
        ("scan.results", "read", "Read latest saved scan report findings and coverage counts.", json!({"type":"object","properties":{"mode":{"type":"string"}}})),
        ("scan.cancel", "scoped_write", "Request real cooperative cancellation of a queued or running scan job by job_id.", json!({"type":"object","properties":{"job_id":{"type":"string"}},"required":["job_id"]})),
        ("jobs.list", "read", "List tracked local automation jobs with terminal-safe status.", json!({"type":"object","properties":{}})),
        ("jobs.status", "read", "Fetch status, progress, rule digest, and output of a job by job_id.", json!({"type":"object","properties":{"job_id":{"type":"string"}},"required":["job_id"]})),
        ("jobs.wait", "read", "Wait for a job to reach a terminal state (completed, cancelled, failed, interrupted) up to timeout_ms.", json!({"type":"object","properties":{"job_id":{"type":"string"},"timeout_ms":{"type":"integer"}},"required":["job_id"]})),
        ("jobs.cancel", "scoped_write", "Request cooperative cancellation of a tracked job by job_id.", json!({"type":"object","properties":{"job_id":{"type":"string"}},"required":["job_id"]})),

        // Real native monitor worker
        ("monitor.status", "read", "Inspect real-time monitor worker desired_state vs actual_state, PID, heartbeat age, watched roots, and event/alert counters.", json!({"type":"object","properties":{}})),
        ("monitor.start", "scoped_write", "Start the native per-user headless monitor worker and verify live running heartbeat.", json!({"type":"object","properties":{}})),
        ("monitor.stop", "scoped_write", "Stop the native per-user headless monitor worker and verify clean exit.", json!({"type":"object","properties":{}})),
        ("monitor.restart", "scoped_write", "Restart the native per-user headless monitor worker cleanly.", json!({"type":"object","properties":{}})),
        ("monitor.set", "scoped_write", "Enable (start) or disable (stop) the real per-user headless monitor worker.", json!({"type":"object","properties":{"enabled":{"type":"boolean"}},"required":["enabled"]})),

        // Alerts, signatures, cache
        ("alerts.list", "read", "List open, historical (persistent across unrelated scans), and optionally dismissed security and monitor alerts.", json!({"type":"object","properties":{"include_dismissed":{"type":"boolean"}}})),
        ("alerts.dismiss", "scoped_write", "Dismiss an alert by key with an optional label.", json!({"type":"object","properties":{"key":{"type":"string"},"label":{"type":"string"}},"required":["key"]})),
        ("alerts.restore", "scoped_write", "Restore a previously dismissed alert by key.", json!({"type":"object","properties":{"key":{"type":"string"}},"required":["key"]})),
        ("alerts.mark_false_positive", "scoped_write", "Record a strictly scoped false-positive exception bound to exact verified SHA-256 content hash, exact path, and finding scope (filename_review, heuristic_review, or signature_match); explicitly reports ERR_UNSUPPORTED if digest/scope is unavailable.", json!({"type":"object","properties":{"sha256":{"type":"string"},"path":{"type":"string"},"finding_scope":{"type":"string","enum":["filename_review","heuristic_review","signature_match"]},"alert_id":{"type":"string"},"reason":{"type":"string"}},"required":["sha256","path"]})),
        ("alerts.undo_false_positive", "scoped_write", "Undo/remove a previously recorded scoped false-positive exception by fp_id or matching sha256 + path (+ optional finding_scope).", json!({"type":"object","properties":{"fp_id":{"type":"string"},"sha256":{"type":"string"},"path":{"type":"string"},"finding_scope":{"type":"string"}}})),
        ("alerts.list_false_positives", "read", "List active scoped false-positive exceptions (each bound to SHA-256 + path).", json!({"type":"object","properties":{}})),
        ("signatures.status", "read", "Show built-in and imported signature counts and the active SHA-256 rule_digest.", json!({"type":"object","properties":{}})),
        ("signatures.plan_import", "plan_requires_human_approval", "Validate a signature list file and create a human-approval plan to import it.", json!({"type":"object","properties":{"file":{"type":"string"}},"required":["file"]})),
        ("signatures.plan_clear", "plan_requires_human_approval", "Create a human-approval plan to clear imported signatures.", json!({"type":"object","properties":{}})),
        ("cache.status", "read", "Inspect clean-file cache schema version and entry count.", json!({"type":"object","properties":{}})),
        ("cache.reset", "scoped_write", "Clear clean-file cache entries safely.", json!({"type":"object","properties":{}})),

        // Quarantine vault
        ("quarantine.list", "read", "List items currently stored in the encrypted Quarantine Vault.", json!({"type":"object","properties":{}})),
        ("quarantine.plan_add", "plan_requires_human_approval", "Create an expiring state-bound plan to quarantine a specific file.", json!({"type":"object","properties":{"path":{"type":"string"},"reason":{"type":"string"}},"required":["path","reason"]})),
        ("quarantine.plan_restore", "plan_requires_human_approval", "Create an expiring plan to restore a vault item with conflict policy (refuse or rename).", json!({"type":"object","properties":{"id":{"type":"string"},"conflict":{"type":"string","enum":["refuse","rename"]}},"required":["id"]})),
        ("quarantine.plan_delete", "plan_requires_human_approval", "Create an expiring plan to permanently delete a vault item.", json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"]})),

        // Native headless collectors: startup, network, browsers, canaries, cleanup
        ("startup.list", "read", "Collect live per-user/system startup entries with freshness/coverage metadata and protected allowlist.", json!({"type":"object","properties":{}})),
        ("startup.plan_toggle", "plan_requires_human_approval", "Create an expiring plan to disable or re-enable a user-level startup entry.", json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]})),
        ("network.snapshot", "read", "Collect live TCP process connections with freshness and coverage metadata.", json!({"type":"object","properties":{}})),
        ("browsers.list", "read", "Collect read-only browser profiles, localized extensions, separated permissions, and cache-class inventory (optional root override for isolated fixtures).", json!({"type":"object","properties":{"root":{"type":"string"},"browser":{"type":"string"}}})),
        ("canary.status", "read", "Inspect Honeypot Canary armed status, decoy paths, and file integrity verification.", json!({"type":"object","properties":{}})),
        ("canary.arm", "scoped_write", "Arm harmless decoy canary files inside the RustyScan Canaries directory.", json!({"type":"object","properties":{}})),
        ("canary.disarm", "scoped_write", "Safely disarm and remove ONLY validated RustyScan-managed decoy files (never deletes user files).", json!({"type":"object","properties":{}})),
        ("cleanup.preview", "read", "Preview cleanable locations under the unified safety policy (honoring categories, exclusions, mixed-content purity, and explicit scope states).", json!({"type":"object","properties":{"root":{"type":"string"},"categories":{"type":"array","items":{"type":"string"}},"exclusions":{"type":"array","items":{"type":"string"}}}})),
        ("cleanup.catalog", "read", "Inspect the full 289-entry cleanup catalog support matrix with policy tiers and Brave action breakdown.", json!({"type":"object","properties":{}})),
        ("cleanup.plan_apply", "plan_requires_human_approval", "Create an expiring state-bound cleanup plan for selected preview candidate IDs.", json!({"type":"object","properties":{"root":{"type":"string"},"ids":{"type":"array","items":{"type":"string"}},"categories":{"type":"array","items":{"type":"string"}},"permanent":{"type":"boolean"}},"required":["ids"]})),

        // Native headless Memory Manager
        ("memory.snapshot", "read", "Collect or refresh a real live local memory breakdown snapshot with explicit freshness/coverage metadata.", mem_query_props.clone()),
        ("memory.groups", "read", "Return grouped per-application private working set contributors from live OS process accounting.", mem_query_props.clone()),
        ("memory.tree", "read", "Return flat/parent-child process memory rows with freshness and protected-process coverage.", mem_query_props.clone()),
        ("memory.history", "read", "Return sampled memory time-series history points (supports bounded multi-sample collection via samples & interval_ms).", mem_query_props.clone()),
        ("memory.findings", "read", "Return conservative observed memory findings (sustained growth or abandoned helpers) with collector freshness.", mem_query_props.clone()),
        ("memory.alerts", "read", "Inspect low-memory alert thresholds and hysteresis configuration.", json!({"type":"object","properties":{}})),
        ("memory.processes", "read", "List Task Manager-style processes with PID/parent, verified publisher, private WS, commit, normalized/sustained CPU, I/O, optional GPU, browser role/profile attribution, and multi-factor Keep/Review/Consider closing guidance.", json!({"type":"object","properties":{"refresh":{"type":"boolean"},"max_age_secs":{"type":"integer"},"samples":{"type":"integer"},"interval_ms":{"type":"integer"},"search":{"type":"string"},"sort":{"type":"string","enum":["private_ws","commit","cpu","io","gpu","name","pid"]},"verdict":{"type":"string","enum":["keep","review","consider_closing"]},"browser_only":{"type":"boolean"},"limit":{"type":"integer"}}})),
        ("memory.spikes", "read", "Inspect the bounded local spike ring buffer, top contributors at each recorded spike (including exited short-lived builds and RustyScan workers), and measured sampler overhead.", json!({"type":"object","properties":{"refresh":{"type":"boolean"},"max_age_secs":{"type":"integer"},"samples":{"type":"integer"},"interval_ms":{"type":"integer"},"spike_id":{"type":"string"}}})),
        ("memory.browser_attribution", "read", "Inspect evidence-based browser process roles (Main/GPU/Utility/Renderer/Extension/SharedOrUnknown), installed vs running profiles, and optional local consent-based tab integration capabilities.", json!({"type":"object","properties":{"refresh":{"type":"boolean"},"max_age_secs":{"type":"integer"},"samples":{"type":"integer"},"interval_ms":{"type":"integer"},"root":{"type":"string"},"browser":{"type":"string"}}})),
        ("memory.plan_close", "plan_requires_human_approval", "Create an expiring plan to send a normal WM_CLOSE request to selected eligible user app PIDs.", json!({"type":"object","properties":{"pids":{"type":"array","items":{"type":"integer"}}},"required":["pids"]})),
        ("memory.plan_force_end", "plan_requires_human_approval", "Create a separate, explicitly confirmed human-approval plan to force-end a single verified eligible current-user process (refuses system, security, critical, protected, elevated, other-user, self, shared/unknown browser, and stale targets).", json!({"type":"object","properties":{"pid":{"type":"integer"},"expected_create_time_100ns":{"type":"integer"},"reason":{"type":"string"}},"required":["pid"]})),
        ("memory.plan_tab_action", "plan_requires_human_approval", "Create a human-approval plan to safely discard or close a single browser tab ONLY when an opted-in local companion bridge has verified its mapping; otherwise returns Shift+Esc guidance.", json!({"type":"object","properties":{"tab_id":{"type":"string"},"action":{"type":"string","enum":["discard","close"]}},"required":["tab_id","action"]})),

        // Activity, export, canonical UI routes & offscreen layout audit
        ("activity.list", "read", "Read recent monitor events, alerts, and report activity rows.", json!({"type":"object","properties":{"limit":{"type":"integer"}}})),
        ("report.export", "scoped_write", "Export a sanitized local memory or scan report (JSON or CSV).", json!({"type":"object","properties":{"format":{"type":"string","enum":["json","csv"]},"out":{"type":"string"}},"required":["format","out"]})),
        ("ui.state", "read", "Inspect desktop running state, saved canonical route/subtab vs live active_page, theme, and pending plans.", json!({"type":"object","properties":{}})),
        ("ui.navigate", "scoped_write", "Save canonical route/subtab navigation (accepting legacy aliases like honeypot->canaries) without implicitly launching the desktop GUI.", json!({"type":"object","properties":{"page":{"type":"string"},"subtab":{"type":"string"}},"required":["page"]})),
        ("ui.layout_audit", "read", "Run offscreen headless egui layout and geometry verification across viewports, DPI scales, and themes (zero windows, zero screenshots).", json!({"type":"object","properties":{"quick":{"type":"boolean"}}})),

        // Plans & agent audit
        ("plans.list", "read", "List pending, approved, executed, rejected, and expired human-approval plans.", json!({"type":"object","properties":{}})),
        ("plans.status", "read", "Get details and execution results for a specific ActionPlan by plan_id.", json!({"type":"object","properties":{"plan_id":{"type":"string"}},"required":["plan_id"]})),
        ("agent.status", "read", "Inspect agent access policy status and active sessions.", json!({"type":"object","properties":{}})),
        ("agent.audit", "read", "Read recent redacted agent audit log entries.", json!({"type":"object","properties":{"limit":{"type":"integer"}}})),
    ];

    specs
        .into_iter()
        .map(|(name, scope, description, input_schema)| {
            json!({
                "name": name,
                "scope": scope,
                "description": description,
                "inputSchema": input_schema,
            })
        })
        .collect()
}

fn parse_memory_options(args: &Value) -> MemoryQueryOptions {
    let mut opts = MemoryQueryOptions::default();
    if let Some(r) = args.get("refresh").and_then(Value::as_bool) {
        opts.refresh = r;
    }
    if let Some(age) = args.get("max_age_secs").and_then(Value::as_u64) {
        opts.max_age_secs = Some(age);
    }
    if let Some(s) = args.get("samples").and_then(Value::as_u64) {
        opts.samples = (s as usize).clamp(1, 20);
    }
    if let Some(ms) = args.get("interval_ms").and_then(Value::as_u64) {
        opts.interval_ms = ms.clamp(25, 2_000);
    }
    opts
}

/// Detect whether the RustyScan desktop GUI is currently alive via `desktop_heartbeat.json`.
pub fn read_desktop_heartbeat(data_dir: &Path) -> Option<DesktopHeartbeat> {
    let hb: DesktopHeartbeat = read_typed_in(data_dir, DESKTOP_HEARTBEAT_FILE)?;
    let age = now_unix_secs().saturating_sub(hb.updated_at_unix);
    if age <= 15 && monitor_core::is_pid_alive(hb.pid) {
        Some(hb)
    } else {
        None
    }
}

/// Resolve the `rustyscanctl` executable path if running from the CLI binary (for detached workers).
fn resolve_ctl_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.starts_with("rustyscanctl") {
        Some(exe)
    } else {
        // Also check sibling `rustyscanctl` / `rustyscanctl.exe` next to current binary (e.g., cargo target/debug/deps/..)
        let bin_name = if cfg!(windows) {
            "rustyscanctl.exe"
        } else {
            "rustyscanctl"
        };
        let parent = exe.parent()?;
        let direct = parent.join(bin_name);
        if direct.is_file() {
            return Some(direct);
        }
        let grand = parent.parent().map(|p| p.join(bin_name))?;
        if grand.is_file() {
            Some(grand)
        } else {
            None
        }
    }
}

/// Execute a single queued/running scan job in the current thread/process.
/// Called by both `rustyscanctl worker --scan-job <job_id>` and background threads.
pub fn run_scan_job_worker(data_dir: &Path, job_id: &str) -> Result<JobRecord, String> {
    let jobs = load_jobs(data_dir);
    let Some(existing) = jobs.into_iter().find(|j| j.job_id == job_id) else {
        return Err(format!("Scan job '{job_id}' not found"));
    };
    if existing.status.is_terminal() {
        return Ok(existing);
    }
    let target_str = existing
        .target
        .clone()
        .ok_or_else(|| format!("Scan job '{job_id}' missing target path"))?;
    let target = PathBuf::from(&target_str);

    let opts = existing.scan_options.clone().unwrap_or_else(|| json!({}));
    let env_settings = settings_core::load_envelope(data_dir).settings;
    let settings = RuleSnapshotSettings::from_app_settings(
        &env_settings,
        opts.get("archives").and_then(Value::as_bool),
        opts.get("heuristics").and_then(Value::as_bool),
    );

    let my_pid = std::process::id();
    let cancel_flag_path = data_dir.join(format!("cancel_{job_id}.flag"));
    let pre_cancelled = cancel_flag_path.exists() || existing.status == JobStatus::CancelRequested;

    mutate_job(data_dir, job_id, |j| {
        if !j.status.is_terminal() {
            j.worker_pid = Some(my_pid);
            if pre_cancelled {
                j.status = JobStatus::Cancelled;
                j.finished_at = Some(now_iso_utc());
            } else {
                j.status = JobStatus::Running;
            }
        }
    });

    if pre_cancelled {
        let updated = load_jobs(data_dir)
            .into_iter()
            .find(|j| j.job_id == job_id)
            .ok_or_else(|| "Job vanished".to_string())?;
        return Ok(updated);
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let data_dir_cb = data_dir.to_path_buf();
    let job_id_cb = job_id.to_string();

    let res = scan_core::scan_path_with_cache_and_cancel_file(
        &target,
        data_dir,
        settings,
        cancel,
        Some(&cancel_flag_path),
        Some(&move |done, total, _hits, _cur| {
            mutate_job(&data_dir_cb, &job_id_cb, |j| {
                if !j.status.is_terminal() {
                    j.progress_done = done;
                    j.progress_total = total;
                }
            });
        }),
    );

    match res {
        Ok(summary) => {
            let final_job = mutate_job(data_dir, job_id, |j| {
                let cancelled_now = summary.cancelled
                    || j.status == JobStatus::Cancelled
                    || j.status == JobStatus::CancelRequested
                    || cancel_flag_path.exists();
                // Terminal-state monotonicity: never overwrite terminal Cancelled with Completed.
                if cancelled_now {
                    j.status = JobStatus::Cancelled;
                } else if !j.status.is_terminal() {
                    j.status = JobStatus::Completed;
                }
                j.rule_digest = Some(summary.rule_digest.clone());
                j.finished_at = Some(now_iso_utc());
                j.progress_done = if cancelled_now {
                    summary.files_hashed
                } else {
                    summary.files_seen
                };
                j.progress_total = summary.files_seen;
                let mut sum_val = json!(summary);
                if cancelled_now {
                    sum_val["cancelled"] = json!(true);
                }
                j.result = Some(sum_val);
            })
            .ok_or_else(|| "Job disappeared during completion".to_string())?;
            Ok(final_job)
        }
        Err(e) => {
            let err_msg = e.to_string();
            let final_job = mutate_job(data_dir, job_id, |j| {
                if j.status != JobStatus::Cancelled {
                    j.status = JobStatus::Failed;
                    j.error = Some(err_msg.clone());
                }
                j.finished_at = Some(now_iso_utc());
            })
            .ok_or_else(|| err_msg.clone())?;
            Ok(final_job)
        }
    }
}

fn spawn_async_scan_worker(data_dir: &Path, job_id: &str, isolated: bool) -> Result<(), String> {
    if let Some(ctl) = resolve_ctl_executable() {
        let data_dir_str = data_dir.to_string_lossy().into_owned();
        let args = vec![
            "--data-dir".to_string(),
            data_dir_str.clone(),
            "worker".to_string(),
            "--scan-job".to_string(),
            job_id.to_string(),
        ];
        let tm_opt = std::env::var("RUSTYSCAN_TEST_MODE").ok();
        let mut extra_env: Vec<(&str, &str)> = vec![("RUSTYSCAN_DATA_DIR", &data_dir_str)];
        if isolated {
            extra_env.push(("RUSTYSCAN_TEST_MODE", "1"));
        } else if let Some(ref tm) = tm_opt {
            extra_env.push(("RUSTYSCAN_TEST_MODE", tm.as_str()));
        }
        let pid = crate::data_root::spawn_detached_no_inherit(&ctl, &args, &extra_env)
            .map_err(|e| format!("Failed to spawn scan worker ({}): {e}", ctl.display()))?;
        mutate_job(data_dir, job_id, |j| {
            if !j.status.is_terminal() {
                j.worker_pid = Some(pid);
            }
        });
        Ok(())
    } else {
        // Fallback for in-process unit tests where rustyscanctl binary is not current_exe
        let dir_owned = data_dir.to_path_buf();
        let id_owned = job_id.to_string();
        std::thread::spawn(move || {
            let _ = run_scan_job_worker(&dir_owned, &id_owned);
        });
        Ok(())
    }
}

/// Build the single-call per-module health & diagnostics report (`rustyscanctl doctor --json`).
pub fn run_doctor(data_dir: &Path) -> Value {
    run_doctor_ex(data_dir, false, None)
}

pub fn run_doctor_ex(
    data_dir: &Path,
    isolated: bool,
    audit: Option<&crate::data_root::IsolationAuditCounters>,
) -> Value {
    let policy = AgentPolicy::load(data_dir);
    let sigs = scan_core::signature_status(data_dir);
    let mon = monitor_core::monitor_status(data_dir);
    let canaries = canary_core::load_state_in(data_dir);
    let canary_checks = canary_core::verify_integrity_in(data_dir);
    let vault_items = vault_core::list_entries(data_dir);
    let settings_env = settings_core::load_envelope(data_dir);
    let hb = read_desktop_heartbeat(data_dir);
    let mem_rec = native_collectors::collect_or_refresh_memory(
        data_dir,
        &MemoryQueryOptions {
            refresh: false,
            max_age_secs: Some(60),
            samples: 1,
            interval_ms: 50,
        },
    );
    let startup_inv = native_collectors::collect_startup_inventory(
        data_dir,
        &settings_env.settings.startup.allowlist,
    );
    let net_inv = native_collectors::collect_network_inventory(data_dir);
    let browser_inv =
        native_collectors::collect_browser_inventory_ex(data_dir, None, None, isolated, audit);

    let data_writable = fs::create_dir_all(data_dir).is_ok();
    let test_mode = isolated || crate::data_root::is_env_test_mode();

    let mut modules = BTreeMap::new();
    modules.insert(
        "data_root",
        json!({
            "status": if data_writable { "ok" } else { "error" },
            "path_redacted": redact_text(&data_dir.to_string_lossy()),
            "test_mode": test_mode,
            "fix": if data_writable { Value::Null } else { json!("Verify write permissions on RUSTYSCAN_DATA_DIR or LocalAppData\\RustyScan.") }
        }),
    );
    modules.insert(
        "agent_access",
        json!({
            "status": if policy.enabled { "ok" } else { "disabled" },
            "enabled": policy.enabled,
            "allow_read": policy.allow_read,
            "allow_scoped_write": policy.allow_scoped_write,
            "active_sessions": policy.sessions.iter().filter(|s| !s.revoked).count(),
            "fix": if policy.enabled { Value::Null } else { json!("Enable local agent access in RustyScan -> Settings -> Agent access (or local policy in isolated test profiles).") }
        }),
    );
    modules.insert(
        "signatures_and_cache",
        json!({
            "status": "ok",
            "builtin_count": sigs.get("builtin_count"),
            "imported_count": sigs.get("imported_count"),
            "rule_digest": sigs.get("rule_digest"),
            "cache_entries": sigs.get("cache_entries"),
            "fix": Value::Null
        }),
    );
    modules.insert(
        "monitor_worker",
        json!({
            "status": if mon.running { "ok" } else if mon.desired_state == "running" { "degraded" } else { "stopped" },
            "desired_state": mon.desired_state,
            "actual_state": mon.actual_state,
            "pid": mon.pid,
            "watched_roots": mon.watched_roots.len(),
            "last_error": mon.last_error,
            "fix": if mon.desired_state == "running" && !mon.running {
                json!("Run `rustyscanctl monitor start --json` to launch the headless monitor worker.")
            } else {
                Value::Null
            }
        }),
    );
    let canary_tampered = canary_checks.iter().any(|c| c.status != "ok");
    modules.insert(
        "canaries",
        json!({
            "status": if !canaries.enabled { "disabled" } else if canary_tampered { "degraded" } else { "ok" },
            "enabled": canaries.enabled,
            "armed_count": canaries.canaries.len(),
            "integrity_checks": canary_checks,
            "fix": if canary_tampered { json!("Re-arm canaries via `rustyscanctl canary arm --json` after inspecting tamper alerts.") } else { Value::Null }
        }),
    );
    modules.insert(
        "vault",
        json!({
            "status": "ok",
            "item_count": vault_items.len(),
            "fix": Value::Null
        }),
    );
    modules.insert(
        "memory_collector",
        json!({
            "status": if mem_rec.meta.status == "fresh" { "ok" } else { mem_rec.meta.status.as_str() },
            "collector": mem_rec.meta,
            "groups_count": mem_rec.snapshot.groups.len(),
            "processes_count": mem_rec.snapshot.processes.len(),
            "fix": if mem_rec.snapshot.groups.is_empty() { json!("Run `rustyscanctl memory snapshot --refresh --json` to force a live OS sample.") } else { Value::Null }
        }),
    );
    modules.insert(
        "startup_collector",
        json!({
            "status": if startup_inv.meta.status == "fresh" { "ok" } else { startup_inv.meta.status.as_str() },
            "collector": startup_inv.meta,
            "entries_count": startup_inv.items.as_ref().map(|v| v.len()).unwrap_or(0),
            "fix": Value::Null
        }),
    );
    modules.insert(
        "network_collector",
        json!({
            "status": if net_inv.meta.status == "fresh" { "ok" } else { net_inv.meta.status.as_str() },
            "collector": net_inv.meta,
            "connections_count": net_inv.connections.as_ref().map(|v| v.len()).unwrap_or(0),
            "fix": Value::Null
        }),
    );
    modules.insert(
        "browser_collector",
        json!({
            "status": if browser_inv.meta.status == "fresh" { "ok" } else { browser_inv.meta.status.as_str() },
            "collector": browser_inv.meta,
            "profiles_count": browser_inv.profiles_checked,
            "fix": Value::Null
        }),
    );
    modules.insert(
        "settings",
        json!({
            "status": "ok",
            "schema_version": settings_env.schema_version,
            "rev": settings_env.rev,
            "key_count": settings_core::settings_schema().len(),
            "fix": Value::Null
        }),
    );
    modules.insert(
        "ui_desktop",
        json!({
            "status": if hb.is_some() { "running" } else { "closed" },
            "desktop_running": hb.is_some(),
            "headless_ready": true,
            "fix": Value::Null
        }),
    );

    let overall_ok = data_writable && !canary_tampered;
    json!({
        "overall_status": if overall_ok { "ok" } else { "degraded" },
        "product": APP_NAME,
        "version": APP_VERSION,
        "cli_schema_version": CLI_SCHEMA_VERSION,
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "checked_at": now_iso_utc(),
        "modules": modules,
    })
}

/// Execute any typed CLI/MCP command against `ctx.data_dir` with full policy enforcement.
pub fn execute_command(ctx: &CommandContext, command: &str, args: &Value) -> ApiResponse {
    let Some(scope) = command_scope(command) else {
        log_audit(ctx, command, Scope::Read, "error", "Unknown command");
        return ApiResponse::err(
            command,
            "ERR_UNKNOWN_COMMAND",
            format!("Unknown command '{command}'. Run `rustyscanctl capabilities --json` to inspect supported commands."),
        );
    };

    if scope == Scope::HumanOnly {
        log_audit(
            ctx,
            command,
            scope,
            "denied",
            "Blocked agent attempt to invoke human-only control",
        );
        return ApiResponse::err(
            command,
            "ERR_HUMAN_APPROVAL_REQUIRED",
            "This control requires direct human interaction (RustyScan desktop app or interactive TTY `rustyscanctl plans approve-interactive`). Agents cannot enable their own access or approve their own plans.",
        );
    }

    let policy = {
        let _pol_lock = acquire_file_lock(&ctx.data_dir, "agent_policy", 5_000);
        let mut policy: AgentPolicy = read_typed_in(&ctx.data_dir, POLICY_FILE).unwrap_or_default();

        if scope != Scope::PublicDiscovery {
            if !policy.enabled {
                drop(_pol_lock);
                log_audit(ctx, command, scope, "denied", "Agent access is disabled");
                return ApiResponse::err(
                    command,
                    "ERR_AGENT_ACCESS_DISABLED",
                    "Local agent access is disabled. Enable it in RustyScan -> Settings -> Agent access.",
                );
            }
            if policy.is_session_revoked(&ctx.session_id) {
                drop(_pol_lock);
                log_audit(ctx, command, scope, "denied", "Session revoked");
                return ApiResponse::err(
                    command,
                    "ERR_SESSION_REVOKED",
                    "This agent session has been revoked by the user.",
                );
            }
            if scope == Scope::Read && !policy.allow_read {
                drop(_pol_lock);
                log_audit(ctx, command, scope, "denied", "Read scope disabled");
                return ApiResponse::err(
                    command,
                    "ERR_SCOPE_DENIED",
                    "Read access is disabled in RustyScan -> Settings -> Agent access.",
                );
            }
            if matches!(scope, Scope::ScopedWrite | Scope::PlanOnly) && !policy.allow_scoped_write {
                drop(_pol_lock);
                log_audit(ctx, command, scope, "denied", "Scoped write disabled");
                return ApiResponse::err(
                    command,
                    "ERR_SCOPE_DENIED",
                    "Scoped write access is disabled in RustyScan -> Settings -> Agent access.",
                );
            }
            policy.touch_session(&ctx.session_id, &ctx.client_name, &ctx.transport);
            let _ = policy.save_unlocked(&ctx.data_dir);
        }
        policy
    };

    let resp = dispatch_authorized(ctx, &policy, command, args);
    let decision = if !resp.ok {
        "error"
    } else if scope == Scope::PlanOnly {
        "plan_created"
    } else {
        "allowed"
    };
    log_audit(
        ctx,
        command,
        scope,
        decision,
        &serde_json::to_string(args).unwrap_or_default(),
    );
    resp
}

fn dispatch_authorized(
    ctx: &CommandContext,
    policy: &AgentPolicy,
    command: &str,
    args: &Value,
) -> ApiResponse {
    let dir = &ctx.data_dir;
    match command {
        "capabilities" => ApiResponse::ok(
            command,
            json!({
                "product": APP_NAME,
                "cli": CLI_NAME,
                "version": APP_VERSION,
                "schema_version": CLI_SCHEMA_VERSION,
                "supported_schemas": SUPPORTED_CLI_SCHEMAS,
                "mcp_protocol_version": MCP_PROTOCOL_VERSION,
                "headless_first": true,
                "transport": ["cli-json", "mcp-stdio"],
                "network_listeners": "none (local current-user-only)",
                "human_only_controls": ["agent.enable", "agent.set_policy", "plans.approve", "plans.reject"],
                "capabilities": capability_definitions(),
            }),
        ),

        "health" => {
            let sigs = scan_core::signature_status(dir);
            let mon = monitor_core::monitor_status(dir);
            let plans = load_plans(dir);
            let pending_plans = plans
                .iter()
                .filter(|p| p.status == PlanStatus::Pending)
                .count();
            let desktop_running = read_desktop_heartbeat(dir).is_some();
            ApiResponse::ok(
                command,
                json!({
                    "status": "ok",
                    "product": APP_NAME,
                    "version": APP_VERSION,
                    "engine_version": SCAN_ENGINE_VERSION,
                    "desktop_running": desktop_running,
                    "headless_ready": true,
                    "data_dir_redacted": redact_text(&dir.to_string_lossy()),
                    "agent_access": {
                        "enabled": policy.enabled,
                        "allow_read": policy.allow_read,
                        "allow_scoped_write": policy.allow_scoped_write,
                        "active_sessions": policy.sessions.iter().filter(|s| !s.revoked).count(),
                        "pending_plans": pending_plans,
                    },
                    "monitor_active": mon.running,
                    "monitor": mon,
                    "signatures": sigs,
                }),
            )
        }

        "doctor" => ApiResponse::ok(
            command,
            run_doctor_ex(dir, ctx.isolated, ctx.isolation_audit.as_deref()),
        ),

        // -----------------------------------------------------------------
        // Full Typed Settings Control (Workstream 3)
        // -----------------------------------------------------------------
        "settings.schema" => {
            let schema = settings_core::settings_schema();
            ApiResponse::ok(
                command,
                json!({
                    "schema_version": settings_core::SETTINGS_SCHEMA_VERSION,
                    "count": schema.len(),
                    "keys": schema,
                }),
            )
        }

        "settings.get" => {
            let env = settings_core::load_envelope(dir);
            let memory_settings: MemorySettings =
                read_typed_in(dir, "memory_settings.json").unwrap_or_default();
            ApiResponse::ok(
                command,
                json!({
                    "schema_version": env.schema_version,
                    "rev": env.rev,
                    "updated_at": env.updated_at,
                    "settings": env.settings,
                    "flat": env.settings.to_flat_map(),
                    // Backward-compatible top-level summary fields for v3.2 clients
                    "theme": env.settings.appearance.theme,
                    "monitor_enabled": env.settings.monitor.desired_enabled,
                    "watched_folders": env.settings.monitor.watched_folders,
                    "startup_allowlist": env.settings.startup.allowlist,
                    "memory_settings": memory_settings,
                    "agent_policy": {
                        "enabled": policy.enabled,
                        "allow_read": policy.allow_read,
                        "allow_scoped_write": policy.allow_scoped_write,
                        "approval_ttl_secs": policy.approval_ttl_secs,
                    }
                }),
            )
        }

        "settings.defaults" => {
            let defaults = settings_core::AppSettings::default();
            ApiResponse::ok(
                command,
                json!({
                    "schema_version": settings_core::SETTINGS_SCHEMA_VERSION,
                    "defaults": defaults,
                    "flat": defaults.to_flat_map(),
                }),
            )
        }

        "settings.validate" => {
            let Some(changes) = args.get("changes").filter(|v| v.is_object()) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing object parameter 'changes'",
                );
            };
            let env = settings_core::load_envelope(dir);
            let val = settings_core::validate_patch(&env.settings, changes);
            let diff = val
                .preview_settings
                .as_ref()
                .map(|ns| settings_core::diff_settings(&env.settings, ns))
                .unwrap_or_default();
            if !val.valid {
                return ApiResponse::err(command, "ERR_INVALID_SETTINGS", val.errors.join("; "));
            }
            ApiResponse::ok(
                command,
                json!({
                    "valid": true,
                    "current_rev": env.rev,
                    "safe_keys": val.safe_keys,
                    "plan_keys": val.plan_keys,
                    "requires_human_plan": val.requires_human_plan,
                    "diff": diff,
                }),
            )
        }

        "settings.diff" => {
            let Some(changes) = args.get("changes").filter(|v| v.is_object()) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing object parameter 'changes'",
                );
            };
            let env = settings_core::load_envelope(dir);
            let val = settings_core::validate_patch(&env.settings, changes);
            if !val.valid {
                return ApiResponse::err(command, "ERR_INVALID_SETTINGS", val.errors.join("; "));
            }
            let diff =
                settings_core::diff_settings(&env.settings, val.preview_settings.as_ref().unwrap());
            ApiResponse::ok(
                command,
                json!({
                    "current_rev": env.rev,
                    "changed_count": diff.len(),
                    "requires_human_plan": val.requires_human_plan,
                    "diff": diff,
                }),
            )
        }

        "settings.apply" => {
            let Some(changes) = args.get("changes").filter(|v| v.is_object()) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing object parameter 'changes'",
                );
            };
            let expected_rev = args.get("expected_rev").and_then(Value::as_u64);
            let schema = settings_core::settings_schema();
            match settings_core::apply_validated_patch(dir, changes, expected_rev, false) {
                Ok(receipt) => {
                    let pending_restart = receipt.changed_keys.iter().any(|k| {
                        schema
                            .iter()
                            .find(|s| s.key == k)
                            .is_some_and(|s| s.restart_required)
                    });
                    let runtime_effects: Vec<Value> = receipt
                        .changed_keys
                        .iter()
                        .filter_map(|k| schema.iter().find(|s| s.key == k))
                        .map(|s| {
                            json!({
                                "key": s.key,
                                "runtime_consumer": s.runtime_consumer,
                                "effective_timing": s.effective_timing,
                                "restart_required": s.restart_required,
                            })
                        })
                        .collect();
                    let mut val = json!(receipt);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert(
                            "stored".into(),
                            obj.get("old").cloned().unwrap_or(json!({})),
                        );
                        obj.insert("pending_restart".into(), json!(pending_restart));
                        obj.insert("runtime_effects".into(), json!(runtime_effects));
                    }
                    ApiResponse::ok(command, val)
                }
                Err((code, errs)) => ApiResponse::err(command, &code, errs.join("; ")),
            }
        }

        "settings.plan_update" => {
            let Some(changes) = args.get("changes").filter(|v| v.is_object()) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing object parameter 'changes'",
                );
            };
            let env = settings_core::load_envelope(dir);
            let expected_rev = args.get("expected_rev").and_then(Value::as_u64);
            if let Some(exp) = expected_rev {
                if exp != env.rev {
                    return ApiResponse::err(
                        command,
                        "ERR_REVISION_CONFLICT",
                        format!(
                            "Settings revision mismatch: expected rev {exp}, current rev is {}",
                            env.rev
                        ),
                    );
                }
            }
            let val = settings_core::validate_patch(&env.settings, changes);
            if !val.valid {
                let is_policy_attempt = val
                    .errors
                    .iter()
                    .any(|e| e.to_ascii_lowercase().contains("agent"));
                let code = if is_policy_attempt {
                    "ERR_HUMAN_APPROVAL_REQUIRED"
                } else {
                    "ERR_INVALID_SETTINGS"
                };
                return ApiResponse::err(command, code, val.errors.join("; "));
            }
            let diff =
                settings_core::diff_settings(&env.settings, val.preview_settings.as_ref().unwrap());
            let fp = sha256_str(&format!("{}:{}", env.rev, changes));
            let targets: Vec<String> = val.normalized_patch.keys().cloned().collect();
            create_plan_response(
                ctx,
                policy,
                command,
                "settings.update",
                &format!("Apply {} validated setting update(s)", targets.len()),
                targets,
                json!({
                    "changes": changes,
                    "base_rev": env.rev,
                    "diff": diff,
                }),
                fp,
            )
        }

        "settings.reset" => {
            let expected_rev = args.get("expected_rev").and_then(Value::as_u64);
            match settings_core::reset_to_defaults(dir, expected_rev) {
                Ok(env) => ApiResponse::ok(
                    command,
                    json!({
                        "reset": true,
                        "rev": env.rev,
                        "settings": env.settings,
                    }),
                ),
                Err(e) => {
                    let code = if e.contains("revision") {
                        "ERR_REVISION_CONFLICT"
                    } else {
                        "ERR_IO"
                    };
                    ApiResponse::err(command, code, e)
                }
            }
        }

        "settings.export" => {
            let env = settings_core::load_envelope(dir);
            ApiResponse::ok(
                command,
                json!({
                    "bundle": {
                        "product": APP_NAME,
                        "app_version": APP_VERSION,
                        "schema_version": env.schema_version,
                        "exported_at": now_iso_utc(),
                        "rev": env.rev,
                        "settings": env.settings,
                    }
                }),
            )
        }

        "settings.import_preview" => {
            let Some(bundle) = args.get("bundle").filter(|v| v.is_object()) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing object parameter 'bundle'",
                );
            };
            let inner = bundle
                .get("bundle")
                .filter(|v| v.is_object())
                .unwrap_or(bundle);
            let raw_settings = inner.get("settings").unwrap_or(inner);
            let env = settings_core::load_envelope(dir);
            let val = settings_core::validate_patch(&env.settings, raw_settings);
            if !val.valid {
                return ApiResponse::err(command, "ERR_INVALID_SETTINGS", val.errors.join("; "));
            }
            let diff =
                settings_core::diff_settings(&env.settings, val.preview_settings.as_ref().unwrap());
            ApiResponse::ok(
                command,
                json!({
                    "valid": true,
                    "current_rev": env.rev,
                    "changed_count": diff.len(),
                    "requires_human_plan": val.requires_human_plan,
                    "safe_keys": val.safe_keys,
                    "plan_keys": val.plan_keys,
                    "diff": diff,
                }),
            )
        }

        "settings.rollback" => {
            let target_rev = args.get("target_rev").and_then(Value::as_u64);
            match settings_core::rollback_settings(dir, target_rev) {
                Ok(env) => ApiResponse::ok(
                    command,
                    json!({
                        "rolled_back": true,
                        "rev": env.rev,
                        "settings": env.settings,
                    }),
                ),
                Err(e) => ApiResponse::err(command, "ERR_NOT_FOUND", e),
            }
        }

        // -----------------------------------------------------------------
        // Cooperative Async / Sync Scanning & Jobs (Workstream 2)
        // -----------------------------------------------------------------
        "scan.start" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing required 'path' argument",
                );
            };
            let target = PathBuf::from(path_str);
            if !target.exists() {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Target path does not exist: {path_str}"),
                );
            }
            let archives_opt = args.get("archives").and_then(Value::as_bool);
            let heuristics_opt = args.get("heuristics").and_then(Value::as_bool);
            let run_async = args.get("async").and_then(Value::as_bool).unwrap_or(false);

            let job_id = new_id("job");
            let job = JobRecord {
                job_id: job_id.clone(),
                kind: "scan.folder".into(),
                status: JobStatus::Queued,
                target: Some(path_str.to_string()),
                rule_digest: None,
                created_at: now_iso_utc(),
                finished_at: None,
                progress_done: 0,
                progress_total: 0,
                worker_pid: None,
                scan_options: Some(json!({"archives": archives_opt, "heuristics": heuristics_opt})),
                result: None,
                error: None,
            };
            insert_job(dir, job);

            if run_async {
                if let Err(e) = spawn_async_scan_worker(dir, &job_id, ctx.isolated) {
                    mutate_job(dir, &job_id, |j| {
                        j.status = JobStatus::Failed;
                        j.error = Some(e.clone());
                        j.finished_at = Some(now_iso_utc());
                    });
                    return ApiResponse::err(command, "ERR_SCAN_SPAWN_FAILED", e);
                }
                let latest = load_jobs(dir).into_iter().find(|j| j.job_id == job_id);
                return ApiResponse::ok(
                    command,
                    json!({
                        "job_id": job_id,
                        "async": true,
                        "status": latest.as_ref().map(|j| j.status).unwrap_or(JobStatus::Queued),
                        "job": latest,
                    }),
                );
            }

            match run_scan_job_worker(dir, &job_id) {
                Ok(final_job) => {
                    if final_job.status == JobStatus::Failed {
                        return ApiResponse::err(
                            command,
                            "ERR_SCAN_FAILED",
                            final_job.error.unwrap_or_else(|| "Scan failed".into()),
                        );
                    }
                    ApiResponse::ok(
                        command,
                        json!({
                            "job_id": final_job.job_id,
                            "status": final_job.status,
                            "summary": final_job.result,
                        }),
                    )
                }
                Err(e) => ApiResponse::err(command, "ERR_SCAN_FAILED", e),
            }
        }

        "scan.results" => {
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("folder");
            if !matches!(mode, "quick" | "full" | "registry" | "folder") {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "mode must be quick, full, registry, or folder",
                );
            }
            let rep = read_json_in(dir, &format!("Reports/{mode}.json"));
            ApiResponse::ok(command, json!({"mode": mode, "report": rep}))
        }

        "scan.cancel" | "jobs.cancel" => {
            let Some(job_id) = args.get("job_id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'job_id'");
            };
            let jobs = load_jobs(dir);
            let Some(current) = jobs.into_iter().find(|j| j.job_id == job_id) else {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Job '{job_id}' not found"),
                );
            };
            if current.status.is_terminal() {
                return ApiResponse::ok(
                    command,
                    json!({
                        "job": current,
                        "cancelled": false,
                        "already_terminal": true,
                        "note": format!("Job already finished with status {:?}", current.status),
                    }),
                );
            }

            // Write cooperative cross-process cancel flag immediately
            let _ = write_json_in(dir, &format!("cancel_{job_id}.flag"), &json!(true));
            let worker_alive = current.worker_pid.is_some_and(monitor_core::is_pid_alive);
            let updated = mutate_job(dir, job_id, |j| {
                if !j.status.is_terminal() {
                    if worker_alive {
                        j.status = JobStatus::CancelRequested;
                    } else {
                        j.status = JobStatus::Cancelled;
                        j.finished_at = Some(now_iso_utc());
                    }
                }
            })
            .unwrap_or(current);

            // Briefly allow active worker to settle cleanly to terminal Cancelled
            let mut latest = updated;
            if latest.status == JobStatus::CancelRequested {
                let deadline = Instant::now() + Duration::from_millis(1200);
                while Instant::now() < deadline {
                    if let Some(j) = load_jobs(dir).into_iter().find(|j| j.job_id == job_id) {
                        latest = j;
                        if latest.status.is_terminal() {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
            }

            ApiResponse::ok(
                command,
                json!({
                    "job": latest,
                    "cancelled": matches!(latest.status, JobStatus::Cancelled | JobStatus::CancelRequested),
                    "already_terminal": false,
                }),
            )
        }

        "jobs.list" => {
            let jobs = load_jobs(dir);
            ApiResponse::ok(command, json!({"count": jobs.len(), "jobs": jobs}))
        }

        "jobs.status" => {
            let Some(job_id) = args.get("job_id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'job_id'");
            };
            let jobs = load_jobs(dir);
            match jobs.into_iter().find(|j| j.job_id == job_id) {
                Some(job) => ApiResponse::ok(command, json!(job)),
                None => ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Job '{job_id}' not found"),
                ),
            }
        }

        "jobs.wait" => {
            let Some(job_id) = args.get("job_id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'job_id'");
            };
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(50, 120_000);
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            loop {
                let Some(job) = load_jobs(dir).into_iter().find(|j| j.job_id == job_id) else {
                    return ApiResponse::err(
                        command,
                        "ERR_NOT_FOUND",
                        format!("Job '{job_id}' not found"),
                    );
                };
                if job.status.is_terminal() {
                    return ApiResponse::ok(command, json!({"job": job, "timed_out": false}));
                }
                if Instant::now() >= deadline {
                    return ApiResponse::ok(command, json!({"job": job, "timed_out": true}));
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }

        // -----------------------------------------------------------------
        // Real Headless Monitor Worker (Workstream 4)
        // -----------------------------------------------------------------
        "monitor.status" => {
            let st = monitor_core::monitor_status(dir);
            let folders = settings_core::load_envelope(dir)
                .settings
                .monitor
                .watched_folders;
            ApiResponse::ok(
                command,
                json!({
                    "desired_state": st.desired_state,
                    "actual_state": st.actual_state,
                    "running": st.running,
                    "pid": st.pid,
                    "started_at": st.started_at,
                    "last_heartbeat": st.last_heartbeat,
                    "heartbeat_age_secs": st.heartbeat_age_secs,
                    "watched_roots": st.watched_roots,
                    "canary_root_watched": st.canary_root_watched,
                    "events_processed": st.events_processed,
                    "alerts_recorded": st.alerts_recorded,
                    "backlog_count": st.backlog_count,
                    "lost_events": st.lost_events,
                    "last_event_at": st.last_event_at,
                    "last_error": st.last_error,
                    "rule_digest": st.rule_digest,
                    // Backward-compatible fields for v3.2 clients
                    "enabled_preference": st.desired_state == "running",
                    "status": read_json_in(dir, "status.json"),
                    "extra_folders": folders,
                }),
            )
        }

        "monitor.start" => {
            let Some(ctl) = resolve_ctl_executable() else {
                return ApiResponse::err(
                    command,
                    "ERR_WORKER_UNAVAILABLE",
                    "Cannot locate rustyscanctl binary to spawn headless monitor worker.",
                );
            };
            match monitor_core::start_monitor_worker_ex(dir, &ctl, ctx.isolated) {
                Ok(st) => ApiResponse::ok(command, json!(st)),
                Err(e) => ApiResponse::err(command, "ERR_MONITOR_START_FAILED", e),
            }
        }

        "monitor.stop" => match monitor_core::stop_monitor_worker(dir) {
            Ok(st) => ApiResponse::ok(command, json!(st)),
            Err(e) => ApiResponse::err(command, "ERR_MONITOR_STOP_FAILED", e),
        },

        "monitor.restart" => {
            let Some(ctl) = resolve_ctl_executable() else {
                return ApiResponse::err(
                    command,
                    "ERR_WORKER_UNAVAILABLE",
                    "Cannot locate rustyscanctl binary to restart headless monitor worker.",
                );
            };
            match monitor_core::restart_monitor_worker_ex(dir, &ctl, ctx.isolated) {
                Ok(st) => ApiResponse::ok(command, json!(st)),
                Err(e) => ApiResponse::err(command, "ERR_MONITOR_RESTART_FAILED", e),
            }
        }

        "monitor.set" => {
            let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing boolean 'enabled'");
            };
            let result = if enabled {
                match resolve_ctl_executable() {
                    Some(ctl) => monitor_core::start_monitor_worker_ex(dir, &ctl, ctx.isolated),
                    None => {
                        let _ = monitor_core::write_desired_state(dir, true);
                        Ok(monitor_core::monitor_status(dir))
                    }
                }
            } else {
                monitor_core::stop_monitor_worker(dir)
            };
            match result {
                Ok(st) => {
                    let _ = enqueue_ui_command(
                        dir,
                        json!({"cmd": "monitor_set", "enabled": enabled, "at": now_iso_utc()}),
                    );
                    ApiResponse::ok(
                        command,
                        json!({
                            "enabled": enabled,
                            "desired_state": st.desired_state,
                            "actual_state": st.actual_state,
                            "running": st.running,
                            "pid": st.pid,
                            "watched_roots": st.watched_roots,
                        }),
                    )
                }
                Err(e) => ApiResponse::err(command, "ERR_MONITOR_FAILED", e),
            }
        }

        // -----------------------------------------------------------------
        // Alerts, Signatures, Cache, Vault
        // -----------------------------------------------------------------
        "alerts.list" => {
            let include_dismissed = args
                .get("include_dismissed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let view = scan_core::list_unified_alerts(dir, include_dismissed);
            ApiResponse::ok(
                command,
                json!({
                    "count": view.alerts.len(),
                    "open_count": view.open_count,
                    "latest_count": view.latest_alerts.len(),
                    "historical_count": view.historical_alerts.len(),
                    "dismissed_count": view.dismissed_count,
                    "scoped_false_positives_count": view.scoped_false_positives_count,
                    "alerts": view.alerts,
                    "latest_alerts": view.latest_alerts,
                    "historical_alerts": view.historical_alerts,
                }),
            )
        }

        "alerts.mark_false_positive" => {
            let sha = args.get("sha256").and_then(Value::as_str);
            let path = args.get("path").and_then(Value::as_str);
            let finding_scope = args
                .get("finding_scope")
                .and_then(Value::as_str)
                .or_else(|| args.get("scope").and_then(Value::as_str));
            let alert_id = args
                .get("alert_id")
                .and_then(Value::as_str)
                .or_else(|| args.get("key").and_then(Value::as_str));
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("User marked scoped false positive");
            match scan_core::mark_scoped_false_positive_ex(
                dir,
                sha,
                path,
                finding_scope,
                alert_id,
                reason,
            ) {
                Ok(fp) => ApiResponse::ok(command, json!({"recorded": true, "false_positive": fp})),
                Err(e) => ApiResponse::err(command, e.code(), e.message()),
            }
        }

        "alerts.undo_false_positive" => {
            let fp_id_opt = args
                .get("fp_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .or_else(|| {
                    let sha = args.get("sha256").and_then(Value::as_str)?;
                    let p = args.get("path").and_then(Value::as_str)?;
                    let scope = args
                        .get("finding_scope")
                        .and_then(Value::as_str)
                        .or_else(|| args.get("scope").and_then(Value::as_str));
                    scan_core::find_scoped_false_positive_id(dir, sha, p, scope)
                });
            let Some(fp_id) = fp_id_opt else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing required 'fp_id' (or matching 'sha256' + 'path')",
                );
            };
            match scan_core::undo_scoped_false_positive(dir, &fp_id) {
                Ok(removed) => {
                    ApiResponse::ok(command, json!({"fp_id": fp_id, "removed": removed}))
                }
                Err(e) => ApiResponse::err(command, "ERR_IO", e),
            }
        }

        "alerts.list_false_positives" => {
            let list = scan_core::load_scoped_false_positives(dir);
            ApiResponse::ok(
                command,
                json!({"count": list.len(), "false_positives": list}),
            )
        }

        "alerts.dismiss" => {
            let Some(key) = args
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'key'");
            };
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("Dismissed via agent");
            match scan_core::dismiss_alert(dir, key, label) {
                Ok((canonical_key, total_dismissed)) => ApiResponse::ok(
                    command,
                    json!({
                        "dismissed": canonical_key,
                        "alert_id": canonical_key,
                        "total_dismissed": total_dismissed
                    }),
                ),
                Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
            }
        }

        "alerts.restore" => {
            let Some(key) = args
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'key'");
            };
            match scan_core::restore_alert(dir, key) {
                Ok((canonical_key, existed)) => ApiResponse::ok(
                    command,
                    json!({
                        "restored": canonical_key,
                        "alert_id": canonical_key,
                        "existed": existed
                    }),
                ),
                Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
            }
        }

        "signatures.status" => ApiResponse::ok(command, json!(scan_core::signature_status(dir))),

        "signatures.plan_import" => {
            let Some(file_str) = args.get("file").and_then(Value::as_str) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Missing required 'file' path",
                );
            };
            let p = Path::new(file_str);
            let Some(bytes) = read_bounded(p, 16 * 1024 * 1024) else {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Cannot read signature file: {file_str}"),
                );
            };
            let Ok(text) = String::from_utf8(bytes) else {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_FORMAT",
                    "Signature file must be UTF-8 text",
                );
            };
            let parsed = match scan_core::parse_list(&text) {
                Ok(m) => m,
                Err(e) => return ApiResponse::err(command, "ERR_INVALID_SIGNATURES", e),
            };
            let fp = sha256_str(&text);
            create_plan_response(
                ctx,
                policy,
                command,
                "signatures.import",
                &format!(
                    "Import {} validated signatures from {}",
                    parsed.len(),
                    file_str
                ),
                vec![file_str.to_string()],
                json!({"file": file_str, "entry_count": parsed.len(), "content": text}),
                fp,
            )
        }

        "signatures.plan_clear" => {
            let snap = RuleSnapshot::load_for_data_dir(dir, RuleSnapshotSettings::default());
            create_plan_response(
                ctx,
                policy,
                command,
                "signatures.clear",
                &format!("Clear {} imported custom signatures", snap.extra_count),
                vec!["fingerprints.json".into()],
                json!({}),
                snap.rule_digest,
            )
        }

        "cache.status" => {
            let count = CleanCacheV2::entry_count_in(dir);
            let snap = RuleSnapshot::load_for_data_dir(dir, RuleSnapshotSettings::default());
            ApiResponse::ok(
                command,
                json!({
                    "schema_version": scan_core::CACHE_SCHEMA_VERSION,
                    "entries": count,
                    "active_rule_digest": snap.rule_digest,
                }),
            )
        }

        "cache.reset" => match CleanCacheV2::clear_in(dir) {
            Ok(()) => ApiResponse::ok(command, json!({"cleared": true, "entries": 0})),
            Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
        },

        "quarantine.list" => {
            let items = vault_core::list_entries(dir);
            ApiResponse::ok(command, json!({"count": items.len(), "items": items}))
        }

        "quarantine.plan_add" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'path'");
            };
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("Requested via agent plan");
            let p = Path::new(path_str);
            let Some(bytes) = read_bounded(p, 128 * 1024 * 1024) else {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("File unavailable or exceeds limit: {path_str}"),
                );
            };
            let fp = hex::encode(Sha256::digest(&bytes));
            create_plan_response(
                ctx,
                policy,
                command,
                "quarantine.add",
                &format!(
                    "Encrypt and quarantine file '{}' ({} bytes)",
                    path_str,
                    bytes.len()
                ),
                vec![path_str.to_string()],
                json!({"path": path_str, "reason": reason, "size": bytes.len()}),
                fp,
            )
        }

        "quarantine.plan_restore" => {
            let Some(id) = args.get("id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'id'");
            };
            let conflict = args
                .get("conflict")
                .and_then(Value::as_str)
                .unwrap_or("refuse");
            if !matches!(conflict, "refuse" | "rename") {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "conflict must be 'refuse' or 'rename'",
                );
            }
            let items = vault_core::list_entries(dir);
            let Some(entry) = items.into_iter().find(|e| e.id == id) else {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Vault item '{id}' not found"),
                );
            };
            create_plan_response(
                ctx,
                policy,
                command,
                "quarantine.restore",
                &format!(
                    "Restore quarantined '{}' (conflict={conflict})",
                    entry.file_name
                ),
                vec![entry.original_path.clone()],
                json!({"id": id, "conflict": conflict}),
                entry.sha256,
            )
        }

        "quarantine.plan_delete" => {
            let Some(id) = args.get("id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'id'");
            };
            let items = vault_core::list_entries(dir);
            let Some(entry) = items.into_iter().find(|e| e.id == id) else {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    format!("Vault item '{id}' not found"),
                );
            };
            create_plan_response(
                ctx,
                policy,
                command,
                "quarantine.delete",
                &format!("Permanently delete quarantined '{}'", entry.file_name),
                vec![entry.id.clone()],
                json!({"id": id}),
                entry.sha256,
            )
        }

        // -----------------------------------------------------------------
        // Shared Native Headless Collectors (Workstream 1 & 4)
        // -----------------------------------------------------------------
        "startup.list" => {
            let allowlist = settings_core::load_envelope(dir).settings.startup.allowlist;
            let inv = native_collectors::collect_startup_inventory(dir, &allowlist);
            let entries = inv.items.clone().unwrap_or_default();
            ApiResponse::ok(
                command,
                json!({
                    "collector": inv.meta,
                    "allowlist": allowlist,
                    "count": entries.len(),
                    "entries": entries,
                }),
            )
        }

        "startup.plan_toggle" => {
            let Some(name) = args
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing required 'name'");
            };
            let allowlist = settings_core::load_envelope(dir).settings.startup.allowlist;
            if native_collectors::is_startup_protected(name, "", &allowlist) {
                return ApiResponse::err(
                    command,
                    "ERR_PROTECTED_ITEM",
                    format!("'{name}' is on the protected startup allowlist."),
                );
            }
            let fp = sha256_str(name);
            create_plan_response(
                ctx,
                policy,
                command,
                "startup.toggle",
                &format!("Toggle user-level startup entry '{name}'"),
                vec![name.to_string()],
                json!({"name": name}),
                fp,
            )
        }

        "network.snapshot" => {
            let inv = native_collectors::collect_network_inventory(dir);
            let conn_list = inv.connections.clone().unwrap_or_default();
            ApiResponse::ok(
                command,
                json!({
                    "collector": inv.meta,
                    "count": conn_list.len(),
                    "connections": conn_list,
                }),
            )
        }

        "browsers.list" => {
            let root_override = args.get("root").and_then(Value::as_str).map(PathBuf::from);
            let browser_label = args.get("browser").and_then(Value::as_str);
            let inv = native_collectors::collect_browser_inventory_ex(
                dir,
                root_override.as_deref(),
                browser_label,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            ApiResponse::ok(
                command,
                json!({
                    "collector": inv.meta,
                    "count": inv.profiles_checked.unwrap_or(0),
                    "profiles_checked": inv.profiles_checked,
                    "profiles": inv.profiles,
                    "extensions": inv.extensions,
                    "shared_cache_classes": inv.shared_cache_classes,
                    "roots": inv.roots,
                    "total_inventory_bytes": inv.total_inventory_bytes,
                    "total_reclaimable_bytes": inv.total_reclaimable_bytes,
                    "total_protected_bytes": inv.total_protected_bytes,
                    "locked_or_unreadable_files": inv.locked_or_unreadable_files,
                    "coverage_status": inv.coverage_status,
                    "retry_hint": inv.retry_hint,
                }),
            )
        }

        "canary.status" => {
            let state = canary_core::load_state_in(dir);
            let checks = canary_core::verify_integrity_in(dir);
            ApiResponse::ok(
                command,
                json!({
                    "honeypot": state,
                    "integrity": checks,
                }),
            )
        }

        "canary.arm" => match canary_core::arm_in(dir) {
            Ok(state) => ApiResponse::ok(command, json!(state)),
            Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
        },

        "canary.disarm" => match canary_core::disarm_in(dir) {
            Ok(report) => ApiResponse::ok(
                command,
                json!({
                    "enabled": false,
                    "canaries": [],
                    "removed_files": report.removed_files,
                    "skipped_unmanaged": report.skipped_unmanaged,
                    "preserved_unmanaged_files": report.preserved_extra_files,
                }),
            ),
            Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
        },

        "cleanup.catalog" => {
            let matrix = cleanup_core::catalog_support_matrix();
            let summary = cleanup_core::catalog_summary();
            ApiResponse::ok(
                command,
                json!({
                    "summary": summary,
                    "entries": matrix,
                }),
            )
        }

        "cleanup.preview" => {
            let env_settings = settings_core::load_envelope(dir).settings;
            let explicit_categories: Option<Vec<String>> =
                args.get("categories").and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                });
            let extra_exclusions: Vec<PathBuf> = args
                .get("exclusions")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            let policy_ctx = cleanup_core::CleanupPolicyContext::from_settings(
                &env_settings,
                explicit_categories,
                &extra_exclusions,
            );
            let res = if let Some(root_str) = args.get("root").and_then(Value::as_str) {
                cleanup_core::preview_in_root_with_policy(Path::new(root_str), &policy_ctx)
            } else {
                cleanup_core::preview_default_scope_with_policy_ex(
                    &policy_ctx,
                    ctx.isolated,
                    ctx.isolation_audit.as_deref(),
                )
            };
            ApiResponse::ok(
                command,
                json!({
                    "root": res.root,
                    "scope_state": res.scope_state,
                    "status_reason": res.status_reason,
                    "applied_categories": res.applied_categories,
                    "excluded_paths_count": res.excluded_paths_count,
                    "excluded_skipped_count": res.excluded_skipped_count,
                    "recoverable_by_default": res.recoverable_by_default,
                    "count": res.items.len(),
                    "preselected_count": res.items.iter().filter(|i| i.preselected).count(),
                    "total_bytes": res.total_bytes,
                    "safe_preselected_bytes": res.safe_preselected_bytes,
                    "items": res.items,
                    "catalog_summary": res.catalog_summary,
                }),
            )
        }

        "cleanup.plan_apply" => {
            let Some(ids) = args.get("ids").and_then(Value::as_array) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing array 'ids'");
            };
            let id_list: Vec<String> = ids
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            if id_list.is_empty() {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "'ids' cannot be empty");
            }
            let env_settings = settings_core::load_envelope(dir).settings;
            let permanent = args
                .get("permanent")
                .and_then(Value::as_bool)
                .unwrap_or(!env_settings.cleanup.recoverable_by_default);
            let explicit_categories: Option<Vec<String>> =
                args.get("categories").and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                });
            let policy_ctx = cleanup_core::CleanupPolicyContext::from_settings(
                &env_settings,
                explicit_categories,
                &[],
            );
            let preview = if let Some(root_str) = args.get("root").and_then(Value::as_str) {
                cleanup_core::preview_in_root_with_policy(Path::new(root_str), &policy_ctx)
            } else {
                cleanup_core::preview_default_scope_with_policy_ex(
                    &policy_ctx,
                    ctx.isolated,
                    ctx.isolation_audit.as_deref(),
                )
            };
            if preview.scope_state == "absent" || preview.scope_state == "unreadable" {
                return ApiResponse::err(command, "ERR_NOT_FOUND", preview.status_reason);
            }
            let selected: Vec<CleanupCandidate> = preview
                .items
                .into_iter()
                .filter(|c| id_list.contains(&c.id))
                .collect();
            if selected.is_empty() {
                return ApiResponse::err(
                    command,
                    "ERR_NOT_FOUND",
                    "No matching eligible cleanup candidates found",
                );
            }
            if let Some(prot_item) = selected
                .iter()
                .find(|c| cleanup_core::is_protected_user_store(Path::new(&c.path)))
            {
                return ApiResponse::err(
                    command,
                    "ERR_PROTECTED_STORE",
                    format!(
                        "Candidate '{}' is inside a protected browser/database store and cannot be planned for cleanup.",
                        prot_item.label
                    ),
                );
            }
            if let Some(blocked_item) = selected.iter().find(|c| c.blocked || c.mixed_content) {
                return ApiResponse::err(
                    command,
                    "ERR_BLOCKED_CANDIDATE",
                    format!(
                        "Candidate '{}' is blocked: {}",
                        blocked_item.label,
                        blocked_item
                            .blocked_reason
                            .as_deref()
                            .unwrap_or(&blocked_item.reason)
                    ),
                );
            }
            let total_bytes: u64 = selected.iter().map(|c| c.bytes).sum();
            let fp = sha256_str(&serde_json::to_string(&selected).unwrap_or_default());
            let targets: Vec<String> = selected.iter().map(|c| c.path.clone()).collect();
            create_plan_response(
                ctx,
                policy,
                command,
                "cleanup.apply",
                &format!(
                    "{} {} selected cleanup items ({total_bytes} bytes)",
                    if permanent {
                        "Permanently delete"
                    } else {
                        "Move to reversible staging"
                    },
                    selected.len()
                ),
                targets,
                json!({"candidates": selected, "permanent": permanent}),
                fp,
            )
        }

        // -----------------------------------------------------------------
        // Headless Native Memory Manager (Workstream 1)
        // -----------------------------------------------------------------
        "memory.snapshot" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            let mut val = json!(rec.snapshot);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("collector".into(), json!(rec.meta));
            }
            ApiResponse::ok(command, val)
        }

        "memory.groups" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "count": rec.snapshot.groups.len(),
                    "groups": rec.snapshot.groups,
                }),
            )
        }

        "memory.tree" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "count": rec.snapshot.processes.len(),
                    "processes": rec.snapshot.processes,
                }),
            )
        }

        "memory.history" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "count": rec.snapshot.history.len(),
                    "history": rec.snapshot.history,
                }),
            )
        }

        "memory.findings" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "count": rec.snapshot.findings.len(),
                    "findings": rec.snapshot.findings,
                }),
            )
        }

        "memory.alerts" => {
            let settings: MemorySettings =
                read_typed_in(dir, "memory_settings.json").unwrap_or_default();
            ApiResponse::ok(
                command,
                json!({
                    "alerts": settings.alerts,
                    "tab_attribution_consent": settings.tab_attribution_consent,
                }),
            )
        }

        "memory.processes" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            let search = args
                .get("search")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let sort_by = args
                .get("sort")
                .and_then(Value::as_str)
                .unwrap_or("private_ws");
            let verdict_filter = args
                .get("verdict")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase());
            let browser_only = args
                .get("browser_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 2000));

            let mut rows = rec.snapshot.processes.clone();
            if browser_only {
                rows.retain(|r| r.browser_attribution.is_some());
            }
            if let Some(ref q) = search {
                rows.retain(|r| {
                    r.name.to_ascii_lowercase().contains(q)
                        || r.pid.to_string().contains(q)
                        || r.publisher
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(q))
                        || r.browser_attribution.as_ref().is_some_and(|b| {
                            b.browser_family.to_ascii_lowercase().contains(q)
                                || b.role.label().to_ascii_lowercase().contains(q)
                                || b.profile_display_name
                                    .as_deref()
                                    .is_some_and(|pn| pn.to_ascii_lowercase().contains(q))
                        })
                });
            }
            if let Some(ref vf) = verdict_filter {
                rows.retain(|r| {
                    let v = r.recommendation.as_ref().map(|x| x.verdict);
                    match vf.as_str() {
                        "keep" => v == Some(crate::memory_core::model::RecommendationVerdict::Keep),
                        "review" => {
                            v == Some(crate::memory_core::model::RecommendationVerdict::Review)
                        }
                        "consider_closing" => {
                            v == Some(
                                crate::memory_core::model::RecommendationVerdict::ConsiderClosing,
                            )
                        }
                        _ => true,
                    }
                });
            }
            match sort_by {
                "commit" => rows.sort_by(|a, b| {
                    b.private_commit_bytes
                        .unwrap_or(0)
                        .cmp(&a.private_commit_bytes.unwrap_or(0))
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
                "cpu" => rows.sort_by(|a, b| {
                    b.cpu_pct
                        .unwrap_or(0.0)
                        .total_cmp(&a.cpu_pct.unwrap_or(0.0))
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
                "io" => rows.sort_by(|a, b| {
                    b.io_bytes_per_sec
                        .unwrap_or(0.0)
                        .total_cmp(&a.io_bytes_per_sec.unwrap_or(0.0))
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
                "gpu" => rows.sort_by(|a, b| {
                    b.gpu_pct
                        .unwrap_or(-1.0)
                        .total_cmp(&a.gpu_pct.unwrap_or(-1.0))
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
                "name" => rows.sort_by(|a, b| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
                "pid" => rows.sort_by_key(|r| r.pid),
                _ => rows.sort_by(|a, b| {
                    b.private_ws_bytes
                        .unwrap_or(0)
                        .cmp(&a.private_ws_bytes.unwrap_or(0))
                        .then_with(|| a.pid.cmp(&b.pid))
                }),
            }
            let total_matched = rows.len();
            if let Some(lim) = limit {
                rows.truncate(lim);
            }
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "total_observed": rec.snapshot.processes.len(),
                    "matched_count": total_matched,
                    "returned_count": rows.len(),
                    "processes": rows,
                    "groups": rec.snapshot.groups,
                    "overhead": rec.snapshot.spike_history.as_ref().map(|s| &s.overhead),
                    "hardware_sensors_note": crate::memory_core::spikes::HARDWARE_SENSORS_NOTE,
                }),
            )
        }

        "memory.spikes" => {
            let opts = parse_memory_options(args);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            let spike_id = args.get("spike_id").and_then(Value::as_str);
            let selected_spike = spike_id.and_then(|sid| {
                rec.snapshot
                    .spike_history
                    .as_ref()
                    .and_then(|sh| sh.spikes.iter().find(|s| s.spike_id == sid).cloned())
            });
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "spike_history": rec.snapshot.spike_history,
                    "selected_spike": selected_spike,
                    "hardware_sensors_note": crate::memory_core::spikes::HARDWARE_SENSORS_NOTE,
                }),
            )
        }

        "memory.browser_attribution" => {
            let opts = parse_memory_options(args);
            let mut rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &opts,
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            if let Some(root_str) = args.get("root").and_then(Value::as_str) {
                let fam = args
                    .get("browser")
                    .and_then(Value::as_str)
                    .unwrap_or("Brave");
                let mut cat = crate::memory_core::browser_procs::VerifiedBrowserCatalog::default();
                cat.load_from_explicit_root(fam, Path::new(root_str));
                let settings: MemorySettings =
                    read_typed_in(dir, "memory_settings.json").unwrap_or_default();
                let tab_status = crate::memory_core::browser_procs::inspect_tab_integration(
                    dir,
                    settings.tab_attribution_consent,
                );
                let summary = crate::memory_core::browser_procs::build_browser_runtime_summary(
                    &rec.snapshot.processes,
                    &cat,
                    tab_status,
                );
                rec.snapshot.browser_summary = Some(summary);
                rec.snapshot.sanitize_transient_titles_in_place();
            }
            let browser_procs: Vec<_> = rec
                .snapshot
                .processes
                .iter()
                .filter(|r| r.browser_attribution.is_some())
                .cloned()
                .collect();
            ApiResponse::ok(
                command,
                json!({
                    "collector": rec.meta,
                    "browser_summary": rec.snapshot.browser_summary,
                    "running_browser_process_count": browser_procs.len(),
                    "processes": browser_procs,
                }),
            )
        }

        "memory.plan_close" => {
            let Some(pids) = args.get("pids").and_then(Value::as_array) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing array 'pids'");
            };
            let pid_list: Vec<u32> = pids
                .iter()
                .filter_map(Value::as_u64)
                .map(|p| p as u32)
                .collect();
            if pid_list.is_empty() {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "'pids' cannot be empty");
            }
            let fp = sha256_str(&format!("{pid_list:?}"));
            create_plan_response(
                ctx,
                policy,
                command,
                "memory.close_apps",
                &format!(
                    "Send normal WM_CLOSE request to {} selected PIDs",
                    pid_list.len()
                ),
                pid_list.iter().map(|p| format!("PID {p}")).collect(),
                json!({"pids": pid_list}),
                fp,
            )
        }

        "memory.plan_force_end" => {
            let Some(pid_u64) = args.get("pid").and_then(Value::as_u64) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing integer 'pid'");
            };
            let pid = pid_u64 as u32;
            let expected_ct = args
                .get("expected_create_time_100ns")
                .and_then(Value::as_u64);
            let rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &MemoryQueryOptions {
                    refresh: true,
                    max_age_secs: Some(0),
                    samples: 1,
                    interval_ms: 50,
                },
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            let Some(row) = rec.snapshot.processes.iter().find(|r| r.pid == pid) else {
                return ApiResponse::err(
                    command,
                    "ERR_STALE_TARGET",
                    &format!("PID {pid} is not present in the live process snapshot."),
                );
            };
            let Some(identity) = row.identity.as_ref() else {
                return ApiResponse::err(
                    command,
                    "ERR_FORCE_END_REFUSED",
                    "Refused: process start time/identity could not be verified.",
                );
            };
            if let Some(exp) = expected_ct {
                if identity.create_time_100ns != exp {
                    return ApiResponse::err(
                        command,
                        "ERR_STALE_TARGET",
                        "Refused: PID creation time no longer matches expected identity (possible PID reuse).",
                    );
                }
            }
            #[cfg(windows)]
            let (cur_sid, cur_elev) =
                native_collectors::win_native::current_session_and_elevation();
            #[cfg(not(windows))]
            let (cur_sid, cur_elev) = (1u32, false);
            let close_ctx = crate::memory_core::cleanup::CloseContext {
                current_pid: std::process::id(),
                current_session_id: cur_sid,
                current_is_elevated: cur_elev,
            };
            match crate::memory_core::recommendations::evaluate_force_end_eligibility(
                row, &close_ctx,
            ) {
                crate::memory_core::model::ForceEndEligibility::Refused {
                    reason,
                    explanation,
                } => ApiResponse::err(
                    command,
                    "ERR_FORCE_END_REFUSED",
                    &format!("{explanation} ({reason:?})"),
                ),
                crate::memory_core::model::ForceEndEligibility::Eligible {
                    affected_work_warning,
                } => {
                    let target = crate::memory_core::model::ForceEndTarget {
                        pid: identity.pid,
                        create_time_100ns: identity.create_time_100ns,
                        name: row.name.clone(),
                        session_id: row.session_id.unwrap_or(cur_sid),
                        owner_id: row.owner_id.clone().unwrap_or_default(),
                        private_ws_bytes: row.private_ws_bytes.unwrap_or(0),
                        affected_work_warning: affected_work_warning.clone(),
                    };
                    let fp = sha256_str(&format!(
                        "force_end:{}:{}:{}:{}",
                        target.pid, target.create_time_100ns, target.name, target.owner_id
                    ));
                    create_plan_response(
                        ctx,
                        policy,
                        command,
                        "memory.force_end_process",
                        &format!(
                            "Force-end '{}' (PID {}) — {}",
                            target.name, target.pid, affected_work_warning
                        ),
                        vec![format!(
                            "{} (PID {}, start={})",
                            target.name, target.pid, target.create_time_100ns
                        )],
                        json!({
                            "target": target,
                            "affected_work_warning": affected_work_warning,
                            "requires_explicit_human_confirmation": true,
                        }),
                        fp,
                    )
                }
            }
        }

        "memory.plan_tab_action" => {
            let Some(tab_id) = args.get("tab_id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing string 'tab_id'");
            };
            let Some(action) = args.get("action").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing string 'action'");
            };
            if !matches!(action, "discard" | "close") {
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    "Invalid 'action': must be 'discard' or 'close'",
                );
            }
            let settings: MemorySettings =
                read_typed_in(dir, "memory_settings.json").unwrap_or_default();
            let status = crate::memory_core::browser_procs::inspect_tab_integration(
                dir,
                settings.tab_attribution_consent,
            );
            if !status.consent_enabled || !status.bridge_connected {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_ATTRIBUTION_UNVERIFIED",
                    &format!(
                        "{} {}",
                        status.status_note, status.capabilities.fallback_guidance
                    ),
                );
            }
            if !status.consumer_connected
                || !status.actions_supported
                || !status.supported_actions.iter().any(|a| a == action)
            {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_COMPANION_UNAVAILABLE",
                    &format!(
                        "No active local companion consumer supports '{action}'. {}",
                        status.capabilities.fallback_guidance
                    ),
                );
            }
            let matching_tabs: Vec<_> = status.tabs.iter().filter(|t| t.tab_id == tab_id).collect();
            if matching_tabs.len() > 1 {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_IDENTITY_AMBIGUOUS",
                    &format!(
                        "Tab ID '{tab_id}' is ambiguous ({} entries). {}",
                        matching_tabs.len(),
                        status.capabilities.fallback_guidance
                    ),
                );
            }
            let Some(tab) = matching_tabs
                .into_iter()
                .next()
                .filter(|t| t.verified_mapping)
            else {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_ATTRIBUTION_UNVERIFIED",
                    &format!(
                        "Tab '{tab_id}' does not have a verified local companion mapping. {}",
                        status.capabilities.fallback_guidance
                    ),
                );
            };
            if action == "discard" && (!tab.discardable || tab.discarded) {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_NOT_DISCARDABLE",
                    &format!(
                        "Tab '{}' is currently marked non-discardable or already discarded.",
                        tab.tab_id
                    ),
                );
            }
            let Some(identity) =
                crate::memory_core::browser_procs::build_tab_action_identity(&status, tab)
            else {
                return ApiResponse::err(
                    command,
                    "ERR_TAB_IDENTITY_INCOMPLETE",
                    "Bridge snapshot lacks non-empty bridge_epoch or browser_instance_id required for safe tab action binding.",
                );
            };
            let fp = sha256_str(&format!(
                "tab:{}:{}:{}:{}:{}:{:?}:{:?}",
                identity.browser_family,
                identity.browser_instance_id,
                identity.bridge_epoch,
                identity.tab_id,
                action,
                identity.os_pid,
                identity.pid_create_time_100ns
            ));
            let prof_label = identity
                .profile_display_name
                .as_deref()
                .unwrap_or("Unattributed profile");
            create_plan_response(
                ctx,
                policy,
                command,
                "memory.tab_action",
                &format!(
                    "Safely {} verified {} tab '{}' ({})",
                    action, identity.browser_family, identity.tab_id, prof_label
                ),
                vec![format!(
                    "{} instance {} tab {} ({})",
                    identity.browser_family,
                    identity.browser_instance_id,
                    identity.tab_id,
                    prof_label
                )],
                json!({
                    "tab_id": identity.tab_id,
                    "action": action,
                    "expected_epoch": identity.bridge_epoch,
                    "browser_family": identity.browser_family,
                    "browser_instance_id": identity.browser_instance_id,
                    "profile_id": identity.profile_id,
                    "profile_display_name": identity.profile_display_name,
                    "os_pid": identity.os_pid,
                    "pid_create_time_100ns": identity.pid_create_time_100ns,
                }),
                fp,
            )
        }

        // -----------------------------------------------------------------
        // Activity, Export, Canonical UI Routes & Offscreen Layout QA
        // -----------------------------------------------------------------
        "activity.list" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let mut combined: Vec<Value> = monitor_core::list_alerts(dir)
                .into_iter()
                .map(|a| json!(a))
                .collect();
            let legacy = read_json_in(dir, "events.json")
                .as_array()
                .cloned()
                .unwrap_or_default();
            combined.extend(legacy);
            let slice: Vec<Value> = combined.into_iter().rev().take(limit).collect();
            ApiResponse::ok(command, json!({"count": slice.len(), "events": slice}))
        }

        "report.export" => {
            let env_settings = settings_core::load_envelope(dir).settings;
            let default_fmt = if env_settings.reports_privacy.report_format == "html" {
                "json"
            } else {
                "json"
            };
            let fmt = args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or(default_fmt);
            let Some(out_str) = args.get("out").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing 'out' path");
            };
            let mut rec = native_collectors::collect_or_refresh_memory_ex(
                dir,
                &MemoryQueryOptions::default(),
                ctx.isolated,
                ctx.isolation_audit.as_deref(),
            );
            if !env_settings
                .reports_privacy
                .include_window_titles_in_exports
            {
                for p in &mut rec.snapshot.processes {
                    p.window_title = None;
                }
            }
            let profile = if env_settings.reports_privacy.redact_paths_in_exports {
                std::env::var("USERPROFILE")
                    .or_else(|_| std::env::var("HOME"))
                    .ok()
            } else {
                None
            };
            let content = match fmt {
                "json" => match export_json(&rec.snapshot, profile.as_deref()) {
                    Ok(s) => s,
                    Err(e) => return ApiResponse::err(command, "ERR_EXPORT", e),
                },
                "csv" => export_csv(&rec.snapshot, profile.as_deref()),
                _ => {
                    return ApiResponse::err(
                        command,
                        "ERR_INVALID_ARGS",
                        "format must be json or csv",
                    )
                }
            };
            // Prune expired archived reports in Reports/ according to report_retention_days
            let max_age_secs = (env_settings.reports_privacy.report_retention_days as u64) * 86_400;
            let mut pruned_reports = 0u64;
            if let Ok(rd) = fs::read_dir(dir.join("Reports")) {
                let now_sys = std::time::SystemTime::now();
                for ent in rd.flatten() {
                    let ep = ent.path();
                    if let Ok(meta) = ent.metadata() {
                        if meta.is_file() {
                            if let Ok(mod_t) = meta.modified() {
                                if let Ok(age) = now_sys.duration_since(mod_t) {
                                    if age.as_secs() > max_age_secs {
                                        if fs::remove_file(&ep).is_ok() {
                                            pruned_reports += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let out_path = PathBuf::from(out_str);
            if let Some(p) = out_path.parent() {
                let _ = fs::create_dir_all(p);
            }
            match fs::write(&out_path, content) {
                Ok(()) => ApiResponse::ok(
                    command,
                    json!({
                        "exported": true,
                        "format": fmt,
                        "path": out_str,
                        "redacted_paths": env_settings.reports_privacy.redact_paths_in_exports,
                        "included_window_titles": env_settings.reports_privacy.include_window_titles_in_exports,
                        "report_retention_days": env_settings.reports_privacy.report_retention_days,
                        "pruned_expired_reports": pruned_reports,
                    }),
                ),
                Err(e) => ApiResponse::err(command, "ERR_IO", e.to_string()),
            }
        }

        "ui.state" => {
            let hb = read_desktop_heartbeat(dir);
            let desktop_running = hb.is_some();
            let stored: Option<UiStateSync> = read_typed_in(dir, UI_STATE_FILE);
            let raw_open = read_json_in(dir, "open_page.json")
                .as_str()
                .and_then(resolve_route)
                .map(|r| r.canonical_id.to_string());
            let saved_route = raw_open
                .or_else(|| stored.as_ref().map(|s| s.saved_route.clone()))
                .unwrap_or_else(|| "overview".into());
            let saved_subtab = stored.as_ref().and_then(|s| s.saved_subtab.clone());
            let env_settings = settings_core::load_envelope(dir).settings;
            let mon = monitor_core::monitor_status(dir);

            let state = UiStateSync {
                desktop_running,
                saved_route: saved_route.clone(),
                saved_subtab: saved_subtab.clone(),
                active_page: hb.as_ref().map(|h| h.active_page.clone()),
                active_subtab: hb.as_ref().and_then(|h| h.active_subtab.clone()),
                theme: env_settings.appearance.theme,
                open_alerts: monitor_core::list_alerts(dir).len(),
                pending_plans: load_plans(dir)
                    .iter()
                    .filter(|p| p.status == PlanStatus::Pending)
                    .count(),
                monitor_active: mon.running,
                updated_at: now_iso_utc(),
            };
            let routes_list: Vec<Value> = ROUTE_SPECS
                .iter()
                .map(|r| {
                    json!({
                        "canonical_id": r.canonical_id,
                        "display_name": r.display_name,
                        "aliases": r.aliases,
                        "subtabs": r.subtabs,
                    })
                })
                .collect();
            let mut val = json!(state);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("available_routes".into(), json!(routes_list));
            }
            ApiResponse::ok(command, val)
        }

        "ui.navigate" => {
            let Some(raw_page) = args.get("page").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing 'page'");
            };
            let Some(route) = resolve_route(raw_page) else {
                let allowed: Vec<&str> = ROUTE_SPECS.iter().map(|r| r.canonical_id).collect();
                return ApiResponse::err(
                    command,
                    "ERR_INVALID_ARGS",
                    format!(
                        "Unknown route '{raw_page}'. Valid canonical routes: {}",
                        allowed.join(", ")
                    ),
                );
            };
            let raw_subtab = args.get("subtab").and_then(Value::as_str);
            let canonical_subtab = match resolve_subtab(route, raw_subtab) {
                Ok(s) => s.map(String::from),
                Err(e) => return ApiResponse::err(command, "ERR_INVALID_ARGS", e),
            };

            let canonical = route.canonical_id.to_string();
            let hb = read_desktop_heartbeat(dir);
            let desktop_running = hb.is_some();

            let _ = write_json_in(dir, "open_page.json", &json!(canonical));
            let _ = enqueue_ui_command(
                dir,
                json!({
                    "cmd": "navigate",
                    "page": canonical,
                    "subtab": canonical_subtab,
                    "at": now_iso_utc()
                }),
            );
            let env_settings = settings_core::load_envelope(dir).settings;
            let mon = monitor_core::monitor_status(dir);
            let state = UiStateSync {
                desktop_running,
                saved_route: canonical.clone(),
                saved_subtab: canonical_subtab.clone(),
                active_page: if desktop_running {
                    Some(canonical.clone())
                } else {
                    None
                },
                active_subtab: if desktop_running {
                    canonical_subtab.clone()
                } else {
                    None
                },
                theme: env_settings.appearance.theme,
                open_alerts: monitor_core::list_alerts(dir).len(),
                pending_plans: load_plans(dir)
                    .iter()
                    .filter(|p| p.status == PlanStatus::Pending)
                    .count(),
                monitor_active: mon.running,
                updated_at: now_iso_utc(),
            };
            let _ = write_typed_in(dir, UI_STATE_FILE, &state);
            ApiResponse::ok(
                command,
                json!({
                    "navigated": true,
                    "requested_page": raw_page,
                    "page": canonical,
                    "saved_route": canonical,
                    "saved_subtab": canonical_subtab,
                    "desktop_running": desktop_running,
                    "applied_live": desktop_running,
                    "active_page": state.active_page,
                }),
            )
        }

        "ui.layout_audit" => {
            let quick = args.get("quick").and_then(Value::as_bool).unwrap_or(false);
            let report = layout_audit::run_full_layout_audit(quick);
            ApiResponse::ok(command, json!(report))
        }

        "plans.list" => {
            let plans = load_plans(dir);
            ApiResponse::ok(command, json!({"count": plans.len(), "plans": plans}))
        }

        "plans.status" => {
            let Some(id) = args.get("plan_id").and_then(Value::as_str) else {
                return ApiResponse::err(command, "ERR_INVALID_ARGS", "Missing 'plan_id'");
            };
            let plans = load_plans(dir);
            match plans.into_iter().find(|p| p.plan_id == id) {
                Some(p) => ApiResponse::ok(command, json!(p)),
                None => {
                    ApiResponse::err(command, "ERR_NOT_FOUND", format!("Plan '{id}' not found"))
                }
            }
        }

        "agent.status" => ApiResponse::ok(command, json!(policy)),

        "agent.audit" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            let entries = load_audit_entries(dir, limit.clamp(1, 500));
            ApiResponse::ok(command, json!({"count": entries.len(), "entries": entries}))
        }

        _ => ApiResponse::err(command, "ERR_UNKNOWN_COMMAND", "Unsupported command"),
    }
}

fn create_plan_response(
    ctx: &CommandContext,
    policy: &AgentPolicy,
    command: &str,
    action: &str,
    summary: &str,
    targets: Vec<String>,
    params: Value,
    state_fingerprint: String,
) -> ApiResponse {
    let now = now_unix_secs();
    let ttl = policy.approval_ttl_secs.clamp(60, 3600);
    let plan = ActionPlan {
        plan_id: new_id("plan"),
        action: action.to_string(),
        summary: summary.to_string(),
        targets,
        params,
        state_fingerprint,
        created_at: now_iso_utc(),
        created_at_unix: now,
        expires_at_unix: now + ttl,
        status: PlanStatus::Pending,
        created_by_session: ctx.session_id.clone(),
        decision_note: None,
        execution_result: None,
    };
    let mut plans = load_plans(&ctx.data_dir);
    plans.push(plan.clone());
    if let Err(e) = save_plans(&ctx.data_dir, &plans) {
        return ApiResponse::err(command, "ERR_IO", e.to_string());
    }
    ApiResponse::ok(
        command,
        json!({
            "requires_human_approval": true,
            "approval_location": "RustyScan Desktop App -> Settings -> Agent access (or interactive TTY `rustyscanctl plans approve-interactive <plan_id>`)",
            "plan": plan,
        }),
    )
}

/// Independent human approval execution path — called ONLY by the desktop UI,
/// an interactive human TTY (`plans approve-interactive`), or trusted tests.
/// NEVER callable via MCP or unattended agent commands.
pub fn human_approve_and_execute_plan(
    data_dir: &Path,
    plan_id: &str,
) -> Result<ActionPlan, String> {
    let mut plans = load_plans(data_dir);
    let pos = plans
        .iter()
        .position(|p| p.plan_id == plan_id)
        .ok_or_else(|| format!("Plan '{plan_id}' not found"))?;
    let mut plan = plans[pos].clone();

    if plan.status != PlanStatus::Pending {
        return Err(format!("Plan is not pending (status: {:?})", plan.status));
    }
    if now_unix_secs() > plan.expires_at_unix {
        plan.status = PlanStatus::Expired;
        plan.decision_note = Some("Expired before execution".into());
        plans[pos] = plan.clone();
        let _ = save_plans(data_dir, &plans);
        return Err("Plan expired before approval.".into());
    }

    let exec_result: Result<(String, Value), String> = match plan.action.as_str() {
        "signatures.import" => {
            let content = plan.params["content"]
                .as_str()
                .ok_or("Missing signature content")?;
            if sha256_str(content) != plan.state_fingerprint {
                return Err(
                    "Signature content changed since preview (fingerprint mismatch)".into(),
                );
            }
            let (cnt, dig) = scan_core::import_signature_list(data_dir, content)?;
            Ok((
                format!("Imported {cnt} signatures (rule_digest {dig})"),
                json!({"imported": cnt, "rule_digest": dig}),
            ))
        }
        "signatures.clear" => {
            let dig = scan_core::clear_imported_signatures(data_dir).map_err(|e| e.to_string())?;
            Ok((
                format!("Cleared imported signatures (rule_digest {dig})"),
                json!({"cleared": true, "rule_digest": dig}),
            ))
        }
        "quarantine.add" => {
            let p = PathBuf::from(plan.params["path"].as_str().ok_or("Missing path")?);
            let reason = plan.params["reason"].as_str().unwrap_or("Approved plan");
            let bytes =
                read_bounded(&p, 128 * 1024 * 1024).ok_or("Target file no longer readable")?;
            if hex::encode(Sha256::digest(&bytes)) != plan.state_fingerprint {
                return Err("Target file changed after preview (fingerprint mismatch)".into());
            }
            let key = vault_core::load_or_create_local_key(data_dir).map_err(|e| e.to_string())?;
            let entry = vault_core::quarantine_with_key(data_dir, &key, &p, reason)
                .map_err(|e| e.to_string())?;
            Ok((
                format!("Quarantined '{}' as {}", entry.file_name, entry.id),
                json!(entry),
            ))
        }
        "quarantine.restore" => {
            let id = plan.params["id"].as_str().ok_or("Missing vault id")?;
            let conflict = match plan.params["conflict"].as_str().unwrap_or("refuse") {
                "rename" => RestoreConflictPolicy::Rename,
                _ => RestoreConflictPolicy::Refuse,
            };
            let key = vault_core::load_or_create_local_key(data_dir).map_err(|e| e.to_string())?;
            let dest = vault_core::restore_with_key(data_dir, &key, id, conflict)
                .map_err(|e| e.to_string())?;
            Ok((
                format!("Restored to {}", dest.display()),
                json!({"restored_path": dest.to_string_lossy()}),
            ))
        }
        "quarantine.delete" => {
            let id = plan.params["id"].as_str().ok_or("Missing vault id")?;
            vault_core::delete_entry_in(data_dir, id).map_err(|e| e.to_string())?;
            Ok((
                format!("Deleted vault item {id}"),
                json!({"deleted_id": id}),
            ))
        }
        "cleanup.apply" => {
            let candidates: Vec<CleanupCandidate> =
                serde_json::from_value(plan.params["candidates"].clone())
                    .map_err(|e| e.to_string())?;
            let permanent = plan.params["permanent"].as_bool().unwrap_or(false);
            let rep = cleanup_core::apply_candidates(data_dir, &candidates, permanent)
                .map_err(|e| e.to_string())?;
            Ok((rep.summary.clone(), json!(rep)))
        }
        "settings.update" => {
            let changes = &plan.params["changes"];
            let base_rev = plan.params["base_rev"].as_u64();
            match settings_core::apply_validated_patch(data_dir, changes, base_rev, true) {
                Ok(receipt) => Ok((
                    format!(
                        "Applied {} approved setting change(s) (rev {} -> {})",
                        receipt.changed_keys.len(),
                        receipt.old_rev,
                        receipt.new_rev
                    ),
                    json!(receipt),
                )),
                Err((code, errs)) => Err(format!("{code}: {}", errs.join("; "))),
            }
        }
        "startup.toggle" => {
            let name = plan.params["name"]
                .as_str()
                .ok_or("Missing startup entry name")?;
            let allowlist = settings_core::load_envelope(data_dir)
                .settings
                .startup
                .allowlist;
            let msg = native_collectors::execute_startup_toggle(data_dir, name, &allowlist)?;
            Ok((msg.clone(), json!({"name": name, "outcome": msg})))
        }
        "memory.close_apps" => {
            let pids: Vec<u32> = plan.params["pids"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_u64)
                        .map(|n| n as u32)
                        .collect()
                })
                .unwrap_or_default();
            let detail = native_collectors::execute_memory_safe_close(data_dir, &pids)?;
            Ok((
                format!("Executed safe close request for {} PID(s)", pids.len()),
                detail,
            ))
        }
        "memory.force_end_process" => {
            let target: crate::memory_core::model::ForceEndTarget =
                serde_json::from_value(plan.params["target"].clone())
                    .map_err(|e| format!("Invalid force-end target payload: {e}"))?;
            let detail = native_collectors::execute_memory_force_end(data_dir, &target, false)?;
            Ok((
                format!(
                    "Executed force-end for '{}' (PID {})",
                    target.name, target.pid
                ),
                detail,
            ))
        }
        "memory.tab_action" => {
            let tab_id = plan.params["tab_id"]
                .as_str()
                .ok_or("Missing tab_id in plan")?;
            let action = plan.params["action"]
                .as_str()
                .ok_or("Missing action in plan")?;
            let expected_epoch = plan.params["expected_epoch"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let browser_family = plan.params["browser_family"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let browser_instance_id = plan.params["browser_instance_id"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let identity = crate::memory_core::model::TabActionIdentity {
                browser_family,
                browser_instance_id,
                bridge_epoch: expected_epoch,
                profile_id: plan.params["profile_id"].as_str().map(str::to_string),
                profile_display_name: plan.params["profile_display_name"]
                    .as_str()
                    .map(str::to_string),
                tab_id: tab_id.to_string(),
                os_pid: plan.params["os_pid"].as_u64().map(|v| v as u32),
                pid_create_time_100ns: plan.params["pid_create_time_100ns"].as_u64(),
            };
            let detail = native_collectors::execute_memory_tab_action_strict(
                data_dir,
                &identity,
                action,
                crate::memory_core::browser_procs::TAB_ACTION_DEFAULT_WAIT_MS,
            )?;
            if detail["executed"].as_bool() != Some(true) {
                let state = detail["state"].as_str().unwrap_or("failed");
                let msg = detail["message"]
                    .as_str()
                    .unwrap_or("Tab action was not independently verified as completed.");
                return Err(format!("Tab action {state}: {msg}"));
            }
            Ok((
                format!("Verified companion completion of tab {action} for tab '{tab_id}'"),
                detail,
            ))
        }
        other => Err(format!("Unsupported plan action '{other}'")),
    };

    match exec_result {
        Ok((msg, detail)) => {
            plan.status = PlanStatus::Executed;
            plan.decision_note = Some(msg);
            plan.execution_result = Some(detail);
        }
        Err(err) => {
            plan.status = PlanStatus::Failed;
            plan.decision_note = Some(err.clone());
            plans[pos] = plan;
            let _ = save_plans(data_dir, &plans);
            return Err(err);
        }
    }

    plans[pos] = plan.clone();
    let _ = save_plans(data_dir, &plans);
    let _ = append_jsonl_in(
        data_dir,
        AUDIT_LOG_FILE,
        &json!(AuditEntry {
            timestamp: now_iso_utc(),
            session_id: "human-approved".into(),
            client: "RustyScan Human Approval".into(),
            transport: "human".into(),
            command: plan.action.clone(),
            scope: "human_ui_only".into(),
            decision: "human_approved".into(),
            detail: redact_text(&format!("plan_id={plan_id}")),
        }),
    );
    Ok(plan)
}

pub fn human_reject_plan(
    data_dir: &Path,
    plan_id: &str,
    reason: &str,
) -> Result<ActionPlan, String> {
    let mut plans = load_plans(data_dir);
    let pos = plans
        .iter()
        .position(|p| p.plan_id == plan_id)
        .ok_or_else(|| format!("Plan '{plan_id}' not found"))?;
    plans[pos].status = PlanStatus::Rejected;
    plans[pos].decision_note = Some(reason.to_string());
    let out = plans[pos].clone();
    let _ = save_plans(data_dir, &plans);
    let _ = append_jsonl_in(
        data_dir,
        AUDIT_LOG_FILE,
        &json!(AuditEntry {
            timestamp: now_iso_utc(),
            session_id: "human-approved".into(),
            client: "RustyScan Human Approval".into(),
            transport: "human".into(),
            command: out.action.clone(),
            scope: "human_ui_only".into(),
            decision: "human_rejected".into(),
            detail: redact_text(&format!("plan_id={plan_id} reason={reason}")),
        }),
    );
    Ok(out)
}

fn enqueue_ui_command(data_dir: &Path, cmd: Value) -> io::Result<()> {
    let mut queue = read_json_in(data_dir, UI_CMD_FILE)
        .as_array()
        .cloned()
        .unwrap_or_default();
    queue.push(cmd);
    if queue.len() > 32 {
        queue.drain(0..queue.len() - 32);
    }
    write_json_in(data_dir, UI_CMD_FILE, &Value::Array(queue))
}

/// Backward-compatible helper delegating to the real native collector.
pub fn collect_or_load_memory_snapshot(
    data_dir: &Path,
) -> crate::memory_core::model::MemorySnapshot {
    native_collectors::collect_or_refresh_memory(data_dir, &MemoryQueryOptions::default()).snapshot
}

/// Run the JSON-RPC 2.0 MCP server over stdin/stdout (newline-delimited JSON-RPC).
/// Never prints non-protocol text to stdout.
pub fn serve_mcp_stdio(ctx: &CommandContext) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": format!("Parse error: {e}")}
                });
                writeln!(out, "{err_resp}")?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if id.is_none() || method == "notifications/initialized" {
            continue;
        }
        let resp_id = id.unwrap();

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": false},
                        "resources": {"subscribe": false, "listChanged": false}
                    },
                    "serverInfo": {
                        "name": CLI_NAME,
                        "version": APP_VERSION
                    }
                }
            }),

            "ping" => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {}
            }),

            "tools/list" => {
                let tools: Vec<Value> = capability_definitions()
                    .into_iter()
                    .map(|c| {
                        let tool_name = c["name"].as_str().unwrap_or("").replace('.', "_");
                        json!({
                            "name": tool_name,
                            "description": format!(
                                "[{}] {}",
                                c["scope"].as_str().unwrap_or(""),
                                c["description"].as_str().unwrap_or("")
                            ),
                            "inputSchema": c["inputSchema"],
                        })
                    })
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": resp_id,
                    "result": {"tools": tools}
                })
            }

            "tools/call" => {
                let raw_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let tool_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let cmd_name = mcp_tool_to_command(raw_name);
                let api_resp = execute_command(ctx, &cmd_name, &tool_args);
                let text_payload = serde_json::to_string(&api_resp).unwrap_or_default();
                json!({
                    "jsonrpc": "2.0",
                    "id": resp_id,
                    "result": {
                        "isError": !api_resp.ok,
                        "content": [{"type": "text", "text": text_payload}],
                        "structuredContent": api_resp
                    }
                })
            }

            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {
                    "resources": [
                        {
                            "uri": "rustyscan://health",
                            "name": "RustyScan Health",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://doctor",
                            "name": "RustyScan Doctor Diagnostics",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://memory/snapshot",
                            "name": "Memory Snapshot",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://memory/spikes",
                            "name": "Memory & Process Spike History",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://plans",
                            "name": "Pending Action Plans",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://settings",
                            "name": "Typed AppSettings",
                            "mimeType": "application/json"
                        },
                        {
                            "uri": "rustyscan://capabilities",
                            "name": "Capability Registry",
                            "mimeType": "application/json"
                        }
                    ]
                }
            }),

            "resources/read" => {
                let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
                let cmd = match uri {
                    "rustyscan://health" => Some("health"),
                    "rustyscan://doctor" => Some("doctor"),
                    "rustyscan://memory/snapshot" => Some("memory.snapshot"),
                    "rustyscan://memory/spikes" => Some("memory.spikes"),
                    "rustyscan://plans" => Some("plans.list"),
                    "rustyscan://settings" => Some("settings.get"),
                    "rustyscan://capabilities" => Some("capabilities"),
                    _ => None,
                };
                match cmd {
                    Some(c) => {
                        let api_resp = execute_command(ctx, c, &json!({}));
                        json!({
                            "jsonrpc": "2.0",
                            "id": resp_id,
                            "result": {
                                "contents": [{
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": serde_json::to_string(&api_resp).unwrap_or_default()
                                }]
                            }
                        })
                    }
                    None => json!({
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "error": {"code": -32602, "message": format!("Unknown resource URI: {uri}")}
                    }),
                }
            }

            _ => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "error": {"code": -32601, "message": format!("Method not found: {method}")}
            }),
        };

        writeln!(out, "{response}")?;
        out.flush()?;
    }

    Ok(())
}

/// Map MCP tool names (`scan_start`, `settings_import_preview`) to canonical dot command names.
pub fn mcp_tool_to_command(tool: &str) -> String {
    if tool.contains('.') {
        return tool.to_string();
    }
    if matches!(tool, "capabilities" | "health" | "doctor") {
        return tool.to_string();
    }
    if let Some((prefix, rest)) = tool.split_once('_') {
        format!("{prefix}.{rest}")
    } else {
        tool.to_string()
    }
}

/// Read current process RSS (bytes) cleanly on Linux or Windows for self-test telemetry.
pub fn current_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        return kb * 1024;
                    }
                }
            }
        }
        0
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::GetCurrentProcess,
        };
        unsafe {
            let mut pm: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            if K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut pm,
                std::mem::size_of_val(&pm) as u32,
            ) != 0
            {
                pm.WorkingSetSize as u64
            } else {
                0
            }
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        0
    }
}

fn percentile_ms(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((s.len() as f64 - 1.0) * p).round() as usize;
    ((s[idx.min(s.len() - 1)] * 100.0).round()) / 100.0
}

/// One-command isolated headless acceptance self-test (`rustyscanctl self-test --isolated --all --json`).
///
/// Creates a disposable isolated profile, enforces `RUSTYSCAN_TEST_MODE=1` isolation,
/// creates ZERO visible windows, takes ZERO screenshots, never touches live user data
/// or personal browsers, and verifies capability coverage, postconditions, latency, and RSS.

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySelfTestVerdict {
    pub passed: bool,
    pub warning: Option<String>,
    pub reason: String,
}

/// Evaluate live headless memory collection for `self-test` truthfully for both
/// elevated and ordinary non-elevated Windows users:
/// - `fresh` with live groups, accessible processes, fresh timestamp, and consistent
///   physical RAM arithmetic passes cleanly.
/// - `partial` with `last_error == None`, live groups > 0, accessible > 0, consistent
///   physical RAM arithmetic, fresh timestamp, AND an explained protected/inaccessible gap
///   passes with a structured warning (no elevation required).
/// - Empty results, stale data, collector errors, unexplained partial coverage, or
///   inconsistent RAM arithmetic MUST fail.
pub fn evaluate_memory_self_test(
    groups_data: &Value,
    snapshot_data: Option<&Value>,
) -> MemorySelfTestVerdict {
    let collector = &groups_data["collector"];
    let status = collector["status"].as_str().unwrap_or("");
    let last_error = collector
        .get("last_error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let age_secs = collector["age_secs"].as_u64().unwrap_or(0);
    let accessible = collector["coverage"]["accessible"].as_u64().unwrap_or(0);
    let inaccessible = collector["coverage"]["inaccessible"].as_u64().unwrap_or(0);
    let notes = collector["coverage"]["notes"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let groups_count = groups_data["count"].as_u64().unwrap_or(0);

    if let Some(err) = last_error {
        return MemorySelfTestVerdict {
            passed: false,
            warning: None,
            reason: format!("Collector reported error: {err}"),
        };
    }
    if status == "stale" || age_secs > 30 {
        return MemorySelfTestVerdict {
            passed: false,
            warning: None,
            reason: format!("Memory sample is stale (status={status}, age_secs={age_secs})"),
        };
    }
    if groups_count == 0 || accessible == 0 {
        return MemorySelfTestVerdict {
            passed: false,
            warning: None,
            reason: format!(
                "Empty live memory result (groups={groups_count}, accessible={accessible})"
            ),
        };
    }

    if let Some(snap) = snapshot_data {
        let b = &snap["breakdown"];
        let usable = b["usable_physical_bytes"].as_u64().unwrap_or(0);
        let avail = b["available_physical_bytes"].as_u64().unwrap_or(0);
        let in_use = b["in_use_bytes"].as_u64().unwrap_or(0);
        if usable == 0 {
            return MemorySelfTestVerdict {
                passed: false,
                warning: None,
                reason: "Inconsistent memory breakdown: usable_physical_bytes is 0".into(),
            };
        }
        if avail > usable
            || in_use > usable
            || avail.saturating_add(in_use) > usable.saturating_add(usable / 10)
        {
            return MemorySelfTestVerdict {
                passed: false,
                warning: None,
                reason: format!(
                    "Inconsistent memory arithmetic: usable={usable}, available={avail}, in_use={in_use}"
                ),
            };
        }
    }

    match status {
        "fresh" => MemorySelfTestVerdict {
            passed: true,
            warning: None,
            reason: format!(
                "Fresh live memory coverage ({groups_count} groups, {accessible} accessible processes)"
            ),
        },
        "partial" => {
            if inaccessible > 0 || notes > 0 {
                MemorySelfTestVerdict {
                    passed: true,
                    warning: Some(format!(
                        "Partial process visibility without elevation: {accessible} accessible, {inaccessible} protected/inaccessible processes"
                    )),
                    reason: format!(
                        "Valid explained partial coverage ({groups_count} groups, {accessible} accessible, {inaccessible} protected/inaccessible)"
                    ),
                }
            } else {
                MemorySelfTestVerdict {
                    passed: false,
                    warning: None,
                    reason: "Unexplained partial collector status with no documented protected/inaccessible gap".into(),
                }
            }
        }
        other => MemorySelfTestVerdict {
            passed: false,
            warning: None,
            reason: format!("Unsupported or failed collector status: '{other}'"),
        },
    }
}

pub fn run_isolated_self_test() -> Value {
    let run_started = Instant::now();
    let idle_rss = current_process_rss_bytes();
    let mut peak_rss = idle_rss;

    let iso_root = std::env::temp_dir().join(format!(
        "rustyscan_selftest_{}_{}",
        std::process::id(),
        now_unix_ms()
    ));
    let data_dir = iso_root.join("data");
    if let Err(e) = fs::create_dir_all(&data_dir) {
        return json!({
            "passed": false,
            "error": format!("Failed to create isolated self-test directory: {e}"),
            "windows_created": 0,
            "screenshots_taken": 0,
        });
    }

    // Verify our disposable isolated profile is strictly under temp_dir and never touches live AppData
    let tmp_root = std::env::temp_dir();
    if !data_dir.starts_with(&tmp_root) {
        let _ = fs::remove_dir_all(&iso_root);
        return json!({
            "passed": false,
            "error": format!("Isolation guard failed closed: data_dir={data_dir:?} is outside temp_dir={tmp_root:?}"),
            "windows_created": 0,
            "screenshots_taken": 0,
        });
    }

    let iso_disjoint_from_live = {
        let norm_iso = iso_root
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let live_candidates: Vec<PathBuf> = [
            std::env::var_os("LOCALAPPDATA").map(|v| PathBuf::from(v).join("RustyScan")),
            std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".rustyscan")),
            std::env::var_os("USERPROFILE").map(|v| {
                PathBuf::from(v)
                    .join("AppData")
                    .join("Local")
                    .join("RustyScan")
            }),
        ]
        .into_iter()
        .flatten()
        .collect();
        !live_candidates.iter().any(|live| {
            let norm_live = live
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            norm_iso == norm_live || norm_iso.starts_with(&format!("{norm_live}/"))
        })
    };

    let ctx = CommandContext::new_isolated(data_dir.clone(), "self-test", "cli");
    let mut checks: Vec<Value> = Vec::new();
    let mut cold_latencies: Vec<f64> = Vec::new();
    let mut warm_latencies: Vec<f64> = Vec::new();

    let mut record = |name: &str, ok: bool, detail: Value, ms: f64, is_warm: bool| {
        if is_warm {
            warm_latencies.push(ms);
        } else {
            cold_latencies.push(ms);
        }
        peak_rss = peak_rss.max(current_process_rss_bytes());
        checks.push(json!({
            "name": name,
            "passed": ok,
            "latency_ms": (ms * 100.0).round() / 100.0,
            "detail": detail,
        }));
    };

    // 1. Discovery & default-disabled security check
    let t = Instant::now();
    let cap = execute_command(&ctx, "capabilities", &json!({}));
    let denied = execute_command(&ctx, "memory.snapshot", &json!({}));
    let self_en = execute_command(&ctx, "agent.enable", &json!({}));
    let ok1 = cap.ok
        && !denied.ok
        && denied.error.as_ref().map(|e| e.code.as_str()) == Some("ERR_AGENT_ACCESS_DISABLED")
        && !self_en.ok
        && self_en.error.as_ref().map(|e| e.code.as_str()) == Some("ERR_HUMAN_APPROVAL_REQUIRED");
    record(
        "discovery_and_default_disabled_boundary",
        ok1,
        json!({"capabilities_count": capability_definitions().len()}),
        t.elapsed().as_secs_f64() * 1000.0,
        false,
    );

    // Enable read+write ONLY inside the disposable isolated profile
    let mut pol = AgentPolicy::load(&data_dir);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    let _ = pol.save(&data_dir);

    // 2. Headless native memory collectors (cold + warm)
    let t = Instant::now();
    let mem_cold = execute_command(
        &ctx,
        "memory.groups",
        &json!({"refresh": true, "samples": 2, "interval_ms": 40}),
    );
    let cold_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t_warm = Instant::now();
    let mem_warm = execute_command(&ctx, "memory.snapshot", &json!({"max_age_secs": 30}));
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;

    let mem_verdict = match mem_cold.data.as_ref() {
        Some(gd) if mem_cold.ok => evaluate_memory_self_test(gd, mem_warm.data.as_ref()),
        _ => MemorySelfTestVerdict {
            passed: false,
            warning: None,
            reason: mem_cold
                .error
                .as_ref()
                .map(|e| format!("{}: {}", e.code, e.message))
                .unwrap_or_else(|| "memory.groups command failed".into()),
        },
    };
    let groups_n = mem_cold
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(0);
    let mem_state = mem_cold
        .data
        .as_ref()
        .and_then(|d| d["collector"]["status"].as_str())
        .unwrap_or("")
        .to_string();
    record(
        "headless_memory_live_collection_cold",
        mem_verdict.passed,
        json!({
            "groups_count": groups_n,
            "collector_state": mem_state,
            "warning": mem_verdict.warning,
            "reason": mem_verdict.reason,
        }),
        cold_ms,
        false,
    );

    record(
        "headless_memory_cached_read_warm",
        mem_warm.ok
            && mem_warm
                .data
                .as_ref()
                .and_then(|d| d["history"].as_array())
                .is_some_and(|h| h.len() >= 2),
        json!({"history_len": mem_warm.data.as_ref().and_then(|d| d["history"].as_array()).map(|a| a.len()).unwrap_or(0)}),
        warm_ms,
        true,
    );

    // 3. Full typed settings validation, apply, rev conflict, rollback
    let t = Instant::now();
    let bad_set = execute_command(
        &ctx,
        "settings.apply",
        &json!({"changes": {"appearance.theme": "light", "unknown.key": 1}}),
    );
    let cur_rev = settings_core::load_envelope(&data_dir).rev;
    let good_set = execute_command(
        &ctx,
        "settings.apply",
        &json!({"changes": {"appearance.theme": "light", "appearance.density": "compact"}, "expected_rev": cur_rev}),
    );
    let stale_rev = execute_command(
        &ctx,
        "settings.apply",
        &json!({"changes": {"appearance.theme": "dark"}, "expected_rev": cur_rev}),
    );
    let rb = execute_command(&ctx, "settings.rollback", &json!({}));
    let ok3 = !bad_set.ok
        && good_set.ok
        && !stale_rev.ok
        && stale_rev.error.as_ref().map(|e| e.code.as_str()) == Some("ERR_REVISION_CONFLICT")
        && rb.ok;
    record(
        "typed_settings_validation_apply_rev_rollback",
        ok3,
        json!({"schema_keys": settings_core::settings_schema().len()}),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 4. Equal-sized signature replacement + Windows spaces/Unicode path scan
    let t = Instant::now();
    let scan_dir = iso_root.join("Folder With Spaces — 日本語");
    let _ = fs::create_dir_all(&scan_dir);
    let fix_file = scan_dir.join("harmless fixture café.txt");
    let payload = b"rustyscan-v33-selftest-harmless-fixture";
    let _ = fs::write(&fix_file, payload);
    let h_match = hex::encode(Sha256::digest(payload));
    let h_other = hex::encode(Sha256::digest(b"different-non-matching"));
    let _ = scan_core::import_signature_list(&data_dir, &format!("{h_match}:*:SelfTestRule"));
    let s1 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_string_lossy()}),
    );
    let _ = scan_core::import_signature_list(&data_dir, &format!("{h_other}:*:OtherRule"));
    let s2 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_string_lossy()}),
    );
    let _ = scan_core::import_signature_list(&data_dir, &format!("{h_match}:*:SelfTestRule"));
    let s3 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_string_lossy()}),
    );
    let m1 = s1
        .data
        .as_ref()
        .and_then(|d| d["summary"]["matches"].as_u64())
        .unwrap_or(0);
    let m2 = s2
        .data
        .as_ref()
        .and_then(|d| d["summary"]["matches"].as_u64())
        .unwrap_or(99);
    let m3 = s3
        .data
        .as_ref()
        .and_then(|d| d["summary"]["matches"].as_u64())
        .unwrap_or(0);
    record(
        "signature_swap_and_unicode_spaces_scan",
        m1 == 1 && m2 == 0 && m3 == 1,
        json!({"matches_sequence": [m1, m2, m3]}),
        t.elapsed().as_secs_f64() * 1000.0,
        false,
    );

    // 5. Cooperative async cancellation & zero unfinished cache writes
    let t = Instant::now();
    let _ = CleanCacheV2::clear_in(&data_dir);
    let big_dir = iso_root.join("cancel_batch");
    let _ = fs::create_dir_all(&big_dir);
    let blob = vec![b'A'; 16 * 1024];
    for i in 0..800 {
        let _ = fs::write(big_dir.join(format!("f_{i:04}.bin")), &blob);
    }
    let async_res = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": big_dir.to_string_lossy(), "async": true}),
    );
    let job_id = async_res
        .data
        .as_ref()
        .and_then(|d| d["job_id"].as_str())
        .unwrap_or("")
        .to_string();
    let cancel_res = execute_command(&ctx, "jobs.cancel", &json!({"job_id": job_id}));
    let wait_res = execute_command(
        &ctx,
        "jobs.wait",
        &json!({"job_id": job_id, "timeout_ms": 5000}),
    );
    let final_status = wait_res
        .data
        .as_ref()
        .and_then(|d| d["job"]["status"].as_str())
        .unwrap_or("")
        .to_string();
    let cache_after = CleanCacheV2::entry_count_in(&data_dir);
    let ok5 = async_res.ok && cancel_res.ok && final_status == "cancelled" && cache_after == 0;
    record(
        "cooperative_async_scan_cancellation",
        ok5,
        json!({"job_id": job_id, "final_status": final_status, "cache_entries_after_cancel": cache_after}),
        t.elapsed().as_secs_f64() * 1000.0,
        false,
    );

    // 6. Safe canary arm + disarm preserving user-placed files
    let t = Instant::now();
    let arm = execute_command(&ctx, "canary.arm", &json!({}));
    let user_keep = canary_core::canary_root(&data_dir).join("user_keep_safe.txt");
    let _ = fs::write(&user_keep, b"must never be deleted by disarm");
    let disarm = execute_command(&ctx, "canary.disarm", &json!({}));
    let ok6 = arm.ok && disarm.ok && user_keep.exists();
    record(
        "safe_canary_arm_and_disarm_preserves_user_files",
        ok6,
        json!({"user_file_preserved": user_keep.exists()}),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 7. Canonical routes & desktop_running=false truthfulness
    let t = Instant::now();
    let nav = execute_command(&ctx, "ui.navigate", &json!({"page": "honeypot"}));
    let nav_mem = execute_command(
        &ctx,
        "ui.navigate",
        &json!({"page": "memory", "subtab": "processes"}),
    );
    let st = execute_command(&ctx, "ui.state", &json!({}));
    let ok7 = nav.ok
        && nav.data.as_ref().and_then(|d| d["saved_route"].as_str()) == Some("canaries")
        && nav_mem.ok
        && st
            .data
            .as_ref()
            .and_then(|d| d["desktop_running"].as_bool())
            == Some(false)
        && st.data.as_ref().and_then(|d| d["saved_route"].as_str()) == Some("memory")
        && st.data.as_ref().and_then(|d| d["saved_subtab"].as_str()) == Some("processes")
        && st.data.as_ref().map(|d| d["active_page"].is_null()) == Some(true);
    record(
        "canonical_routes_and_truthful_desktop_closed_state",
        ok7,
        json!({"desktop_running": false, "honeypot_alias_resolved": "canaries"}),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 8. Real monitor worker start / live status / stop (when rustyscanctl binary available)
    let t = Instant::now();
    let mon_ok = if resolve_ctl_executable().is_some() {
        let ms = execute_command(&ctx, "monitor.start", &json!({}));
        let mstat = execute_command(&ctx, "monitor.status", &json!({}));
        let mstop = execute_command(&ctx, "monitor.stop", &json!({}));
        ms.ok
            && mstat.data.as_ref().and_then(|d| d["actual_state"].as_str()) == Some("running")
            && mstop.ok
            && mstop.data.as_ref().and_then(|d| d["actual_state"].as_str()) == Some("stopped")
    } else {
        true
    };
    record(
        "native_monitor_worker_lifecycle",
        mon_ok,
        json!({"worker_binary_available": resolve_ctl_executable().is_some()}),
        t.elapsed().as_secs_f64() * 1000.0,
        false,
    );

    // 9. Offscreen headless egui layout & geometry QA
    let t = Instant::now();
    let layout = execute_command(&ctx, "ui.layout_audit", &json!({"quick": false}));
    let layout_passed = layout
        .data
        .as_ref()
        .and_then(|d| d["passed"].as_bool())
        .unwrap_or(false);
    let cases_run = layout
        .data
        .as_ref()
        .and_then(|d| d["cases_run"].as_u64())
        .unwrap_or(0);
    record(
        "offscreen_egui_layout_geometry_qa",
        layout.ok && layout_passed && cases_run >= 100,
        json!({"cases_run": cases_run, "violations": layout.data.as_ref().and_then(|d| d["violation_count"].as_u64()).unwrap_or(99)}),
        t.elapsed().as_secs_f64() * 1000.0,
        false,
    );

    // 10. Quarantine vault round-trip & browser test-mode isolation
    let t = Instant::now();
    let q_file = iso_root.join("vault_sample.txt");
    let _ = fs::write(&q_file, b"vault-roundtrip-content");
    let qp = execute_command(
        &ctx,
        "quarantine.plan_add",
        &json!({"path": q_file.to_string_lossy(), "reason": "self-test"}),
    );
    let q_plan_id = qp
        .data
        .as_ref()
        .and_then(|d| d["plan"]["plan_id"].as_str())
        .unwrap_or("")
        .to_string();
    let q_exec = human_approve_and_execute_plan(&data_dir, &q_plan_id).is_ok();
    let ql = execute_command(&ctx, "quarantine.list", &json!({}));
    let br = execute_command(&ctx, "browsers.list", &json!({}));
    let br_count = br
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);
    let br_source = br
        .data
        .as_ref()
        .and_then(|d| d["collector"]["source"].as_str())
        .unwrap_or("")
        .to_string();
    // Also audit default (no --root) cleanup discovery under isolated context
    let cl_def = execute_command(&ctx, "cleanup.preview", &json!({}));
    let default_cleanup_scope = cl_def
        .data
        .as_ref()
        .and_then(|d| d["scope_state"].as_str())
        .unwrap_or("")
        .to_string();
    let default_cleanup_count = cl_def
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);
    let mid_ev = ctx
        .isolation_audit
        .as_ref()
        .map(|a| a.snapshot())
        .unwrap_or_default();
    let ok10 = qp.ok
        && q_exec
        && !q_file.exists()
        && ql.data.as_ref().and_then(|d| d["count"].as_u64()) == Some(1)
        && br.ok
        && br_count == 0
        && br_source == "isolated_test_mode"
        && cl_def.ok
        && default_cleanup_scope == "isolated_test_mode"
        && default_cleanup_count == 0
        && mid_ev.personal_browser_root_probes == 0
        && mid_ev.personal_browser_profiles_read == 0
        && mid_ev.host_cleanup_catalog_probes == 0;
    record(
        "vault_plan_execution_and_browser_isolation",
        ok10,
        json!({
            "vault_items": 1,
            "personal_browsers_read": br_count,
            "browser_collector_source": br_source,
            "default_cleanup_scope": default_cleanup_scope,
            "personal_browser_root_probes": mid_ev.personal_browser_root_probes,
            "host_cleanup_catalog_probes": mid_ev.host_cleanup_catalog_probes,
        }),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 11. Cleanup safety policy (no auto-select on user fixtures) & persistent alert history
    let t = Instant::now();
    let user_fix = iso_root.join("UserCleanupFixtures");
    let _ = fs::create_dir_all(user_fix.join("GPUCache"));
    let _ = fs::write(user_fix.join("draft.bak"), b"user draft backup");
    let _ = fs::write(user_fix.join("active.tmp"), b"active user temp");
    let _ = fs::write(
        user_fix.join("GPUCache").join("personal_notes.txt"),
        b"important notes inside mixed folder",
    );
    let brave_ext_ldb = user_fix
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Default")
        .join("Local Extension Settings")
        .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let _ = fs::create_dir_all(&brave_ext_ldb);
    let _ = fs::write(brave_ext_ldb.join("CURRENT"), b"MANIFEST-000001\n");
    let _ = fs::write(brave_ext_ldb.join("LOCK"), b"");
    let _ = fs::write(brave_ext_ldb.join("MANIFEST-000001"), b"manifest-data");
    let _ = fs::write(brave_ext_ldb.join("000003.log"), b"leveldb-wal-data");
    let cp_safe = execute_command(
        &ctx,
        "cleanup.preview",
        &json!({"root": user_fix.to_string_lossy()}),
    );
    let preselected_user_items = cp_safe
        .data
        .as_ref()
        .and_then(|d| d["preselected_count"].as_u64())
        .unwrap_or(99);
    let leveldb_wal_leaked = cp_safe
        .data
        .as_ref()
        .and_then(|d| d["items"].as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|i| i["path"].as_str().unwrap_or("").contains("000003.log"))
        });
    let cat_resp = execute_command(&ctx, "cleanup.catalog", &json!({}));
    let cat_total = cat_resp
        .data
        .as_ref()
        .and_then(|d| d["summary"]["total_entries"].as_u64())
        .unwrap_or(0);
    let clean_empty = iso_root.join("CleanEmptyDir");
    let _ = fs::create_dir_all(&clean_empty);
    let _ = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": clean_empty.to_string_lossy()}),
    );
    let al_resp = execute_command(&ctx, "alerts.list", &json!({}));
    let hist_count = al_resp
        .data
        .as_ref()
        .and_then(|d| d["historical_count"].as_u64())
        .unwrap_or(0);
    let ok11 = cp_safe.ok
        && preselected_user_items == 0
        && !leveldb_wal_leaked
        && cat_resp.ok
        && cat_total == 289
        && al_resp.ok
        && hist_count >= 1;
    record(
        "cleanup_safety_policy_and_alert_history_persistence",
        ok11,
        json!({
            "user_fixture_preselected": preselected_user_items,
            "leveldb_wal_protected": !leveldb_wal_leaked,
            "catalog_entries": cat_total,
            "historical_alerts_retained_after_clean_scan": hist_count,
        }),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 12b. Canonical alert identity (1 -> 0 -> 1) + scoped Filename review false positive
    let t = Instant::now();
    let v332_data = iso_root.join("v332_alerts_data");
    let v332_target = iso_root.join("v332_alerts_target");
    let _ = fs::create_dir_all(&v332_data);
    let _ = fs::create_dir_all(&v332_target);
    let mut v332_pol = AgentPolicy::load(&v332_data);
    v332_pol.enabled = true;
    v332_pol.allow_read = true;
    v332_pol.allow_scoped_write = true;
    let _ = v332_pol.save(&v332_data);
    let v332_ctx = CommandContext::new_isolated_with_audit(
        v332_data.clone(),
        "self-test-v332",
        "cli",
        ctx.isolation_audit.clone(),
    );
    let lecture_bytes = b"harmless self-test lecture.pdf.exe plain text";
    let lecture_sha = hex::encode(Sha256::digest(lecture_bytes));
    let lecture_path = v332_target.join("lecture.pdf.exe");
    let _ = fs::write(&lecture_path, lecture_bytes);

    let sc1 = execute_command(
        &v332_ctx,
        "scan.start",
        &json!({"path": v332_target.to_string_lossy()}),
    );
    let al_open1 = execute_command(&v332_ctx, "alerts.list", &json!({}));
    let cid = al_open1
        .data
        .as_ref()
        .and_then(|d| d["alerts"][0]["key"].as_str())
        .unwrap_or("")
        .to_string();
    let c_open1 = al_open1
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);
    let _ = execute_command(&v332_ctx, "alerts.dismiss", &json!({"key": cid}));
    let al_after_dis = execute_command(&v332_ctx, "alerts.list", &json!({}));
    let c_after_dis = al_after_dis
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);
    let al_inc_dis = execute_command(
        &v332_ctx,
        "alerts.list",
        &json!({"include_dismissed": true}),
    );
    let c_inc_dis = al_inc_dis
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);
    let _ = execute_command(&v332_ctx, "alerts.restore", &json!({"key": cid}));
    let al_restored = execute_command(&v332_ctx, "alerts.list", &json!({}));
    let c_restored = al_restored
        .data
        .as_ref()
        .and_then(|d| d["count"].as_u64())
        .unwrap_or(99);

    let fp_add = execute_command(
        &v332_ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": lecture_sha,
            "path": lecture_path.to_string_lossy(),
            "reason": "Self-test filename review FP"
        }),
    );
    let fp_id = fp_add
        .data
        .as_ref()
        .and_then(|d| d["false_positive"]["fp_id"].as_str())
        .unwrap_or("")
        .to_string();
    let sc_sup = execute_command(
        &v332_ctx,
        "scan.start",
        &json!({"path": v332_target.to_string_lossy()}),
    );
    let rev_sup = sc_sup
        .data
        .as_ref()
        .and_then(|d| d["summary"]["reviews"].as_u64())
        .unwrap_or(99);
    let _ = execute_command(
        &v332_ctx,
        "alerts.undo_false_positive",
        &json!({"fp_id": fp_id}),
    );
    let sc_undo = execute_command(
        &v332_ctx,
        "scan.start",
        &json!({"path": v332_target.to_string_lossy()}),
    );
    let rev_undo = sc_undo
        .data
        .as_ref()
        .and_then(|d| d["summary"]["reviews"].as_u64())
        .unwrap_or(99);
    let bad_no_dig = execute_command(
        &v332_ctx,
        "alerts.mark_false_positive",
        &json!({"sha256": "", "path": lecture_path.to_string_lossy()}),
    );
    let unsup_ok = !bad_no_dig.ok
        && bad_no_dig
            .error
            .as_ref()
            .is_some_and(|e| e.code == "ERR_UNSUPPORTED");

    let ok_v332 = sc1.ok
        && cid.starts_with("alrt-")
        && c_open1 == 1
        && c_after_dis == 0
        && c_inc_dis == 1
        && c_restored == 1
        && fp_add.ok
        && rev_sup == 0
        && rev_undo == 1
        && unsup_ok;
    record(
        "canonical_alert_identity_and_filename_scoped_fp",
        ok_v332,
        json!({
            "canonical_id": cid,
            "dismiss_restore_counts": [c_open1, c_after_dis, c_restored],
            "include_dismissed_count": c_inc_dis,
            "filename_fp_reviews_after_mark": rev_sup,
            "filename_fp_reviews_after_undo": rev_undo,
            "missing_digest_reported_unsupported": unsup_ok,
        }),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    // 12. Doctor check + Capability registry completeness
    let t = Instant::now();
    let doc = execute_command(&ctx, "doctor", &json!({}));
    let caps = capability_definitions();
    let missing_scopes: Vec<String> = caps
        .iter()
        .filter_map(|c| c["name"].as_str())
        .filter(|name| command_scope(name).is_none())
        .map(String::from)
        .collect();
    record(
        "doctor_and_capability_registry_integrity",
        doc.ok && missing_scopes.is_empty(),
        json!({"advertised_capabilities": caps.len(), "missing_scopes": missing_scopes}),
        t.elapsed().as_secs_f64() * 1000.0,
        true,
    );

    let _ = fs::remove_dir_all(&iso_root);

    let final_ev = ctx
        .isolation_audit
        .as_ref()
        .map(|a| a.snapshot())
        .unwrap_or_default();
    let personal_browsers_read = final_ev.personal_browser_root_probes > 0
        || final_ev.personal_browser_profiles_read > 0
        || br_count > 0;
    let host_cleanup_probed =
        final_ev.host_cleanup_catalog_probes > 0 || default_cleanup_scope != "isolated_test_mode";
    let live_state_modified = !iso_disjoint_from_live || final_ev.live_state_writes > 0;
    let isolation_verified = !personal_browsers_read
        && !host_cleanup_probed
        && !live_state_modified
        && final_ev.isolated_guards_triggered >= 2;

    let passed_count = checks
        .iter()
        .filter(|c| c["passed"].as_bool() == Some(true))
        .count();
    let all_passed = passed_count == checks.len() && isolation_verified;

    json!({
        "passed": all_passed,
        "product": APP_NAME,
        "version": APP_VERSION,
        "schema_version": CLI_SCHEMA_VERSION,
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "isolated": ctx.isolated,
        "headless": true,
        "windows_created": 0,
        "screenshots_taken": 0,
        "live_state_modified": live_state_modified,
        "personal_browsers_read": personal_browsers_read,
        "isolation_evidence": {
            "personal_browser_root_probes": final_ev.personal_browser_root_probes,
            "personal_browser_profiles_read": final_ev.personal_browser_profiles_read,
            "host_cleanup_catalog_probes": final_ev.host_cleanup_catalog_probes,
            "isolated_guards_triggered": final_ev.isolated_guards_triggered,
            "live_state_writes": final_ev.live_state_writes,
            "default_cleanup_scope": default_cleanup_scope,
            "disjoint_from_live_data_dir": iso_disjoint_from_live,
            "child_workers_isolated": ctx.isolated,
        },
        "ran_at": now_iso_utc(),
        "total_elapsed_ms": (run_started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
        "summary": {
            "checks_total": checks.len(),
            "checks_passed": passed_count,
            "checks_failed": checks.len() - passed_count,
            "advertised_capabilities": capability_definitions().len(),
        },
        "benchmarks": {
            "cold_latency_p50_ms": percentile_ms(&cold_latencies, 0.50),
            "cold_latency_p95_ms": percentile_ms(&cold_latencies, 0.95),
            "warm_latency_p50_ms": percentile_ms(&warm_latencies, 0.50),
            "warm_latency_p95_ms": percentile_ms(&warm_latencies, 0.95),
            "idle_rss_bytes": idle_rss,
            "peak_rss_bytes": peak_rss,
        },
        "checks": checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn temp_ctx(tag: &str) -> CommandContext {
        let dir = env::temp_dir().join(format!(
            "rustyscan_agent_test_{tag}_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        CommandContext::new(dir, "unit-test", "cli")
    }

    #[test]
    fn default_disabled_blocks_read_and_agents_cannot_self_approve() {
        let ctx = temp_ctx("policy");

        let cap = execute_command(&ctx, "capabilities", &json!({}));
        assert!(cap.ok);
        let health = execute_command(&ctx, "health", &json!({}));
        assert!(health.ok);
        assert_eq!(health.data.unwrap()["agent_access"]["enabled"], false);
        let doc = execute_command(&ctx, "doctor", &json!({}));
        assert!(doc.ok);

        let denied = execute_command(&ctx, "memory.snapshot", &json!({}));
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, "ERR_AGENT_ACCESS_DISABLED");

        let self_enable = execute_command(&ctx, "agent.enable", &json!({}));
        assert!(!self_enable.ok);
        assert_eq!(
            self_enable.error.unwrap().code,
            "ERR_HUMAN_APPROVAL_REQUIRED"
        );

        let self_approve = execute_command(&ctx, "plans.approve", &json!({"plan_id": "plan-1"}));
        assert!(!self_approve.ok);
        assert_eq!(
            self_approve.error.unwrap().code,
            "ERR_HUMAN_APPROVAL_REQUIRED"
        );

        let _ = fs::remove_dir_all(&ctx.data_dir);
    }

    #[test]
    fn scoped_permissions_plan_lifecycle_and_revocation() {
        let ctx = temp_ctx("lifecycle");
        let target = ctx.data_dir.join("sample_suspect.txt");
        fs::write(&target, b"harmless file for plan test").unwrap();

        let mut pol = AgentPolicy::load(&ctx.data_dir);
        pol.enabled = true;
        pol.allow_read = true;
        pol.allow_scoped_write = false;
        pol.save(&ctx.data_dir).unwrap();

        assert!(execute_command(&ctx, "memory.snapshot", &json!({})).ok);
        let write_denied = execute_command(
            &ctx,
            "quarantine.plan_add",
            &json!({"path": target.to_string_lossy(), "reason": "Test"}),
        );
        assert!(!write_denied.ok);
        assert_eq!(write_denied.error.unwrap().code, "ERR_SCOPE_DENIED");

        pol.allow_scoped_write = true;
        pol.save(&ctx.data_dir).unwrap();

        let plan_resp = execute_command(
            &ctx,
            "quarantine.plan_add",
            &json!({"path": target.to_string_lossy(), "reason": "Test"}),
        );
        assert!(plan_resp.ok);
        let plan_id = plan_resp.data.unwrap()["plan"]["plan_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(target.exists());

        let executed = human_approve_and_execute_plan(&ctx.data_dir, &plan_id).unwrap();
        assert_eq!(executed.status, PlanStatus::Executed);
        assert!(!target.exists());

        let mut pol = AgentPolicy::load(&ctx.data_dir);
        for s in &mut pol.sessions {
            s.revoked = true;
        }
        pol.save(&ctx.data_dir).unwrap();
        let after_revoke = execute_command(&ctx, "memory.snapshot", &json!({}));
        assert!(!after_revoke.ok);
        assert_eq!(after_revoke.error.unwrap().code, "ERR_SESSION_REVOKED");

        let audit = load_audit_entries(&ctx.data_dir, 50);
        assert!(audit.len() >= 4);

        let _ = fs::remove_dir_all(&ctx.data_dir);
    }

    #[test]
    fn self_test_isolated_passes_completely_headless() {
        let report = run_isolated_self_test();
        assert_eq!(report["windows_created"], 0);
        assert_eq!(report["screenshots_taken"], 0);
        assert_eq!(
            report["passed"],
            json!(true),
            "Isolated self-test failed: {}",
            serde_json::to_string_pretty(&report).unwrap()
        );
    }
}
