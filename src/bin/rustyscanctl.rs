//! `rustyscanctl` — Native Rust console CLI, headless worker, and MCP stdio
//! control binary for RustyScan v3.3.5.
//!
//! Uses standard console subsystem (clean JSON/JSON-RPC on stdout, diagnostics on stderr).
//! Runs every supported RustyScan feature completely headless with ZERO visible windows,
//! ZERO screenshots, and ZERO GUI automation.

use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process,
};
use RustyScan::{
    agent_core::{
        execute_command, human_approve_and_execute_plan, load_plans, run_isolated_self_test,
        run_scan_job_worker, serve_mcp_stdio, ApiResponse, CommandContext, PlanStatus,
    },
    data_root::resolve_data_dir,
    monitor_core::run_monitor_worker,
    version::{APP_NAME, APP_VERSION, CLI_NAME, CLI_SCHEMA_VERSION, MCP_PROTOCOL_VERSION},
};

fn usage() {
    eprintln!(
        "{CLI_NAME} {APP_VERSION} ({APP_NAME} Headless Local CLI, Worker & MCP Controller)\n\
Usage:\n\
  {CLI_NAME} version --json\n\
  {CLI_NAME} capabilities --json\n\
  {CLI_NAME} health --json\n\
  {CLI_NAME} doctor --json\n\
  {CLI_NAME} self-test --isolated --all --json\n\
  {CLI_NAME} settings schema|get|defaults|export --json\n\
  {CLI_NAME} settings validate|diff|apply|plan-update --changes '<json>' [--expected-rev <n>] --json\n\
  {CLI_NAME} settings reset [--expected-rev <n>] --json | settings rollback [--target-rev <n>] --json\n\
  {CLI_NAME} settings import-preview --file <path> --json\n\
  {CLI_NAME} scan start --path <dir> [--async] [--no-archives] [--no-heuristics] --json\n\
  {CLI_NAME} scan results [--mode quick|full|registry|folder] --json\n\
  {CLI_NAME} scan cancel <job_id> --json\n\
  {CLI_NAME} jobs list --json | jobs status <job_id> --json | jobs wait <job_id> [--timeout-ms <ms>] --json | jobs cancel <job_id> --json\n\
  {CLI_NAME} monitor status|start|stop|restart --json | monitor set --enabled <true|false> --json\n\
  {CLI_NAME} alerts list [--include-dismissed] --json | alerts dismiss <key> --json | alerts restore <key> --json\n\
  {CLI_NAME} signatures status --json | signatures plan-import --file <path> --json | signatures plan-clear --json\n\
  {CLI_NAME} cache status --json | cache reset --json\n\
  {CLI_NAME} quarantine list --json | quarantine plan-add --path <p> [--reason <r>] --json | quarantine plan-restore --id <id> [--conflict refuse|rename] --json | quarantine plan-delete --id <id> --json\n\
  {CLI_NAME} startup list --json | startup plan-toggle --name <n> --json\n\
  {CLI_NAME} network snapshot --json\n\
  {CLI_NAME} browsers list --json\n\
  {CLI_NAME} canary status --json | canary arm --json | canary disarm --json\n\
  {CLI_NAME} cleanup preview [--root <dir>] --json | cleanup plan-apply --ids <id1,id2> [--root <dir>] [--permanent] --json\n\
  {CLI_NAME} memory snapshot|groups|tree|history|findings|alerts [--refresh] [--max-age-secs <n>] [--samples <n>] [--interval-ms <ms>] --json\n\
  {CLI_NAME} memory plan-close --pids <p1,p2> --json\n\
  {CLI_NAME} activity list [--limit <n>] --json\n\
  {CLI_NAME} report export --format <json|csv> --out <path> --json\n\
  {CLI_NAME} ui state --json | ui navigate --page <name> [--subtab <tab>] --json | ui layout-audit [--quick] --json\n\
  {CLI_NAME} plans list --json | plans status <plan_id> --json | plans approve-interactive <plan_id>\n\
  {CLI_NAME} agent status --json | agent audit [--limit <n>] --json\n\
  {CLI_NAME} mcp --stdio\n"
    );
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn is_boolean_flag(a: &str) -> bool {
    matches!(
        a,
        "--json"
            | "--stdio"
            | "--permanent"
            | "--include-dismissed"
            | "--no-archives"
            | "--no-heuristics"
            | "--async"
            | "--refresh"
            | "--isolated"
            | "--all"
            | "--quick"
            | "--monitor"
    )
}

fn strip_global_flags(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let a = &raw_args[i];
        if a == "--data-dir" || a == "--client" {
            i += 2;
            continue;
        }
        if a.starts_with("--data-dir=") || a.starts_with("--client=") {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn positional_after(args: &[String], start_idx: usize) -> Option<String> {
    let mut i = start_idx;
    while i < args.len() {
        let a = &args[i];
        if is_boolean_flag(a) {
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            if !a.contains('=') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return Some(a.clone());
    }
    None
}

fn emit_json(resp: &ApiResponse) -> i32 {
    println!(
        "{}",
        serde_json::to_string_pretty(resp).unwrap_or_else(|_| "{\"ok\":false}".into())
    );
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    if resp.ok {
        0
    } else {
        1
    }
}

fn parse_changes_arg(raw_args: &[String]) -> Value {
    if let Some(file) = find_flag_value(raw_args, "--file") {
        if let Ok(text) = fs::read_to_string(&file) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                return v;
            }
        }
    }
    let changes_str = find_flag_value(raw_args, "--changes").unwrap_or_else(|| "{}".into());
    serde_json::from_str(&changes_str).unwrap_or(Value::Null)
}

fn memory_query_json(raw_args: &[String]) -> Value {
    let mut obj = serde_json::Map::new();
    if has_flag(raw_args, "--refresh") {
        obj.insert("refresh".into(), json!(true));
    }
    if let Some(v) = find_flag_value(raw_args, "--max-age-secs").and_then(|s| s.parse::<u64>().ok())
    {
        obj.insert("max_age_secs".into(), json!(v));
    }
    if let Some(v) = find_flag_value(raw_args, "--samples").and_then(|s| s.parse::<u64>().ok()) {
        obj.insert("samples".into(), json!(v));
    }
    if let Some(v) = find_flag_value(raw_args, "--interval-ms").and_then(|s| s.parse::<u64>().ok())
    {
        obj.insert("interval_ms".into(), json!(v));
    }
    Value::Object(obj)
}

/// Interactive human-only terminal approval (`rustyscanctl plans approve-interactive <plan_id>`).
/// Fails closed whenever stdin or stdout is not an interactive TTY so unattended scripts
/// or AI agents can NEVER self-approve plans.
fn run_interactive_plan_approval(data_dir: &PathBuf, plan_id: Option<String>) -> i32 {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_NON_INTERACTIVE_TERMINAL",
            "Interactive plan approval requires a real human TTY on both stdin and stdout. Non-interactive/agent execution is blocked.",
        );
        return emit_json(&resp);
    }

    let Some(plan_id) = plan_id else {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_INVALID_ARGS",
            "Missing required plan_id: `rustyscanctl plans approve-interactive <plan_id>`",
        );
        return emit_json(&resp);
    };

    let plans = load_plans(data_dir);
    let Some(plan) = plans.into_iter().find(|p| p.plan_id == plan_id) else {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_NOT_FOUND",
            format!("Plan '{plan_id}' not found"),
        );
        return emit_json(&resp);
    };
    if plan.status != PlanStatus::Pending {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_INVALID_STATE",
            format!(
                "Plan '{plan_id}' is not pending (status: {:?})",
                plan.status
            ),
        );
        return emit_json(&resp);
    }

    eprintln!("=== RustyScan Human Plan Approval ===");
    eprintln!("Plan ID:     {}", plan.plan_id);
    eprintln!("Action:      {}", plan.action);
    eprintln!("Summary:     {}", plan.summary);
    eprintln!("Targets:     {:?}", plan.targets);
    eprintln!("Fingerprint: {}", plan.state_fingerprint);
    eprint!(
        "Type exact phrase `APPROVE {}` to execute (anything else cancels): ",
        plan.plan_id
    );
    let _ = io::stderr().flush();

    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_CANCELLED",
            "Approval aborted (failed reading terminal input).",
        );
        return emit_json(&resp);
    }
    let expected = format!("APPROVE {}", plan.plan_id);
    if line.trim() != expected {
        let resp = ApiResponse::err(
            "plans.approve_interactive",
            "ERR_CANCELLED",
            "Confirmation phrase did not match; plan was NOT approved.",
        );
        return emit_json(&resp);
    }

    match human_approve_and_execute_plan(data_dir, &plan.plan_id) {
        Ok(executed) => emit_json(&ApiResponse::ok(
            "plans.approve_interactive",
            json!(executed),
        )),
        Err(e) => emit_json(&ApiResponse::err(
            "plans.approve_interactive",
            "ERR_EXECUTION_FAILED",
            e,
        )),
    }
}

fn run() -> io::Result<i32> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let args = strip_global_flags(&raw_args);
    if args.is_empty() || has_flag(&raw_args, "--help") || has_flag(&raw_args, "-h") {
        usage();
        return Ok(0);
    }
    if has_flag(&raw_args, "--version") || has_flag(&raw_args, "-V") {
        println!("{CLI_NAME} {APP_VERSION}");
        return Ok(0);
    }

    let group = args.first().map(String::as_str).unwrap_or("");
    let sub = args.get(1).map(String::as_str).unwrap_or("");

    if group == "version" {
        let resp = ApiResponse::ok(
            "version",
            json!({
                "product": APP_NAME,
                "cli": CLI_NAME,
                "version": APP_VERSION,
                "schema_version": CLI_SCHEMA_VERSION,
                "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            }),
        );
        return Ok(emit_json(&resp));
    }

    // One-command isolated headless acceptance self-test (no live data_dir needed!)
    if group == "self-test" {
        if !has_flag(&raw_args, "--isolated") {
            let resp = ApiResponse::err(
                "self-test",
                "ERR_ISOLATION_REQUIRED",
                "Refusing to run self-test without `--isolated` so live user state is never modified.",
            );
            return Ok(emit_json(&resp));
        }
        let report = run_isolated_self_test();
        let passed = report["passed"].as_bool().unwrap_or(false);
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{\"passed\":false}".into())
        );
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        return Ok(if passed { 0 } else { 1 });
    }

    let data_dir: PathBuf = match find_flag_value(&raw_args, "--data-dir") {
        Some(p) => PathBuf::from(p),
        None => resolve_data_dir()?,
    };
    let client_name =
        find_flag_value(&raw_args, "--client").unwrap_or_else(|| "rustyscanctl".into());

    // Background native headless workers (`rustyscanctl worker --monitor | --scan-job <id>`)
    if group == "worker" {
        if has_flag(&raw_args, "--monitor") {
            let _ = run_monitor_worker(&data_dir, None, None)?;
            return Ok(0);
        }
        if let Some(job_id) = find_flag_value(&raw_args, "--scan-job") {
            let _ = run_scan_job_worker(&data_dir, &job_id).map_err(io::Error::other)?;
            return Ok(0);
        }
        eprintln!("Usage: {CLI_NAME} worker --monitor | --scan-job <job_id>");
        return Ok(2);
    }

    // Interactive human-only terminal plan approval (fails closed non-interactively)
    if group == "plans" && sub == "approve-interactive" {
        let plan_id =
            find_flag_value(&raw_args, "--plan-id").or_else(|| positional_after(&args, 2));
        return Ok(run_interactive_plan_approval(&data_dir, plan_id));
    }

    // MCP stdio server mode
    if group == "mcp" {
        if !has_flag(&raw_args, "--stdio") {
            eprintln!("Only stdio transport is supported: `rustyscanctl mcp --stdio`");
            return Ok(2);
        }
        let ctx = CommandContext::new(data_dir, client_name, "mcp-stdio");
        serve_mcp_stdio(&ctx)?;
        return Ok(0);
    }

    let ctx = CommandContext::new(data_dir, client_name, "cli");

    let (cmd, payload): (String, Value) = match (group, sub) {
        ("capabilities", _) => ("capabilities".into(), json!({})),
        ("health", _) => ("health".into(), json!({})),
        ("doctor", _) => ("doctor".into(), json!({})),

        ("settings", "schema") => ("settings.schema".into(), json!({})),
        ("settings", "get") => ("settings.get".into(), json!({})),
        ("settings", "defaults") => ("settings.defaults".into(), json!({})),
        ("settings", "validate") => (
            "settings.validate".into(),
            json!({"changes": parse_changes_arg(&raw_args)}),
        ),
        ("settings", "diff") => (
            "settings.diff".into(),
            json!({"changes": parse_changes_arg(&raw_args)}),
        ),
        ("settings", "apply") => {
            let expected_rev =
                find_flag_value(&raw_args, "--expected-rev").and_then(|s| s.parse::<u64>().ok());
            (
                "settings.apply".into(),
                json!({"changes": parse_changes_arg(&raw_args), "expected_rev": expected_rev}),
            )
        }
        ("settings", "plan-update") => {
            let expected_rev =
                find_flag_value(&raw_args, "--expected-rev").and_then(|s| s.parse::<u64>().ok());
            (
                "settings.plan_update".into(),
                json!({"changes": parse_changes_arg(&raw_args), "expected_rev": expected_rev}),
            )
        }
        ("settings", "reset") => {
            let expected_rev =
                find_flag_value(&raw_args, "--expected-rev").and_then(|s| s.parse::<u64>().ok());
            (
                "settings.reset".into(),
                json!({"expected_rev": expected_rev}),
            )
        }
        ("settings", "export") => ("settings.export".into(), json!({})),
        ("settings", "import-preview") => (
            "settings.import_preview".into(),
            json!({"bundle": parse_changes_arg(&raw_args)}),
        ),
        ("settings", "rollback") => {
            let target_rev =
                find_flag_value(&raw_args, "--target-rev").and_then(|s| s.parse::<u64>().ok());
            (
                "settings.rollback".into(),
                json!({"target_rev": target_rev}),
            )
        }

        ("scan", "start") => {
            let path = find_flag_value(&raw_args, "--path").or_else(|| positional_after(&args, 2));
            let archives: Option<bool> = if has_flag(&raw_args, "--no-archives") {
                Some(false)
            } else if has_flag(&raw_args, "--archives") {
                Some(true)
            } else {
                None
            };
            let heuristics: Option<bool> = if has_flag(&raw_args, "--no-heuristics") {
                Some(false)
            } else if has_flag(&raw_args, "--heuristics") {
                Some(true)
            } else {
                None
            };
            let run_async = has_flag(&raw_args, "--async");
            (
                "scan.start".into(),
                json!({
                    "path": path,
                    "archives": archives,
                    "heuristics": heuristics,
                    "async": run_async
                }),
            )
        }
        ("scan", "results") => {
            let mode = find_flag_value(&raw_args, "--mode").unwrap_or_else(|| "folder".into());
            ("scan.results".into(), json!({"mode": mode}))
        }
        ("scan", "cancel") => {
            let job_id =
                find_flag_value(&raw_args, "--job-id").or_else(|| positional_after(&args, 2));
            ("scan.cancel".into(), json!({"job_id": job_id}))
        }

        ("jobs", "list") => ("jobs.list".into(), json!({})),
        ("jobs", "status") => {
            let job_id =
                find_flag_value(&raw_args, "--job-id").or_else(|| positional_after(&args, 2));
            ("jobs.status".into(), json!({"job_id": job_id}))
        }
        ("jobs", "wait") => {
            let job_id =
                find_flag_value(&raw_args, "--job-id").or_else(|| positional_after(&args, 2));
            let timeout_ms = find_flag_value(&raw_args, "--timeout-ms")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30_000);
            (
                "jobs.wait".into(),
                json!({"job_id": job_id, "timeout_ms": timeout_ms}),
            )
        }
        ("jobs", "cancel") => {
            let job_id =
                find_flag_value(&raw_args, "--job-id").or_else(|| positional_after(&args, 2));
            ("jobs.cancel".into(), json!({"job_id": job_id}))
        }

        ("monitor", "status") => ("monitor.status".into(), json!({})),
        ("monitor", "start") => ("monitor.start".into(), json!({})),
        ("monitor", "stop") => ("monitor.stop".into(), json!({})),
        ("monitor", "restart") => ("monitor.restart".into(), json!({})),
        ("monitor", "set") => {
            let enabled =
                find_flag_value(&raw_args, "--enabled").and_then(|s| s.parse::<bool>().ok());
            ("monitor.set".into(), json!({"enabled": enabled}))
        }

        ("alerts", "list") => (
            "alerts.list".into(),
            json!({"include_dismissed": has_flag(&raw_args, "--include-dismissed")}),
        ),
        ("alerts", "dismiss") => {
            let key = find_flag_value(&raw_args, "--key").or_else(|| positional_after(&args, 2));
            let label = find_flag_value(&raw_args, "--label");
            ("alerts.dismiss".into(), json!({"key": key, "label": label}))
        }
        ("alerts", "restore") => {
            let key = find_flag_value(&raw_args, "--key").or_else(|| positional_after(&args, 2));
            ("alerts.restore".into(), json!({"key": key}))
        }
        ("alerts", "mark-false-positive") => {
            let sha256 = find_flag_value(&raw_args, "--sha256");
            let path = find_flag_value(&raw_args, "--path");
            let finding_scope = find_flag_value(&raw_args, "--scope")
                .or_else(|| find_flag_value(&raw_args, "--finding-scope"));
            let alert_id = find_flag_value(&raw_args, "--alert-id")
                .or_else(|| find_flag_value(&raw_args, "--key"));
            let reason = find_flag_value(&raw_args, "--reason");
            (
                "alerts.mark_false_positive".into(),
                json!({
                    "sha256": sha256,
                    "path": path,
                    "finding_scope": finding_scope,
                    "alert_id": alert_id,
                    "reason": reason
                }),
            )
        }
        ("alerts", "undo-false-positive") => {
            let fp_id =
                find_flag_value(&raw_args, "--fp-id").or_else(|| positional_after(&args, 2));
            let sha256 = find_flag_value(&raw_args, "--sha256");
            let path = find_flag_value(&raw_args, "--path");
            let finding_scope = find_flag_value(&raw_args, "--scope")
                .or_else(|| find_flag_value(&raw_args, "--finding-scope"));
            (
                "alerts.undo_false_positive".into(),
                json!({
                    "fp_id": fp_id,
                    "sha256": sha256,
                    "path": path,
                    "finding_scope": finding_scope
                }),
            )
        }
        ("alerts", "list-false-positives") => ("alerts.list_false_positives".into(), json!({})),

        ("signatures", "status") => ("signatures.status".into(), json!({})),
        ("signatures", "plan-import") => {
            let file = find_flag_value(&raw_args, "--file").or_else(|| positional_after(&args, 2));
            ("signatures.plan_import".into(), json!({"file": file}))
        }
        ("signatures", "plan-clear") => ("signatures.plan_clear".into(), json!({})),

        ("cache", "status") => ("cache.status".into(), json!({})),
        ("cache", "reset") => ("cache.reset".into(), json!({})),

        ("quarantine", "list") => ("quarantine.list".into(), json!({})),
        ("quarantine", "plan-add") => {
            let path = find_flag_value(&raw_args, "--path").or_else(|| positional_after(&args, 2));
            let reason = find_flag_value(&raw_args, "--reason")
                .unwrap_or_else(|| "Requested via rustyscanctl".into());
            (
                "quarantine.plan_add".into(),
                json!({"path": path, "reason": reason}),
            )
        }
        ("quarantine", "plan-restore") => {
            let id = find_flag_value(&raw_args, "--id").or_else(|| positional_after(&args, 2));
            let conflict =
                find_flag_value(&raw_args, "--conflict").unwrap_or_else(|| "refuse".into());
            (
                "quarantine.plan_restore".into(),
                json!({"id": id, "conflict": conflict}),
            )
        }
        ("quarantine", "plan-delete") => {
            let id = find_flag_value(&raw_args, "--id").or_else(|| positional_after(&args, 2));
            ("quarantine.plan_delete".into(), json!({"id": id}))
        }

        ("startup", "list") => ("startup.list".into(), json!({})),
        ("startup", "plan-toggle") => {
            let name = find_flag_value(&raw_args, "--name").or_else(|| positional_after(&args, 2));
            ("startup.plan_toggle".into(), json!({"name": name}))
        }

        ("network", "snapshot") => ("network.snapshot".into(), json!({})),
        ("browsers", "list") => {
            let root = find_flag_value(&raw_args, "--root");
            let browser = find_flag_value(&raw_args, "--browser");
            (
                "browsers.list".into(),
                json!({"root": root, "browser": browser}),
            )
        }

        ("canary", "status") => ("canary.status".into(), json!({})),
        ("canary", "arm") => ("canary.arm".into(), json!({})),
        ("canary", "disarm") => ("canary.disarm".into(), json!({})),

        ("cleanup", "catalog") => ("cleanup.catalog".into(), json!({})),
        ("cleanup", "preview") => {
            let root = find_flag_value(&raw_args, "--root");
            let categories: Option<Vec<String>> =
                find_flag_value(&raw_args, "--categories").map(|s| {
                    s.split(',')
                        .filter(|x| !x.trim().is_empty())
                        .map(|x| x.trim().to_string())
                        .collect()
                });
            let exclusions: Option<Vec<String>> =
                find_flag_value(&raw_args, "--exclude").map(|s| {
                    s.split(',')
                        .filter(|x| !x.trim().is_empty())
                        .map(|x| x.trim().to_string())
                        .collect()
                });
            (
                "cleanup.preview".into(),
                json!({"root": root, "categories": categories, "exclusions": exclusions}),
            )
        }
        ("cleanup", "plan-apply") => {
            let root = find_flag_value(&raw_args, "--root");
            let ids: Vec<String> = find_flag_value(&raw_args, "--ids")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .collect();
            let categories: Option<Vec<String>> =
                find_flag_value(&raw_args, "--categories").map(|s| {
                    s.split(',')
                        .filter(|x| !x.trim().is_empty())
                        .map(|x| x.trim().to_string())
                        .collect()
                });
            let permanent: Option<bool> = if has_flag(&raw_args, "--permanent") {
                Some(true)
            } else if has_flag(&raw_args, "--recoverable") {
                Some(false)
            } else {
                None
            };
            (
                "cleanup.plan_apply".into(),
                json!({"root": root, "ids": ids, "categories": categories, "permanent": permanent}),
            )
        }

        ("memory", "snapshot") => ("memory.snapshot".into(), memory_query_json(&raw_args)),
        ("memory", "groups") => ("memory.groups".into(), memory_query_json(&raw_args)),
        ("memory", "tree") => ("memory.tree".into(), memory_query_json(&raw_args)),
        ("memory", "history") => ("memory.history".into(), memory_query_json(&raw_args)),
        ("memory", "findings") => ("memory.findings".into(), memory_query_json(&raw_args)),
        ("memory", "alerts") => ("memory.alerts".into(), json!({})),
        ("memory", "processes") => {
            let mut q = memory_query_json(&raw_args);
            if let Some(obj) = q.as_object_mut() {
                if let Some(s) = find_flag_value(&raw_args, "--search") {
                    obj.insert("search".into(), json!(s));
                }
                if let Some(s) = find_flag_value(&raw_args, "--sort") {
                    obj.insert("sort".into(), json!(s));
                }
                if let Some(v) = find_flag_value(&raw_args, "--verdict") {
                    obj.insert("verdict".into(), json!(v));
                }
                if has_flag(&raw_args, "--browser-only") {
                    obj.insert("browser_only".into(), json!(true));
                }
                if let Some(lim) =
                    find_flag_value(&raw_args, "--limit").and_then(|s| s.parse::<u64>().ok())
                {
                    obj.insert("limit".into(), json!(lim));
                }
            }
            ("memory.processes".into(), q)
        }
        ("memory", "spikes") => {
            let mut q = memory_query_json(&raw_args);
            if let Some(obj) = q.as_object_mut() {
                if let Some(sid) = find_flag_value(&raw_args, "--spike-id") {
                    obj.insert("spike_id".into(), json!(sid));
                }
            }
            ("memory.spikes".into(), q)
        }
        ("memory", "browsers") | ("memory", "browser-attribution") => {
            let mut q = memory_query_json(&raw_args);
            if let Some(obj) = q.as_object_mut() {
                if let Some(root) = find_flag_value(&raw_args, "--root") {
                    obj.insert("root".into(), json!(root));
                }
                if let Some(br) = find_flag_value(&raw_args, "--browser") {
                    obj.insert("browser".into(), json!(br));
                }
            }
            ("memory.browser_attribution".into(), q)
        }
        ("memory", "plan-close") => {
            let pids: Vec<u32> = find_flag_value(&raw_args, "--pids")
                .unwrap_or_default()
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect();
            ("memory.plan_close".into(), json!({"pids": pids}))
        }
        ("memory", "plan-force-end") => {
            let pid = find_flag_value(&raw_args, "--pid").and_then(|s| s.parse::<u64>().ok());
            let ct =
                find_flag_value(&raw_args, "--create-time").and_then(|s| s.parse::<u64>().ok());
            let reason = find_flag_value(&raw_args, "--reason");
            (
                "memory.plan_force_end".into(),
                json!({"pid": pid, "expected_create_time_100ns": ct, "reason": reason}),
            )
        }
        ("memory", "plan-tab-action") => {
            let tab_id = find_flag_value(&raw_args, "--tab-id");
            let action = find_flag_value(&raw_args, "--action");
            (
                "memory.plan_tab_action".into(),
                json!({"tab_id": tab_id, "action": action}),
            )
        }

        ("activity", "list") => {
            let limit = find_flag_value(&raw_args, "--limit")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(100);
            ("activity.list".into(), json!({"limit": limit}))
        }

        ("report", "export") => {
            let format = find_flag_value(&raw_args, "--format");
            let out = find_flag_value(&raw_args, "--out");
            (
                "report.export".into(),
                json!({"format": format, "out": out}),
            )
        }

        ("ui", "state") => ("ui.state".into(), json!({})),
        ("ui", "navigate") => {
            let page = find_flag_value(&raw_args, "--page").or_else(|| positional_after(&args, 2));
            let subtab = find_flag_value(&raw_args, "--subtab");
            (
                "ui.navigate".into(),
                json!({"page": page, "subtab": subtab}),
            )
        }
        ("ui", "layout-audit") => (
            "ui.layout_audit".into(),
            json!({"quick": has_flag(&raw_args, "--quick")}),
        ),

        ("plans", "list") => ("plans.list".into(), json!({})),
        ("plans", "status") => {
            let plan_id =
                find_flag_value(&raw_args, "--plan-id").or_else(|| positional_after(&args, 2));
            ("plans.status".into(), json!({"plan_id": plan_id}))
        }
        ("plans", "approve") => ("plans.approve".into(), json!({})),
        ("plans", "reject") => ("plans.reject".into(), json!({})),

        ("agent", "status") => ("agent.status".into(), json!({})),
        ("agent", "audit") => {
            let limit = find_flag_value(&raw_args, "--limit")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(50);
            ("agent.audit".into(), json!({"limit": limit}))
        }
        ("agent", "enable") => ("agent.enable".into(), json!({})),

        (g, "") => (g.to_string(), json!({})),
        (g, s) => (format!("{g}.{}", s.replace('-', "_")), json!({})),
    };

    let resp = execute_command(&ctx, &cmd, &payload);
    Ok(emit_json(&resp))
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(e) => {
            let resp = ApiResponse::err("rustyscanctl", "ERR_RUNTIME", e.to_string());
            let _ = emit_json(&resp);
            process::exit(2);
        }
    }
}
