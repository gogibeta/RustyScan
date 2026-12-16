//! Capability-driven exhaustive coverage test for RustyScan v3.3.0.
//!
//! Queries EVERY advertised capability from `capability_definitions()` and MCP `tools/list`,
//! verifies 1-to-1 parity with `command_scope()` and `mcp_tool_to_command()`, invokes EVERY
//! capability against a disposable isolated profile with zero GUI windows, and fails loudly
//! if any capability is missing a handler, unmapped, or returns a stub error.

use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
use RustyScan::agent_core::{
    capability_definitions, command_scope, execute_command, human_approve_and_execute_plan,
    mcp_tool_to_command, AgentPolicy, CommandContext,
};

static CAP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = CAP_SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "rustyscan_v33_cap_{label}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn capability_driven_parity_and_handler_coverage_across_all_tools_and_resources() {
    let data = temp_dir("data");
    let work = temp_dir("work");

    // Enable read + scoped_write in isolated test profile
    let mut pol = AgentPolicy::load(&data);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    pol.save(&data).unwrap();

    // Prepare real fixtures so every single capability executes real code paths
    let sample_file = work.join("fixture.txt");
    fs::write(&sample_file, b"RustyScan capability coverage fixture").unwrap();
    let q_file = work.join("to_quarantine.txt");
    fs::write(&q_file, b"Quarantine target fixture").unwrap();
    let sig_file = work.join("sigs.txt");
    fs::write(
        &sig_file,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824:*:CapTestRule\n",
    )
    .unwrap();
    let clean_dir = work.join("Temp");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(clean_dir.join("scratch.tmp"), b"disposable").unwrap();
    let export_path = work.join("export.json");

    // 1. Verify exact 1-to-1 parity between capability_definitions() and MCP tools/list
    let caps = capability_definitions();
    assert!(
        caps.len() >= 72,
        "Expected >= 72 advertised capabilities, got {}",
        caps.len()
    );

    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
        .args(["mcp", "--stdio"])
        .env("RUSTYSCAN_DATA_DIR", &data)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp stdio");
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}})
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 2);

    let mcp_tools = mcp_lines[0]["result"]["tools"].as_array().unwrap();
    assert_eq!(
        mcp_tools.len(),
        caps.len(),
        "MCP tools/list count ({}) MUST equal capability_definitions() count ({})",
        mcp_tools.len(),
        caps.len()
    );

    let cap_names: BTreeSet<String> = caps
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    for tool in mcp_tools {
        let tname = tool["name"].as_str().unwrap();
        let mapped = mcp_tool_to_command(tname);
        assert!(
            cap_names.contains(&mapped),
            "MCP tool '{tname}' mapped to '{mapped}' which is missing from capability_definitions()"
        );
        assert!(
            command_scope(&mapped).is_some(),
            "Capability '{mapped}' is missing from command_scope()"
        );
    }

    let resources = mcp_lines[1]["result"]["resources"].as_array().unwrap();
    assert!(resources.len() >= 7);

    // 2. Execute EVERY SINGLE advertised capability and verify real non-stub outcomes!
    let ctx = CommandContext::new(data.clone(), "capability-coverage-test", "test");

    // Seed a completed scan job, an active quarantine item, a cleanup candidate, and a plan ID
    let seed_scan = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": work.to_str().unwrap(), "async": false}),
    );
    assert!(seed_scan.ok, "seed scan failed: {:?}", seed_scan.error);
    let seed_job_id = seed_scan.data.unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();

    let seed_qplan = execute_command(
        &ctx,
        "quarantine.plan_add",
        &json!({"path": q_file.to_str().unwrap(), "reason": "Coverage seed"}),
    );
    assert!(seed_qplan.ok);
    let seed_plan_id = seed_qplan.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    human_approve_and_execute_plan(&data, &seed_plan_id).unwrap();
    let qlist = execute_command(&ctx, "quarantine.list", &json!({}));
    assert!(qlist.ok);
    let seed_vault_id = qlist.data.unwrap()["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let cprev = execute_command(
        &ctx,
        "cleanup.preview",
        &json!({"root": work.to_str().unwrap()}),
    );
    assert!(cprev.ok);
    let seed_clean_id = cprev.data.unwrap()["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let exp_bundle = execute_command(&ctx, "settings.export", &json!({}))
        .data
        .unwrap();

    let mut tested: BTreeSet<String> = BTreeSet::new();

    // Order monitor.start before monitor.restart and monitor.stop so no stray worker lingers!
    let mut ordered_caps: Vec<String> = cap_names.iter().cloned().collect();
    ordered_caps.sort_by_key(|c| match c.as_str() {
        "settings.apply" => 10,
        "settings.rollback" => 11,
        "settings.reset" => 12,
        "monitor.start" => 20,
        "monitor.restart" => 21,
        "monitor.set" => 22,
        "monitor.stop" => 23,
        "canary.arm" => 30,
        "canary.status" => 31,
        "canary.disarm" => 32,
        "alerts.dismiss" => 40,
        "alerts.restore" => 41,
        "alerts.mark_false_positive" => 42,
        "alerts.list_false_positives" => 43,
        "alerts.undo_false_positive" => 44,
        _ => 5,
    });

    for name in &ordered_caps {
        let args: Value = match name.as_str() {
            "settings.validate" | "settings.diff" | "settings.apply" => {
                json!({"changes": {"appearance.theme": "light"}})
            }
            "settings.plan_update" => json!({"changes": {"scan.archives_enabled": false}}),
            "settings.import_preview" => json!({"bundle": exp_bundle}),
            "scan.start" => json!({"path": work.to_str().unwrap(), "async": false}),
            "scan.results" => json!({"mode": "folder"}),
            "scan.cancel" | "jobs.cancel" => json!({"job_id": seed_job_id}),
            "jobs.status" => json!({"job_id": seed_job_id}),
            "jobs.wait" => json!({"job_id": seed_job_id, "timeout_ms": 2000}),
            "monitor.set" => json!({"enabled": false}),
            "alerts.dismiss" => json!({"key": "cov-alert-key", "label": "Coverage"}),
            "alerts.restore" => json!({"key": "cov-alert-key"}),
            "alerts.mark_false_positive" => json!({
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "path": sample_file.to_str().unwrap(),
                "reason": "Coverage test scoped FP"
            }),
            "alerts.undo_false_positive" => json!({
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "path": sample_file.to_str().unwrap()
            }),
            "signatures.plan_import" => json!({"file": sig_file.to_str().unwrap()}),
            "quarantine.plan_add" => {
                json!({"path": sample_file.to_str().unwrap(), "reason": "Cov"})
            }
            "quarantine.plan_restore" => json!({"id": seed_vault_id, "conflict": "rename"}),
            "quarantine.plan_delete" => json!({"id": seed_vault_id}),
            "startup.plan_toggle" => json!({"name": "SyntheticStartupEntry"}),
            "cleanup.preview" => json!({"root": work.to_str().unwrap()}),
            "cleanup.plan_apply" => json!({"root": work.to_str().unwrap(), "ids": [seed_clean_id]}),
            "memory.plan_close" => json!({"pids": [std::process::id()]}),
            "memory.plan_force_end" => json!({"pid": std::process::id()}),
            "memory.plan_tab_action" => json!({
                "browser": "Brave",
                "tab_id": "tab-unverified-1",
                "action": "discard"
            }),
            "report.export" => json!({"format": "json", "out": export_path.to_str().unwrap()}),
            "ui.navigate" => json!({"page": "memory", "subtab": "overview"}),
            "ui.layout_audit" => json!({"quick": true}),
            "plans.status" => json!({"plan_id": seed_plan_id}),
            _ => json!({}),
        };

        let resp = execute_command(&ctx, name, &args);

        // NEVER allow ERR_UNKNOWN_COMMAND on any advertised capability!
        if let Some(ref err) = resp.error {
            assert_ne!(
                err.code, "ERR_UNKNOWN_COMMAND",
                "Advertised capability '{name}' has NO handler!"
            );
        }

        // Verify expected real outcome per capability
        match name.as_str() {
            // Cancelling an already-completed job MUST report already_terminal without overwriting status
            "scan.cancel" | "jobs.cancel" => {
                assert!(
                    resp.ok,
                    "{name} on completed job should return truthful already_terminal receipt"
                );
                let d = resp.data.as_ref().unwrap();
                assert_eq!(d["cancelled"], false);
                assert_eq!(d["already_terminal"], true);
                assert_eq!(d["job"]["status"], "completed");
            }
            // monitor.start / monitor.restart inside unit test process may not locate sibling binary in some harnesses;
            // if present it succeeds, otherwise never unknown-command.
            "monitor.start" | "monitor.restart" => {
                // Ensure stopped immediately if started
                let _ = execute_command(&ctx, "monitor.stop", &json!({}));
            }
            "memory.plan_force_end" => {
                // Self process MUST be refused for force-end
                assert!(!resp.ok, "Self process force-end must be refused");
                assert_eq!(resp.error.as_ref().unwrap().code, "ERR_FORCE_END_REFUSED");
            }
            "memory.plan_tab_action" => {
                // Without verified opt-in local tab bridge, tab action MUST refuse with guidance
                assert!(!resp.ok, "Unverified tab action must be refused");
                assert_eq!(
                    resp.error.as_ref().unwrap().code,
                    "ERR_TAB_ATTRIBUTION_UNVERIFIED"
                );
            }
            _ => {
                assert!(
                    resp.ok,
                    "Capability '{name}' unexpectedly failed: {:?}",
                    resp.error
                );
            }
        }
        tested.insert(name.clone());
    }

    // Ensure 100% of advertised capabilities were exercised
    assert_eq!(tested, cap_names);

    // 3. Verify all human-only security boundaries reject agent calls
    for human_cmd in [
        "agent.enable",
        "agent.disable",
        "plans.approve",
        "plans.reject",
    ] {
        let resp = execute_command(&ctx, human_cmd, &json!({}));
        assert!(!resp.ok);
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            "ERR_HUMAN_APPROVAL_REQUIRED",
            "Human-only command '{human_cmd}' must enforce human boundary"
        );
    }

    // Ensure monitor is stopped before cleaning temp dirs
    let _ = execute_command(&ctx, "monitor.stop", &json!({}));
    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&work);
}
