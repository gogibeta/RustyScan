//! Repeatable end-to-end integration test suite and microbenchmarks for
//! `RustyScan` library + `rustyscanctl` CLI & MCP stdio server.
//!
//! All tests use isolated disposable temporary `RUSTYSCAN_DATA_DIR` folders and
//! `RUSTYSCAN_TEST_MODE=1` so live user AppData is never touched.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::Instant,
};
use RustyScan::{
    agent_core::{
        human_approve_and_execute_plan, human_reject_plan, load_audit_entries, load_plans,
        save_plans, AgentPolicy, PlanStatus,
    },
    cleanup_core,
    memory_core::{accounting::MemoryAccountingEngine, alerts::LowMemoryAlertEngine, model::*},
    scan_core::{self, RuleSnapshotSettings},
    version::APP_VERSION,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "rustyscan_v320_it_{prefix}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn ctl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rustyscanctl")
}

fn run_ctl(data_dir: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(ctl_bin())
        .args(args)
        .env("RUSTYSCAN_DATA_DIR", data_dir)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .output()
        .expect("spawn rustyscanctl");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from rustyscanctl {args:?}: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (code, parsed, stderr)
}

fn enable_agent(data_dir: &Path, allow_read: bool, allow_scoped_write: bool) {
    let mut pol = AgentPolicy::load(data_dir);
    pol.enabled = true;
    pol.allow_read = allow_read;
    pol.allow_scoped_write = allow_scoped_write;
    pol.save(data_dir).expect("save agent policy");
}

#[test]
fn test_mode_refuses_live_appdata_fallback_without_data_dir() {
    let out = Command::new(ctl_bin())
        .args(["health", "--json"])
        .env_remove("RUSTYSCAN_DATA_DIR")
        .env("RUSTYSCAN_TEST_MODE", "1")
        .output()
        .expect("spawn rustyscanctl");
    assert_ne!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid error json");
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "ERR_RUNTIME");
}

#[test]
fn smoke_discovery_and_disabled_by_default_security_boundaries() {
    let data = fresh_temp_dir("smoke_sec");

    // 1. Public discovery works even when Agent Access is disabled (default).
    let (c1, cap, _) = run_ctl(&data, &["capabilities", "--json"]);
    assert_eq!(c1, 0);
    assert_eq!(cap["ok"], true);
    assert_eq!(cap["app_version"], APP_VERSION);
    assert_eq!(cap["data"]["version"], APP_VERSION);
    assert!(cap["data"]["capabilities"].as_array().unwrap().len() >= 30);

    let (c2, health, _) = run_ctl(&data, &["health", "--json"]);
    assert_eq!(c2, 0);
    assert_eq!(health["ok"], true);
    assert_eq!(health["data"]["version"], APP_VERSION);
    assert_eq!(health["data"]["agent_access"]["enabled"], false);

    // 2. Read & write commands are refused while disabled by default.
    let (c3, mem, _) = run_ctl(&data, &["memory", "snapshot", "--json"]);
    assert_eq!(c3, 1);
    assert_eq!(mem["error"]["code"], "ERR_AGENT_ACCESS_DISABLED");

    // 3. Agent cannot enable its own access or self-approve plans.
    let (c4, en, _) = run_ctl(&data, &["agent", "enable", "--json"]);
    assert_eq!(c4, 1);
    assert_eq!(en["error"]["code"], "ERR_HUMAN_APPROVAL_REQUIRED");

    let (c5, ap, _) = run_ctl(&data, &["plans", "approve", "--json"]);
    assert_eq!(c5, 1);
    assert_eq!(ap["error"]["code"], "ERR_HUMAN_APPROVAL_REQUIRED");

    // 4. Enable read-only: read succeeds, scoped write is still denied.
    enable_agent(&data, true, false);
    let (c6, mem_ok, _) = run_ctl(&data, &["memory", "snapshot", "--json"]);
    assert_eq!(c6, 0);
    assert_eq!(mem_ok["ok"], true);
    assert!(
        mem_ok["data"]["breakdown"]["usable_physical_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );

    let scan_dir = fresh_temp_dir("smoke_scan_ro");
    fs::write(scan_dir.join("hello.txt"), b"benign fixture").unwrap();
    let (c7, denied_scan, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            scan_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(c7, 1);
    assert_eq!(denied_scan["error"]["code"], "ERR_SCOPE_DENIED");

    // 5. Enable scoped write: scan start + jobs status succeed.
    enable_agent(&data, true, true);
    let (c8, scan_res, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            scan_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(c8, 0);
    assert_eq!(scan_res["ok"], true);
    let job_id = scan_res["data"]["job_id"].as_str().unwrap();

    let (c9, job_st, _) = run_ctl(&data, &["jobs", "status", job_id, "--json"]);
    assert_eq!(c9, 0);
    assert_eq!(job_st["data"]["status"], "completed");

    // 6. Redacted audit log records denials and allows.
    let audit = load_audit_entries(&data, 50);
    assert!(audit
        .iter()
        .any(|a| a.decision == "denied" && a.command == "memory.snapshot"));
    assert!(audit
        .iter()
        .any(|a| a.decision == "allowed" && a.command == "scan.start"));

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&scan_dir);
}

#[test]
fn same_count_signature_swap_end_to_end_cli_and_human_approval() {
    let data = fresh_temp_dir("sig_swap_e2e");
    let target = fresh_temp_dir("sig_swap_target");
    enable_agent(&data, true, true);

    let fixture_bytes = b"RustyScan harmless regression fixture payload v3.2.0";
    fs::write(target.join("harmless.txt"), fixture_bytes).unwrap();
    let fixture_sha = hex::encode(Sha256::digest(fixture_bytes));
    let other_sha = hex::encode(Sha256::digest(b"completely different unrelated bytes"));

    let list_a = target.join("list_a.txt");
    let list_b = target.join("list_b.txt");
    fs::write(&list_a, format!("{fixture_sha}:*:Test.Fixture.MatchA\n")).unwrap();
    fs::write(&list_b, format!("{other_sha}:*:Test.Fixture.OtherB\n")).unwrap();

    // Helper: plan import via CLI, approve via human path
    let import_list = |file: &Path| {
        let (c, plan_resp, _) = run_ctl(
            &data,
            &[
                "signatures",
                "plan-import",
                "--file",
                file.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(c, 0);
        let plan_id = plan_resp["data"]["plan"]["plan_id"]
            .as_str()
            .unwrap()
            .to_string();
        let approved =
            human_approve_and_execute_plan(&data, &plan_id).expect("human approve import");
        assert_eq!(approved.status, PlanStatus::Executed);
    };

    // Step 1: Import List A (1 entry matching harmless.txt) -> scan finds 1 match.
    import_list(&list_a);
    let (_, r1, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            target.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(r1["data"]["summary"]["matches"].as_u64().unwrap(), 1);
    let digest_a = r1["data"]["summary"]["rule_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // Step 2: Import List B (ALSO 1 entry, non-matching) -> scan is clean and caches harmless.txt under digest B.
    import_list(&list_b);
    let (_, r2, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            target.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(r2["data"]["summary"]["matches"].as_u64().unwrap(), 0);
    let digest_b = r2["data"]["summary"]["rule_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        digest_a, digest_b,
        "Same-count swap MUST change content-based rule_digest"
    );

    // Step 2b: Re-scan under List B -> hits clean cache cleanly (0 matches, cache_hits >= 1).
    let (_, r2b, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            target.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(r2b["data"]["summary"]["matches"].as_u64().unwrap(), 0);
    assert!(r2b["data"]["summary"]["cache_hits"].as_u64().unwrap() >= 1);

    // Step 3: Restore List A (SAME 1-entry count!) WITHOUT manual cache reset -> MUST re-hash and detect match!
    import_list(&list_a);
    let (_, r3, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            target.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        r3["data"]["summary"]["rule_digest"].as_str().unwrap(),
        digest_a
    );
    assert_eq!(
        r3["data"]["summary"]["matches"].as_u64().unwrap(),
        1,
        "Restoring original 1-entry signature list MUST detect match without manual cache reset"
    );
    assert!(r3["data"]["summary"]["files_hashed"].as_u64().unwrap() >= 1);

    // Invalid import is rejected without disturbing active signatures or cache.
    let bad_list = target.join("bad.txt");
    fs::write(&bad_list, "not-a-valid-hash invalid\n").unwrap();
    let (cb, bad_resp, _) = run_ctl(
        &data,
        &[
            "signatures",
            "plan-import",
            "--file",
            bad_list.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(cb, 1);
    assert_eq!(bad_resp["error"]["code"], "ERR_INVALID_SIGNATURES");

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn quarantine_plan_approve_and_collision_safe_restore_via_cli() {
    let data = fresh_temp_dir("quar_cli");
    let work = fresh_temp_dir("quar_work");
    enable_agent(&data, true, true);

    let orig = work.join("sample.bin");
    fs::write(&orig, b"original-payload-bytes").unwrap();

    // Plan quarantine add -> human approve
    let (c1, p_add, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-add",
            "--path",
            orig.to_str().unwrap(),
            "--reason",
            "Integration test quarantine",
            "--json",
        ],
    );
    assert_eq!(c1, 0);
    let add_plan_id = p_add["data"]["plan"]["plan_id"].as_str().unwrap();
    let add_res = human_approve_and_execute_plan(&data, add_plan_id).expect("approve quarantine");
    assert_eq!(add_res.status, PlanStatus::Executed);
    assert!(!orig.exists());

    // List quarantine entries
    let (c2, qlist, _) = run_ctl(&data, &["quarantine", "list", "--json"]);
    assert_eq!(c2, 0);
    let entries = qlist["data"]["items"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let qid = entries[0]["id"].as_str().unwrap().to_string();

    // Create colliding file at original path
    fs::write(&orig, b"newer-file-must-not-be-clobbered").unwrap();

    // Plan restore with default Refuse policy -> approval fails cleanly without overwriting!
    let (c3, p_refuse, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-restore",
            "--id",
            &qid,
            "--conflict",
            "refuse",
            "--json",
        ],
    );
    assert_eq!(c3, 0);
    let refuse_id = p_refuse["data"]["plan"]["plan_id"].as_str().unwrap();
    let refuse_err = human_approve_and_execute_plan(&data, refuse_id);
    assert!(refuse_err.is_err(), "Refuse policy must fail on collision");
    assert_eq!(
        fs::read(&orig).unwrap(),
        b"newer-file-must-not-be-clobbered"
    );

    // Plan restore with Rename policy -> restores alongside original without clobbering!
    let (c4, p_rename, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-restore",
            "--id",
            &qid,
            "--conflict",
            "rename",
            "--json",
        ],
    );
    assert_eq!(c4, 0);
    let rename_id = p_rename["data"]["plan"]["plan_id"].as_str().unwrap();
    let rename_ok =
        human_approve_and_execute_plan(&data, rename_id).expect("approve rename restore");
    assert_eq!(rename_ok.status, PlanStatus::Executed);
    assert_eq!(
        fs::read(&orig).unwrap(),
        b"newer-file-must-not-be-clobbered"
    );

    let siblings: Vec<PathBuf> = fs::read_dir(&work)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p != &orig)
        .collect();
    assert_eq!(siblings.len(), 1);
    assert_eq!(fs::read(&siblings[0]).unwrap(), b"original-payload-bytes");

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn cleanup_preview_plan_apply_and_reversible_undo_on_disposable_fixtures() {
    let data = fresh_temp_dir("clean_data");
    let root = fresh_temp_dir("clean_root");
    enable_agent(&data, true, true);

    let temp_dir = root.join("Temp");
    fs::create_dir_all(&temp_dir).unwrap();
    let junk = temp_dir.join("build.tmp");
    fs::write(&junk, b"disposable-temp-data-12345").unwrap();

    // Preview via CLI
    let (c1, prev, _) = run_ctl(
        &data,
        &[
            "cleanup",
            "preview",
            "--root",
            root.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(c1, 0);
    let candidates = prev["data"]["items"].as_array().unwrap();
    assert!(!candidates.is_empty());
    let cid = candidates[0]["id"].as_str().unwrap().to_string();

    // Plan apply (recoverable) via CLI -> human approve
    let (c2, plan_r, _) = run_ctl(
        &data,
        &[
            "cleanup",
            "plan-apply",
            "--root",
            root.to_str().unwrap(),
            "--ids",
            &cid,
            "--json",
        ],
    );
    assert_eq!(c2, 0);
    let plan_id = plan_r["data"]["plan"]["plan_id"].as_str().unwrap();
    let done = human_approve_and_execute_plan(&data, plan_id).expect("approve cleanup");
    assert_eq!(done.status, PlanStatus::Executed);
    assert!(!junk.exists());

    // Verify reversible undo restores the exact file!
    let undo_json: Value =
        serde_json::from_slice(&fs::read(data.join("cleanup_undo.json")).unwrap()).unwrap();
    let undo_arr = undo_json.as_array().unwrap();
    assert_eq!(undo_arr.len(), 1);
    let undo_id = undo_arr[0]["undo_id"].as_str().unwrap();
    let restored = cleanup_core::undo_cleanup(&data, undo_id).expect("undo cleanup");
    assert_eq!(restored, 1);
    assert_eq!(fs::read(&junk).unwrap(), b"disposable-temp-data-12345");

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn plan_expiry_and_human_rejection_are_enforced() {
    let data = fresh_temp_dir("plan_exp");
    let work = fresh_temp_dir("plan_exp_w");
    enable_agent(&data, true, true);

    let f = work.join("test.txt");
    fs::write(&f, b"data").unwrap();

    // Create two plans: reject one, expire the other
    let (_, p1, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-add",
            "--path",
            f.to_str().unwrap(),
            "--json",
        ],
    );
    let id1 = p1["data"]["plan"]["plan_id"].as_str().unwrap().to_string();
    let rej = human_reject_plan(&data, &id1, "Denied by user in test").unwrap();
    assert_eq!(rej.status, PlanStatus::Rejected);
    assert!(human_approve_and_execute_plan(&data, &id1).is_err());

    let (_, p2, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-add",
            "--path",
            f.to_str().unwrap(),
            "--json",
        ],
    );
    let id2 = p2["data"]["plan"]["plan_id"].as_str().unwrap().to_string();
    let mut plans = load_plans(&data);
    for p in &mut plans {
        if p.plan_id == id2 {
            p.expires_at_unix = 1;
        }
    }
    save_plans(&data, &plans).unwrap();
    assert!(human_approve_and_execute_plan(&data, &id2).is_err());

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn mcp_stdio_roundtrip_malformed_json_and_reconnect() {
    let data = fresh_temp_dir("mcp_stdio");
    enable_agent(&data, true, true);

    let send_session = |lines: &[&str]| -> Vec<Value> {
        let mut child = Command::new(ctl_bin())
            .args(["mcp", "--stdio"])
            .env("RUSTYSCAN_DATA_DIR", &data)
            .env("RUSTYSCAN_TEST_MODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp stdio");
        {
            let stdin = child.stdin.as_mut().unwrap();
            for line in lines {
                writeln!(stdin, "{line}").unwrap();
            }
        }
        let output = child.wait_with_output().expect("wait mcp");
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid json-rpc response"))
            .collect()
    };

    let reqs = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test-client","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memory_snapshot","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"resources/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"rustyscan://health"}}"#,
        r#"this-is-not-valid-json"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"agent_enable","arguments":{}}}"#,
    ];
    let resps = send_session(&reqs);
    assert_eq!(resps.len(), 8);
    assert_eq!(resps[0]["result"]["serverInfo"]["version"], APP_VERSION);
    assert!(resps[1]["result"]["tools"].as_array().unwrap().len() >= 30);
    assert_eq!(resps[2]["result"]["isError"], false);
    assert_eq!(resps[3]["result"]["isError"], false);
    assert!(!resps[4]["result"]["resources"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(resps[5]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains(APP_VERSION));
    assert_eq!(resps[6]["error"]["code"], -32700); // JSON-RPC Parse error
    assert_eq!(resps[7]["result"]["isError"], true); // Agent self-enable refused

    // Reconnect (fresh stdio process) continues working against same state
    let resps2 = send_session(&[
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ui_navigate","arguments":{"page":"memory"}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ui_state","arguments":{}}}"#,
    ]);
    assert_eq!(resps2.len(), 2);
    assert_eq!(resps2[0]["result"]["isError"], false);
    assert_eq!(resps2[1]["result"]["isError"], false);

    let _ = fs::remove_dir_all(&data);
}

#[test]
fn concurrent_cli_scans_and_job_cancel_are_safe() {
    let data = fresh_temp_dir("concurrent");
    let target = fresh_temp_dir("concurrent_target");
    enable_agent(&data, true, true);

    for i in 0..20 {
        fs::write(target.join(format!("file_{i}.txt")), format!("payload-{i}")).unwrap();
    }

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let d = data.clone();
            let t = target.clone();
            thread::spawn(move || {
                let (code, resp, _) = run_ctl(
                    &d,
                    &["scan", "start", "--path", t.to_str().unwrap(), "--json"],
                );
                assert_eq!(code, 0);
                assert_eq!(resp["ok"], true);
                assert_eq!(resp["data"]["summary"]["files_seen"].as_u64().unwrap(), 20);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    // Cancel non-existent job returns structured error
    let (cc, cancel_r, _) = run_ctl(&data, &["jobs", "cancel", "job-nonexistent", "--json"]);
    assert_eq!(cc, 1);
    assert_eq!(cancel_r["error"]["code"], "ERR_NOT_FOUND");

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn synthetic_low_memory_pressure_alert_hysteresis_and_cooldown() {
    let mut engine = LowMemoryAlertEngine::new();
    let mut cfg = AlertConfig::default();
    cfg.enabled = true;
    cfg.available_mib_threshold = 2048;
    cfg.available_pct_threshold = 12.0;
    cfg.sustain_secs = 20;
    cfg.cooldown_secs = 300;
    cfg.recovery_margin_mib = 512;
    cfg.recovery_margin_pct = 5.0;
    cfg.require_corroboration = true;
    cfg.commit_pct_threshold = 80.0;

    let mut acct = MemoryAccountingEngine::new(300);
    let mut sample = |mono_ms: u64, avail_gib: u64, commit_gib: u64| {
        let raw = SystemMemoryRaw {
            timestamp_unix_ms: 1_765_000_000_000 + mono_ms,
            monotonic_ms: mono_ms,
            installed_physical_bytes: Some(16 * GIB),
            usable_physical_bytes: 16 * GIB,
            available_physical_bytes: avail_gib * GIB,
            commit_current_bytes: Some(commit_gib * GIB),
            commit_limit_bytes: Some(20 * GIB),
            commit_peak_bytes: Some(commit_gib * GIB),
            system_cache_bytes: Some(GIB),
            total_paged_pool_bytes: Some(512 * MIB),
            nonpaged_pool_bytes: Some(300 * MIB),
            perf: PerfCountersRaw {
                standby_bytes: Some(512 * MIB),
                free_and_zeroed_bytes: Some(512 * MIB),
                modified_bytes: Some(128 * MIB),
                resident_paged_pool_bytes: Some(320 * MIB),
                compressed_memory_bytes: Some(400 * MIB),
                pages_per_sec: Some(25.0),
                page_reads_per_sec: Some(10.0),
                page_writes_per_sec: Some(4.0),
                cumulative_page_reads: None,
                pdh_available: true,
                pdh_error: None,
            },
        };
        acct.ingest(&raw, &[])
    };

    // Low memory starts at t=0 -> not yet sustained
    assert!(engine.evaluate(&cfg, &sample(0, 1, 18), &[]).is_none());
    // Still low at t=10s -> not yet 20s
    assert!(engine.evaluate(&cfg, &sample(10_000, 1, 18), &[]).is_none());
    // Sustained at t=25s -> triggers alert and latches
    let evt = engine.evaluate(&cfg, &sample(25_000, 1, 18), &[]);
    assert!(
        evt.is_some(),
        "Sustained low memory must trigger notification"
    );
    assert!(engine.is_latched());
    // Remains latched (no spam) at t=40s
    assert!(engine.evaluate(&cfg, &sample(40_000, 1, 18), &[]).is_none());
    // Recovers cleanly above hysteresis margin at t=60s -> unlatches
    assert!(engine.evaluate(&cfg, &sample(60_000, 6, 10), &[]).is_none());
    assert!(!engine.is_latched());
}

#[test]
fn microbenchmarks_scan_cache_and_memory_accounting() {
    let data = fresh_temp_dir("bench_data");
    let target = fresh_temp_dir("bench_files");
    for i in 0..200 {
        let content = format!("RustyScan benchmark payload #{i} ").repeat(128);
        fs::write(target.join(format!("doc_{i:03}.txt")), content).unwrap();
    }

    // Cold scan benchmark
    let t0 = Instant::now();
    let cold = scan_core::scan_path_with_cache(
        &target,
        &data,
        RuleSnapshotSettings::default(),
        Arc::new(AtomicBool::new(false)),
        None,
    )
    .expect("cold scan");
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cold.files_seen, 200);
    assert_eq!(cold.files_hashed, 200);
    assert_eq!(cold.cache_hits, 0);

    // Warm cache scan benchmark
    let t1 = Instant::now();
    let warm = scan_core::scan_path_with_cache(
        &target,
        &data,
        RuleSnapshotSettings::default(),
        Arc::new(AtomicBool::new(false)),
        None,
    )
    .expect("warm scan");
    let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(warm.files_seen, 200);
    assert_eq!(warm.files_hashed, 0);
    assert_eq!(warm.cache_hits, 200);

    // Memory accounting benchmark (500 synthetic processes)
    let mut acct = MemoryAccountingEngine::new(300);
    let procs: Vec<RawProcessSample> = (0..500)
        .map(|i| RawProcessSample {
            pid: 1000 + i,
            parent_pid: if i == 0 { 4 } else { 1000 + (i / 10) },
            name: format!("app_{}.exe", i % 25),
            create_time_100ns: Some(133_000_000_000 + i as u64),
            private_working_set_bytes: Some(12 * MIB),
            private_ws_is_estimate: false,
            total_working_set_bytes: Some(18 * MIB),
            private_commit_bytes: Some(16 * MIB),
            cpu_time_100ns: Some(1_000_000 * i as u64),
            session_id: Some(1),
            has_visible_window: i % 25 == 0,
            window_title: None,
            is_elevated: Some(false),
            is_protected: false,
            is_service: false,
            access_denied: false,
            image_path: None,
            ..Default::default()
        })
        .collect();
    let raw = SystemMemoryRaw {
        timestamp_unix_ms: 1_765_000_000_000,
        monotonic_ms: 1_000,
        installed_physical_bytes: Some(32 * GIB),
        usable_physical_bytes: 32 * GIB,
        available_physical_bytes: 18 * GIB,
        commit_current_bytes: Some(16 * GIB),
        commit_limit_bytes: Some(40 * GIB),
        commit_peak_bytes: Some(18 * GIB),
        system_cache_bytes: Some(2 * GIB),
        total_paged_pool_bytes: Some(700 * MIB),
        nonpaged_pool_bytes: Some(450 * MIB),
        perf: PerfCountersRaw::default(),
    };
    let t2 = Instant::now();
    for _ in 0..50 {
        let b = acct.ingest(&raw, &procs);
        assert_eq!(b.accessible_process_count, 500);
    }
    let acct_per_sample_ms = t2.elapsed().as_secs_f64() * 1000.0 / 50.0;

    println!(
        "[BENCH] 200-file cold scan: {:.2} ms | warm cached scan: {:.2} ms | 500-proc accounting/sample: {:.3} ms",
        cold_ms, warm_ms, acct_per_sample_ms
    );

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
}

// ============================================================================
// RustyScan v3.3.0 Regression Tests (Failing on v3.2.0, Asserting Postconditions)
// ============================================================================

#[test]
fn v33_headless_memory_returns_real_groups_multisample_history_and_meta() {
    let data = fresh_temp_dir("v33_mem_headless");
    enable_agent(&data, true, false);

    // Desktop is CLOSED and no snapshot file exists yet on disk.
    assert!(!data.join("memory_snapshot.json").exists());
    assert!(!data.join("memory_snapshot_v2.json").exists());

    // 1. Multi-sample refresh returns real OS groups (>0), processes (>0), history (>=2), and CollectorMeta
    let (c1, grp, _) = run_ctl(
        &data,
        &[
            "memory",
            "groups",
            "--refresh",
            "--samples",
            "2",
            "--interval-ms",
            "60",
            "--json",
        ],
    );
    assert_eq!(c1, 0);
    assert_eq!(grp["ok"], true);
    let count = grp["data"]["count"].as_u64().unwrap_or(0);
    assert!(
        count > 0,
        "Headless memory.groups must return >0 live OS app groups without GUI; got {grp}"
    );
    assert_eq!(
        grp["data"]["groups"].as_array().unwrap().len() as u64,
        count
    );
    let status = grp["data"]["collector"]["status"].as_str().unwrap_or("");
    assert!(
        matches!(status, "fresh" | "partial"),
        "Expected fresh or partial meta.status, got {status}"
    );
    assert!(
        grp["data"]["collector"]["coverage"]["accessible"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 2. History has >= 2 samples from the multi-sample pass
    let (c2, hist, _) = run_ctl(&data, &["memory", "history", "--json"]);
    assert_eq!(c2, 0);
    assert!(hist["data"]["history"].as_array().unwrap().len() >= 2);

    // 3. Tree & snapshot & findings all return real structured data with meta
    let (c3, tree, _) = run_ctl(&data, &["memory", "tree", "--json"]);
    assert_eq!(c3, 0);
    assert!(tree["data"]["count"].as_u64().unwrap_or(0) > 0);
    assert!(tree["data"]["collector"]["sample_time"].as_str().is_some());

    let (c4, snap, _) = run_ctl(&data, &["memory", "snapshot", "--json"]);
    assert_eq!(c4, 0);
    assert!(
        snap["data"]["breakdown"]["usable_physical_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(snap["data"]["collector"]["source"].as_str().is_some());

    let _ = fs::remove_dir_all(&data);
}

#[test]
fn v33_async_scan_multiprocess_cancellation_and_no_partial_cache() {
    let data = fresh_temp_dir("v33_async_cancel");
    let target = fresh_temp_dir("v33_async_target");
    enable_agent(&data, true, true);

    // Build a sizable fixture tree (600 files x 32 KiB = ~19 MiB) so async scan runs mid-flight
    let chunk = vec![b'A'; 32 * 1024];
    for d in 0..10 {
        let sub = target.join(format!("dir_{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..60 {
            let mut buf = chunk.clone();
            buf[0] = d as u8;
            buf[1] = f as u8;
            fs::write(sub.join(format!("file_{f:03}.bin")), &buf).unwrap();
        }
    }

    // 1. Start async scan -> returns immediately with job_id
    let t0 = Instant::now();
    let (c_start, start_r, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            target.to_str().unwrap(),
            "--async",
            "--json",
        ],
    );
    assert_eq!(c_start, 0);
    assert_eq!(start_r["ok"], true);
    assert!(
        t0.elapsed().as_secs() < 5,
        "scan start --async must return immediately"
    );
    let job_id = start_r["data"]["job_id"].as_str().unwrap().to_string();

    // 2. Immediately cancel via separate CLI process
    let (c_can, can_r, _) = run_ctl(&data, &["jobs", "cancel", &job_id, "--json"]);
    assert_eq!(c_can, 0, "cancel response: {can_r}");
    assert_eq!(can_r["ok"], true);

    // 3. Wait for terminal state
    let (c_wait, wait_r, _) = run_ctl(
        &data,
        &["jobs", "wait", &job_id, "--timeout-ms", "15000", "--json"],
    );
    assert_eq!(c_wait, 0, "wait response: {wait_r}");
    let term_status = wait_r["data"]["job"]["status"].as_str().unwrap_or("");
    assert_eq!(
        term_status, "cancelled",
        "Cancelled async job must reach terminal status 'cancelled'; got {wait_r}"
    );

    // 4. Follow-up status check stays terminal cancelled (late worker never overwrites)
    thread::sleep(std::time::Duration::from_millis(250));
    let (c_st, st_r, _) = run_ctl(&data, &["jobs", "status", &job_id, "--json"]);
    assert_eq!(c_st, 0);
    assert_eq!(st_r["data"]["status"], "cancelled");

    // 5. Cancelled scan MUST NOT pollute clean cache
    let (c_cache, cache_r, _) = run_ctl(&data, &["cache", "status", "--json"]);
    assert_eq!(c_cache, 0);
    assert_eq!(
        cache_r["data"]["entries"].as_u64().unwrap_or(999),
        0,
        "Cancelled scan must cache zero clean entries"
    );

    // 6. Already-completed race: cancelling a completed job MUST fail cleanly without overwriting status
    let tiny = fresh_temp_dir("v33_tiny_done");
    fs::write(tiny.join("one.txt"), b"tiny").unwrap();
    let (c_sync, sync_r, _) = run_ctl(
        &data,
        &["scan", "start", "--path", tiny.to_str().unwrap(), "--json"],
    );
    assert_eq!(c_sync, 0);
    let done_id = sync_r["data"]["job_id"].as_str().unwrap().to_string();
    let (c_late, late_r, _) = run_ctl(&data, &["jobs", "cancel", &done_id, "--json"]);
    assert_eq!(c_late, 0);
    assert_eq!(late_r["ok"], true);
    assert_eq!(late_r["data"]["cancelled"], false);
    assert_eq!(late_r["data"]["already_terminal"], true);
    assert_eq!(late_r["data"]["job"]["status"], "completed");
    let (_, done_st, _) = run_ctl(&data, &["jobs", "status", &done_id, "--json"]);
    assert_eq!(done_st["data"]["status"], "completed");

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
    let _ = fs::remove_dir_all(&tiny);
}

#[test]
fn v33_mcp_stdio_single_connection_cancel_and_all_resources() {
    let data = fresh_temp_dir("v33_mcp_cancel");
    let target = fresh_temp_dir("v33_mcp_target");
    enable_agent(&data, true, true);

    let chunk = vec![b'Z'; 16 * 1024];
    for i in 0..200 {
        fs::write(target.join(format!("m_{i:03}.dat")), &chunk).unwrap();
    }

    let mut child = Command::new(ctl_bin())
        .args(["mcp", "--stdio"])
        .env("RUSTYSCAN_DATA_DIR", &data)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp stdio");

    let stdin = child.stdin.as_mut().unwrap();
    let start_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "scan_start",
            "arguments": {
                "path": target.to_str().unwrap(),
                "async": true
            }
        }
    });
    writeln!(stdin, "{start_req}").unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}})
    )
    .unwrap();
    stdin.flush().unwrap();

    // Read responses incrementally using BufReader while keeping connection open!
    use std::io::{BufRead, BufReader};
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let r1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(r1["result"]["isError"], false);
    let inner1: Value =
        serde_json::from_str(r1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let job_id = inner1["data"]["job_id"].as_str().unwrap().to_string();

    // Immediately send jobs_cancel + jobs_wait on the SAME open stdio connection!
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "jobs_cancel", "arguments": {"job_id": job_id}}
        })
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "jobs_wait", "arguments": {"job_id": job_id, "timeout_ms": 15000}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let r2: Value = serde_json::from_str(&line2).unwrap();
    let resources = r2["result"]["resources"].as_array().unwrap().clone();
    assert!(
        resources.len() >= 6,
        "Expected >= 6 MCP resources, got {}",
        resources.len()
    );

    let mut line3 = String::new();
    reader.read_line(&mut line3).unwrap();
    let r3: Value = serde_json::from_str(&line3).unwrap();
    assert_eq!(r3["result"]["isError"], false);

    let mut line4 = String::new();
    reader.read_line(&mut line4).unwrap();
    let r4: Value = serde_json::from_str(&line4).unwrap();
    assert_eq!(r4["result"]["isError"], false);
    let inner4: Value =
        serde_json::from_str(r4["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner4["data"]["job"]["status"], "cancelled");

    // Read EVERY advertised MCP resource on the same live connection
    for (idx, res) in resources.iter().enumerate() {
        let uri = res["uri"].as_str().unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "resources/read",
                "params": {"uri": uri}
            })
        )
        .unwrap();
    }
    stdin.flush().unwrap();
    drop(child.stdin.take());

    for res in &resources {
        let uri = res["uri"].as_str().unwrap();
        let mut l = String::new();
        reader.read_line(&mut l).unwrap();
        let rv: Value = serde_json::from_str(&l).unwrap();
        assert!(
            rv.get("error").is_none(),
            "Resource {uri} returned JSON-RPC error: {rv}"
        );
        let text = rv["result"]["contents"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("Resource {uri} did not return valid JSON: {e}"));
        assert!(parsed.is_object() || parsed.is_array());
    }

    let status = child.wait().unwrap();
    assert!(status.success());

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn v33_typed_settings_full_lifecycle_validation_rollback_and_policy_boundary() {
    let data = fresh_temp_dir("v33_settings");
    enable_agent(&data, true, true);

    // 1. Schema covers >= 50 typed keys across all sections
    let (cs, schema, _) = run_ctl(&data, &["settings", "schema", "--json"]);
    assert_eq!(cs, 0);
    let entries = schema["data"]["keys"].as_array().unwrap();
    assert!(
        entries.len() >= 50,
        "Expected >= 50 typed settings keys, got {}",
        entries.len()
    );

    // 2. Reject unknown key strictly (no silent success!)
    let (cu, unk, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--changes",
            r#"{"general.totally_unknown_key": true}"#,
            "--json",
        ],
    );
    assert_eq!(cu, 1);
    assert_eq!(unk["ok"], false);

    // 3. Reject out-of-range value AND atomic mixed valid+invalid patch (nothing written!)
    let (cm, mix, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--changes",
            r#"{"appearance.theme": "light", "scan.max_depth": 9999}"#,
            "--json",
        ],
    );
    assert_eq!(cm, 1);
    assert_eq!(mix["ok"], false);
    let (_, after_mix, _) = run_ctl(&data, &["settings", "get", "--json"]);
    assert_eq!(after_mix["data"]["settings"]["appearance"]["theme"], "dark");
    assert_eq!(after_mix["data"]["rev"], 1);

    // 4. Reject forbidden agent_policy mutation through settings API
    let (cp, pol_rej, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--changes",
            r#"{"agent_policy.enabled": false}"#,
            "--json",
        ],
    );
    assert_eq!(cp, 1);
    assert_eq!(pol_rej["ok"], false);

    // 5. Apply valid safe preference patch -> verify receipt & second-process readback
    let (ca, applied, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--expected-rev",
            "1",
            "--changes",
            r#"{"appearance.theme": "light", "memory.history_window_secs": 900}"#,
            "--json",
        ],
    );
    assert_eq!(ca, 0, "apply failed: {applied}");
    assert_eq!(applied["data"]["new_rev"], 2);
    assert_eq!(applied["data"]["old"]["appearance.theme"], "dark");
    assert_eq!(applied["data"]["requested"]["appearance.theme"], "light");
    assert_eq!(applied["data"]["persisted"]["appearance.theme"], "light");
    assert_eq!(applied["data"]["effective"]["appearance.theme"], "light");
    assert_eq!(applied["data"]["changed_keys"].as_array().unwrap().len(), 2);

    // Second-process readback confirms durable persistence
    let (_, readback, _) = run_ctl(&data, &["settings", "get", "--json"]);
    assert_eq!(readback["data"]["rev"], 2);
    assert_eq!(readback["data"]["settings"]["appearance"]["theme"], "light");
    assert_eq!(
        readback["data"]["settings"]["memory"]["history_window_secs"],
        900
    );

    // 6. Revision conflict detection
    let (cr, rev_err, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--expected-rev",
            "1",
            "--changes",
            r#"{"appearance.theme": "dark"}"#,
            "--json",
        ],
    );
    assert_eq!(cr, 1);
    assert_eq!(rev_err["error"]["code"], "ERR_REVISION_CONFLICT");

    // 7. Protection-impacting key requires human-approval plan
    let (cprot, prot_err, _) = run_ctl(
        &data,
        &[
            "settings",
            "apply",
            "--changes",
            r#"{"scan.archives_enabled": false}"#,
            "--json",
        ],
    );
    assert_eq!(cprot, 1);
    assert_eq!(prot_err["ok"], false);

    let (cpl, plan_r, _) = run_ctl(
        &data,
        &[
            "settings",
            "plan-update",
            "--changes",
            r#"{"scan.archives_enabled": false}"#,
            "--json",
        ],
    );
    assert_eq!(cpl, 0, "plan-update failed: {plan_r}");
    let plan_id = plan_r["data"]["plan"]["plan_id"].as_str().unwrap();
    let approved = human_approve_and_execute_plan(&data, plan_id).expect("approve settings plan");
    assert_eq!(approved.status, PlanStatus::Executed);
    let (_, after_plan, _) = run_ctl(&data, &["settings", "get", "--json"]);
    assert_eq!(
        after_plan["data"]["settings"]["scan"]["archives_enabled"],
        false
    );

    // 8. Export, import-preview, rollback, and reset
    let (cexp, exp, _) = run_ctl(&data, &["settings", "export", "--json"]);
    assert_eq!(cexp, 0);
    let bundle_str = serde_json::to_string(&exp["data"]).unwrap();
    let (cimp, imp, _) = run_ctl(
        &data,
        &[
            "settings",
            "import-preview",
            "--changes",
            &bundle_str,
            "--json",
        ],
    );
    assert_eq!(cimp, 0, "import-preview failed: {imp}");

    let (crb, rb, _) = run_ctl(&data, &["settings", "rollback", "--json"]);
    assert_eq!(crb, 0, "rollback failed: {rb}");
    assert_eq!(rb["data"]["settings"]["scan"]["archives_enabled"], true);

    let (crst, rst, _) = run_ctl(&data, &["settings", "reset", "--json"]);
    assert_eq!(crst, 0, "reset failed: {rst}");
    assert_eq!(rst["data"]["settings"]["appearance"]["theme"], "dark");

    let _ = fs::remove_dir_all(&data);
}

#[test]
fn v33_real_headless_monitor_worker_lifecycle_alert_and_dedup() {
    let data = fresh_temp_dir("v33_mon_data");
    let watched = fresh_temp_dir("v33_mon_watched");
    enable_agent(&data, true, true);

    // Configure watched folder via typed settings plan + human approve
    let patch = serde_json::json!({
        "monitor.watched_folders": [watched.to_str().unwrap()]
    })
    .to_string();
    let (cp, pr, _) = run_ctl(
        &data,
        &["settings", "plan-update", "--changes", &patch, "--json"],
    );
    assert_eq!(cp, 0);
    human_approve_and_execute_plan(&data, pr["data"]["plan"]["plan_id"].as_str().unwrap())
        .expect("approve watched folder");

    // Import matching signature
    let payload = b"rustyscan-v33-cli-monitor-worker-match-payload";
    let sha = hex::encode(Sha256::digest(payload));
    let sig_file = data.join("mon_sigs.txt");
    fs::write(&sig_file, format!("{sha}:*:CliMonitorMatchRule\n")).unwrap();
    let (cs, sr, _) = run_ctl(
        &data,
        &[
            "signatures",
            "plan-import",
            "--file",
            sig_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(cs, 0);
    human_approve_and_execute_plan(&data, sr["data"]["plan"]["plan_id"].as_str().unwrap())
        .expect("approve sig import");

    // Start real detached monitor worker via CLI (zero GUI!)
    let (c1, st1, _) = run_ctl(&data, &["monitor", "start", "--json"]);
    assert_eq!(c1, 0, "monitor start failed: {st1}");
    assert_eq!(st1["data"]["running"], true);
    assert_eq!(st1["data"]["actual_state"], "running");
    let pid1 = st1["data"]["pid"].as_u64().unwrap();
    assert!(pid1 > 0);

    // Duplicate start prevention returns the EXACT same PID!
    let (c2, st2, _) = run_ctl(&data, &["monitor", "start", "--json"]);
    assert_eq!(c2, 0);
    assert_eq!(st2["data"]["pid"].as_u64().unwrap(), pid1);

    // Drop matching file in watched folder -> real OS watcher detects it!
    fs::write(watched.join("incoming_sample.bin"), payload).unwrap();
    let mut saw_alert = false;
    for _ in 0..40 {
        let (_, alerts, _) = run_ctl(&data, &["alerts", "list", "--json"]);
        if alerts["data"]["alerts"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|a| a.to_string().contains("incoming_sample.bin"))
        }) {
            saw_alert = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(120));
    }

    // Always clean up worker process even before asserting
    let (c_stop, stop_r, _) = run_ctl(&data, &["monitor", "stop", "--json"]);
    assert_eq!(c_stop, 0, "monitor stop failed: {stop_r}");
    assert_eq!(stop_r["data"]["running"], false);
    assert_eq!(stop_r["data"]["actual_state"], "stopped");

    assert!(
        saw_alert,
        "Headless monitor worker must detect dropped matching file and record alert"
    );

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&watched);
}

#[test]
fn v33_safe_canary_disarm_preserves_extra_user_file_via_cli() {
    let data = fresh_temp_dir("v33_canary");
    enable_agent(&data, true, true);

    let (c1, armed, _) = run_ctl(&data, &["canary", "arm", "--json"]);
    assert_eq!(c1, 0, "canary arm failed: {armed}");
    assert_eq!(armed["data"]["enabled"], true);
    let decoys = armed["data"]["canaries"].as_array().unwrap();
    assert_eq!(decoys.len(), 5);

    // Place an unrelated user file inside Canaries/
    let user_file = data.join("Canaries").join("user_important_notes.txt");
    fs::write(&user_file, b"DO NOT DELETE USER DATA").unwrap();

    let (c2, disarmed, _) = run_ctl(&data, &["canary", "disarm", "--json"]);
    assert_eq!(c2, 0, "canary disarm failed: {disarmed}");
    assert_eq!(disarmed["data"]["enabled"], false);
    assert!(disarmed["data"]["removed_files"].as_u64().unwrap() >= 5);
    assert!(
        disarmed["data"]["preserved_unmanaged_files"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(fs::read(&user_file).unwrap(), b"DO NOT DELETE USER DATA");

    let _ = fs::remove_dir_all(&data);
}

#[test]
fn v33_canonical_routes_truthful_desktop_closed_and_tty_approval_guard() {
    let data = fresh_temp_dir("v33_routes_tty");
    enable_agent(&data, true, true);

    // Legacy alias `honeypot` -> canonical `canaries`
    let (c1, n1, _) = run_ctl(&data, &["ui", "navigate", "--page", "honeypot", "--json"]);
    assert_eq!(c1, 0, "nav honeypot: {n1}");
    assert_eq!(n1["data"]["saved_route"], "canaries");
    assert_eq!(n1["data"]["desktop_running"], false);
    assert!(n1["data"]["active_page"].is_null());

    // Legacy alias `quarantine` -> canonical `vault`
    let (c2, n2, _) = run_ctl(&data, &["ui", "navigate", "--page", "quarantine", "--json"]);
    assert_eq!(c2, 0);
    assert_eq!(n2["data"]["saved_route"], "vault");

    // Route + subtab round-trip (`memory` + `processes`) with desktop closed
    let (c3, n3, _) = run_ctl(
        &data,
        &[
            "ui",
            "navigate",
            "--page",
            "memory",
            "--subtab",
            "processes",
            "--json",
        ],
    );
    assert_eq!(c3, 0, "nav memory/processes: {n3}");
    assert_eq!(n3["data"]["saved_route"], "memory");
    assert_eq!(n3["data"]["saved_subtab"], "processes");
    assert_eq!(n3["data"]["desktop_running"], false);
    assert!(n3["data"]["active_page"].is_null());

    let (c4, st, _) = run_ctl(&data, &["ui", "state", "--json"]);
    assert_eq!(c4, 0);
    assert_eq!(st["data"]["saved_route"], "memory");
    assert_eq!(st["data"]["saved_subtab"], "processes");
    assert_eq!(st["data"]["desktop_running"], false);
    assert!(st["data"]["active_page"].is_null());

    // Non-interactive TTY guard on `plans approve-interactive <id>` MUST fail closed!
    let (cp, pr, _) = run_ctl(
        &data,
        &[
            "settings",
            "plan-update",
            "--changes",
            r#"{"scan.archives_enabled": false}"#,
            "--json",
        ],
    );
    assert_eq!(cp, 0);
    let pid = pr["data"]["plan"]["plan_id"].as_str().unwrap();

    let (ctty, tty_r, _) = run_ctl(&data, &["plans", "approve-interactive", pid, "--json"]);
    assert_eq!(ctty, 1);
    assert_eq!(tty_r["ok"], false);
    assert_eq!(tty_r["error"]["code"], "ERR_NON_INTERACTIVE_TERMINAL");

    // Verify plan is still pending (NOT approved)
    let (_, pst, _) = run_ctl(&data, &["plans", "status", pid, "--json"]);
    assert_eq!(pst["data"]["status"], "pending");

    let _ = fs::remove_dir_all(&data);
}

#[test]
fn v33_doctor_self_test_layout_audit_and_unicode_spaces_paths() {
    let data = fresh_temp_dir("v33_diag_uni");
    enable_agent(&data, true, true);

    // 1. Doctor diagnostic
    let (cd, doc, _) = run_ctl(&data, &["doctor", "--json"]);
    assert_eq!(cd, 0, "doctor failed: {doc}");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["overall_status"], "ok");
    assert!(!doc["data"]["modules"].as_object().unwrap().is_empty());

    // 2. Offscreen headless egui layout audit (0 windows, 0 screenshots, 0 violations)
    let (cl, lay, _) = run_ctl(&data, &["ui", "layout-audit", "--json"]);
    assert_eq!(cl, 0, "layout-audit failed: {lay}");
    assert_eq!(lay["data"]["passed"], true);
    assert_eq!(lay["data"]["windows_created"], 0);
    assert_eq!(lay["data"]["screenshots_taken"], 0);
    assert!(lay["data"]["cases_run"].as_u64().unwrap() >= 400);
    assert_eq!(lay["data"]["violations"].as_array().unwrap().len(), 0);

    // 3. One-command isolated headless self-test
    let (cs, st, _) = run_ctl(&data, &["self-test", "--isolated", "--all", "--json"]);
    assert_eq!(cs, 0, "self-test failed: {st}");
    assert_eq!(st["passed"], true);
    assert_eq!(st["windows_created"], 0);
    assert_eq!(st["screenshots_taken"], 0);
    assert!(st["checks"].as_array().unwrap().len() >= 10);

    // 4. Spaces + Unicode paths round-trip (scan + quarantine + restore)
    let uni_root = fresh_temp_dir("v33_unicode").join("Folder With Spaces — Тест 日本語");
    fs::create_dir_all(&uni_root).unwrap();
    let uni_file = uni_root.join("report résumé 2026.txt");
    let payload = b"rustyscan-unicode-path-fixture-v330";
    fs::write(&uni_file, payload).unwrap();

    let (cscan, scan_r, _) = run_ctl(
        &data,
        &[
            "scan",
            "start",
            "--path",
            uni_root.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(cscan, 0, "unicode scan failed: {scan_r}");
    assert_eq!(scan_r["data"]["summary"]["files_seen"], 1);

    let (cq, qp, _) = run_ctl(
        &data,
        &[
            "quarantine",
            "plan-add",
            "--path",
            uni_file.to_str().unwrap(),
            "--reason",
            "Unicode path test",
            "--json",
        ],
    );
    assert_eq!(cq, 0, "unicode quarantine plan failed: {qp}");
    human_approve_and_execute_plan(&data, qp["data"]["plan"]["plan_id"].as_str().unwrap())
        .expect("approve unicode quarantine");
    assert!(!uni_file.exists());

    let (_, ql, _) = run_ctl(&data, &["quarantine", "list", "--json"]);
    let qid = ql["data"]["items"][0]["id"].as_str().unwrap().to_string();
    let (cr, rp, _) = run_ctl(
        &data,
        &["quarantine", "plan-restore", "--id", &qid, "--json"],
    );
    assert_eq!(cr, 0);
    human_approve_and_execute_plan(&data, rp["data"]["plan"]["plan_id"].as_str().unwrap())
        .expect("approve unicode restore");
    assert_eq!(fs::read(&uni_file).unwrap(), payload);

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(uni_root.parent().unwrap());
}
