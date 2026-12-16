use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use RustyScan::{
    agent_core::{execute_command, human_approve_and_execute_plan, AgentPolicy, CommandContext},
    scan_core,
};

fn fresh_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustyscan_v332_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn enable_isolated_agent(data_dir: &Path) -> CommandContext {
    let mut pol = AgentPolicy::load(data_dir);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    pol.save(data_dir).unwrap();
    CommandContext::new(data_dir.to_path_buf(), "v332-regression", "cli")
}

fn plan_and_approve_settings(ctx: &CommandContext, data_dir: &Path, changes: Value) {
    let plan_resp = execute_command(ctx, "settings.plan_update", &json!({"changes": changes}));
    assert!(
        plan_resp.ok,
        "settings.plan_update failed: {:?}",
        plan_resp.error
    );
    let plan_id = plan_resp.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    human_approve_and_execute_plan(data_dir, &plan_id).expect("approve settings plan");
}

fn ctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rustyscanctl"))
}

fn run_ctl_json(data_dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(ctl_bin())
        .env("RUSTYSCAN_TEST_MODE", "1")
        .env("RUSTYSCAN_DATA_DIR", data_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run rustyscanctl");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "Invalid JSON from rustyscanctl {:?} (status={}): {e}\nstdout={stdout}\nstderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn run_mcp_call(data_dir: &Path, tool_name: &str, arguments: Value) -> Value {
    let mut child = Command::new(ctl_bin())
        .env("RUSTYSCAN_TEST_MODE", "1")
        .env("RUSTYSCAN_DATA_DIR", data_dir)
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve");

    {
        let stdin = child.stdin.as_mut().unwrap();
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });
        writeln!(stdin, "{}", init).unwrap();
        writeln!(stdin, "{}", call).unwrap();
    }

    let out = child.wait_with_output().expect("mcp wait");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .expect("expected mcp stdout response");
    let rpc: Value = serde_json::from_str(last_line).expect("valid rpc json");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .expect("tool call text content");
    serde_json::from_str(text).expect("valid tool envelope json")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn bug1_lecture_pdf_exe_dismiss_restore_no_historical_leak_and_restart() {
    let root = fresh_temp_dir("bug1_dismiss_restore");
    let data = root.join("data");
    let scan_dir = root.join("target");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&scan_dir).unwrap();

    let payload = b"harmless plain text lecture notes v332";
    let lecture = scan_dir.join("lecture.pdf.exe");
    fs::write(&lecture, payload).unwrap();

    let ctx = enable_isolated_agent(&data);

    // 1. Fresh isolated scan of lecture.pdf.exe -> 1 latest Filename review
    let scan_resp = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert!(scan_resp.ok, "scan failed: {:?}", scan_resp.error);
    let summary = scan_resp.data.unwrap()["summary"].clone();
    assert_eq!(summary["reviews"].as_u64(), Some(1));
    assert_eq!(summary["matches"].as_u64(), Some(0));

    let list1 = execute_command(&ctx, "alerts.list", &json!({}));
    assert!(list1.ok);
    let d1 = list1.data.unwrap();
    assert_eq!(
        d1["count"].as_u64(),
        Some(1),
        "initial visible count=1: {d1}"
    );
    assert_eq!(d1["latest_count"].as_u64(), Some(1));
    assert_eq!(d1["historical_count"].as_u64(), Some(0));
    let alert0 = &d1["alerts"][0];
    assert_eq!(alert0["scope"].as_str(), Some("latest"));
    assert_eq!(alert0["verdict_kind"].as_str(), Some("filename_review"));
    assert_eq!(alert0["dismissed"].as_bool(), Some(false));
    let canonical_id = alert0["key"].as_str().unwrap().to_string();
    assert!(
        canonical_id.starts_with("alrt-"),
        "expected canonical alrt- ID, got {canonical_id}"
    );
    assert_eq!(alert0["alert_id"].as_str(), Some(canonical_id.as_str()));
    assert_eq!(
        scan_core::dashboard_alert_badge_counts(&data),
        (1, 0),
        "Dashboard badge counts must match CLI/MCP open=1, dismissed=0"
    );

    // 2. Dismiss its ID and list immediately WITHOUT rescanning -> MUST be 0 visible (no historical leak!)
    let dis = execute_command(
        &ctx,
        "alerts.dismiss",
        &json!({"key": canonical_id, "label": "Reviewed lecture file"}),
    );
    assert!(dis.ok, "dismiss failed: {:?}", dis.error);

    let list2 = execute_command(&ctx, "alerts.list", &json!({}));
    assert!(list2.ok);
    let d2 = list2.data.unwrap();
    assert_eq!(
        d2["count"].as_u64(),
        Some(0),
        "Dismissed latest alert must NOT reappear as historical: {d2}"
    );
    assert_eq!(d2["latest_count"].as_u64(), Some(0));
    assert_eq!(d2["historical_count"].as_u64(), Some(0));

    // 3. include_dismissed=true MUST return EXACTLY ONE dismissed row with the SAME canonical ID
    let list2_all = execute_command(&ctx, "alerts.list", &json!({"include_dismissed": true}));
    assert!(list2_all.ok);
    let d2_all = list2_all.data.unwrap();
    assert_eq!(
        d2_all["count"].as_u64(),
        Some(1),
        "include_dismissed must return exactly 1 row (no duplicate history entry): {d2_all}"
    );
    assert_eq!(
        d2_all["alerts"][0]["key"].as_str(),
        Some(canonical_id.as_str())
    );
    assert_eq!(d2_all["alerts"][0]["dismissed"].as_bool(), Some(true));
    assert_eq!(
        scan_core::dashboard_alert_badge_counts(&data),
        (0, 1),
        "Dashboard badge counts must match CLI/MCP open=0, dismissed=1 after dismiss"
    );

    // 4. Restart / cross-process CLI + MCP consistency check (still 0 open, 1 dismissed)
    let cli_open = run_ctl_json(&data, &["alerts", "list", "--json"]);
    assert_eq!(cli_open["data"]["count"].as_u64(), Some(0));
    let cli_all = run_ctl_json(&data, &["alerts", "list", "--include-dismissed", "--json"]);
    assert_eq!(cli_all["data"]["count"].as_u64(), Some(1));
    assert_eq!(
        cli_all["data"]["alerts"][0]["key"].as_str(),
        Some(canonical_id.as_str())
    );
    let mcp_open = run_mcp_call(&data, "alerts.list", json!({}));
    assert_eq!(mcp_open["data"]["count"].as_u64(), Some(0));
    let mcp_all = run_mcp_call(&data, "alerts.list", json!({"include_dismissed": true}));
    assert_eq!(mcp_all["data"]["count"].as_u64(), Some(1));

    // 5. Restore -> brings back 1 visible latest alert (1 -> 0 -> 1)
    let rest = execute_command(&ctx, "alerts.restore", &json!({"key": canonical_id}));
    assert!(rest.ok);
    assert_eq!(rest.data.unwrap()["existed"].as_bool(), Some(true));

    let list3 = execute_command(&ctx, "alerts.list", &json!({}));
    assert!(list3.ok);
    let d3 = list3.data.unwrap();
    assert_eq!(d3["count"].as_u64(), Some(1));
    assert_eq!(d3["latest_count"].as_u64(), Some(1));
    assert_eq!(d3["historical_count"].as_u64(), Some(0));
    assert_eq!(d3["alerts"][0]["key"].as_str(), Some(canonical_id.as_str()));
    assert_eq!(d3["alerts"][0]["dismissed"].as_bool(), Some(false));
    assert_eq!(
        scan_core::dashboard_alert_badge_counts(&data),
        (1, 0),
        "Dashboard badge counts must match CLI/MCP open=1, dismissed=0 after restore"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bug1_history_transition_genuine_recurrence_and_legacy_id_reconciliation() {
    let root = fresh_temp_dir("bug1_history_recurrence");
    let data = root.join("data");
    let dir_a = root.join("dir_a");
    let dir_clean = root.join("dir_clean");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_clean).unwrap();

    fs::write(dir_a.join("lecture.pdf.exe"), b"harmless lecture text").unwrap();
    fs::write(dir_clean.join("notes.txt"), b"ordinary clean file").unwrap();

    let ctx = enable_isolated_agent(&data);

    // 1. Scan lecture.pdf.exe -> Occurrence 1 (latest)
    assert!(
        execute_command(
            &ctx,
            "scan.start",
            &json!({"path": dir_a.to_str().unwrap(), "async": false}),
        )
        .ok
    );
    let l1 = execute_command(&ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(l1["count"].as_u64(), Some(1));
    let id1 = l1["alerts"][0]["key"].as_str().unwrap().to_string();

    // 2. Unrelated clean scan -> id1 transitions cleanly from latest to historical with SAME canonical ID
    assert!(
        execute_command(
            &ctx,
            "scan.start",
            &json!({"path": dir_clean.to_str().unwrap(), "async": false}),
        )
        .ok
    );
    let l2 = execute_command(&ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(l2["count"].as_u64(), Some(1));
    assert_eq!(l2["latest_count"].as_u64(), Some(0));
    assert_eq!(l2["historical_count"].as_u64(), Some(1));
    assert_eq!(l2["alerts"][0]["key"].as_str(), Some(id1.as_str()));
    assert_eq!(l2["alerts"][0]["scope"].as_str(), Some("historical"));

    // 3. Dismiss historical id1 -> 0 visible, 1 dismissed
    assert!(execute_command(&ctx, "alerts.dismiss", &json!({"key": id1})).ok);
    let l3 = execute_command(&ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(l3["count"].as_u64(), Some(0));

    // 4. Genuine separate recurrence: rescan dir_a -> NEW canonical occurrence id2 (open latest!)
    assert!(
        execute_command(
            &ctx,
            "scan.start",
            &json!({"path": dir_a.to_str().unwrap(), "async": false}),
        )
        .ok
    );
    let l4_open = execute_command(&ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(
        l4_open["count"].as_u64(),
        Some(1),
        "Genuine recurrence must open a new alert: {l4_open}"
    );
    let id2 = l4_open["alerts"][0]["key"].as_str().unwrap().to_string();
    assert_ne!(
        id2, id1,
        "Genuine recurrence must get a distinct occurrence ID"
    );
    assert_eq!(l4_open["alerts"][0]["scope"].as_str(), Some("latest"));
    assert_eq!(l4_open["alerts"][0]["dismissed"].as_bool(), Some(false));

    let l4_all = execute_command(&ctx, "alerts.list", &json!({"include_dismissed": true}))
        .data
        .unwrap();
    assert_eq!(
        l4_all["count"].as_u64(),
        Some(2),
        "History must keep dismissed occurrence 1 AND open recurrence 2: {l4_all}"
    );

    // 5. Legacy v3.3.1 saved dismissal ID reconciliation (row-hash key in dismissed.json)
    let legacy_root = fresh_temp_dir("bug1_legacy_reconcile");
    let legacy_data = legacy_root.join("data");
    fs::create_dir_all(legacy_data.join("Reports")).unwrap();
    let row = json!([
        "Review",
        "Filename",
        "/tmp/legacy/lecture.pdf.exe",
        "Double extension or right-to-left override character in filename (review only; not a signature match)."
    ]);
    let legacy_row_key = sha256_hex(row.to_string().as_bytes());
    let rep = json!({
        "scan_id": "scan-legacy-1000",
        "mode": "folder",
        "when": "2026-01-01 00:00:00",
        "findings": [row]
    });
    fs::write(
        legacy_data.join("Reports").join("folder.json"),
        serde_json::to_string_pretty(&rep).unwrap(),
    )
    .unwrap();
    let hist = json!([{
        "alert_id": "alrt-legacy112233",
        "scan_id": "scan-legacy-1000",
        "timestamp": "2026-01-01 00:00:00",
        "source": "folder_scan",
        "severity": "Review",
        "verdict_kind": "filename_review",
        "category": "Filename",
        "target": "/tmp/legacy/lecture.pdf.exe",
        "reason": "Double extension or right-to-left override character in filename (review only; not a signature match).",
        "why_flagged": "Double extension or right-to-left override character in filename (review only; not a signature match).",
        "sha256": null,
        "rule_digest": "v4:legacy",
        "classifier_version": 2,
        "status": "open"
    }]);
    fs::write(
        legacy_data.join("alert_history.json"),
        serde_json::to_string_pretty(&hist).unwrap(),
    )
    .unwrap();
    fs::write(
        legacy_data.join("dismissed.json"),
        serde_json::to_string_pretty(&json!({ legacy_row_key.clone(): "Legacy v3.3.1 dismiss" }))
            .unwrap(),
    )
    .unwrap();

    let legacy_ctx = enable_isolated_agent(&legacy_data);
    let leg_open = execute_command(&legacy_ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(
        leg_open["count"].as_u64(),
        Some(0),
        "Legacy row-hash dismissal must reconcile and hide historical copy too: {leg_open}"
    );
    let leg_all = execute_command(
        &legacy_ctx,
        "alerts.list",
        &json!({"include_dismissed": true}),
    )
    .data
    .unwrap();
    assert_eq!(leg_all["count"].as_u64(), Some(1));
    assert_eq!(
        leg_all["alerts"][0]["key"].as_str(),
        Some("alrt-legacy112233")
    );
    assert_eq!(leg_all["alerts"][0]["dismissed"].as_bool(), Some(true));

    // Restoring by canonical ID brings it back
    let leg_rest = execute_command(
        &legacy_ctx,
        "alerts.restore",
        &json!({"key": "alrt-legacy112233"}),
    );
    assert!(leg_rest.ok);
    let leg_after = execute_command(&legacy_ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    assert_eq!(leg_after["count"].as_u64(), Some(1));

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&legacy_root);
}

#[test]
fn bug2_filename_review_scoped_false_positive_cache_on_off_and_restart() {
    let root = fresh_temp_dir("bug2_filename_fp");
    let data = root.join("data");
    let scan_dir = root.join("target");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&scan_dir).unwrap();

    let payload = b"harmless plain text inside lecture.pdf.exe";
    let sha = sha256_hex(payload);
    let lecture = scan_dir.join("lecture.pdf.exe");
    fs::write(&lecture, payload).unwrap();

    let ctx = enable_isolated_agent(&data);

    // 1. Initial scan produces 1 Filename review WITH verified content SHA-256
    let s1 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert!(s1.ok);
    let sum1 = s1.data.unwrap()["summary"].clone();
    assert_eq!(sum1["reviews"].as_u64(), Some(1));
    assert_eq!(
        sum1["findings"][0]["verdict_kind"].as_str(),
        Some("filename_review")
    );
    assert_eq!(
        sum1["findings"][0]["sha256"].as_str(),
        Some(sha.as_str()),
        "Readable Filename review finding MUST carry verified file SHA-256: {sum1}"
    );

    // 2. Dismiss then restore (reproducing exact CLI workflow)
    let al1 = execute_command(&ctx, "alerts.list", &json!({}))
        .data
        .unwrap();
    let aid = al1["alerts"][0]["key"].as_str().unwrap().to_string();
    assert!(execute_command(&ctx, "alerts.dismiss", &json!({"key": aid})).ok);
    assert!(execute_command(&ctx, "alerts.restore", &json!({"key": aid})).ok);

    // 3. Mark false positive with actual path + SHA-256 -> succeeds & scoped to filename_review
    let fp = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": sha,
            "path": lecture.to_str().unwrap(),
            "reason": "Reviewed plain-text fixture"
        }),
    );
    assert!(fp.ok, "mark_false_positive failed: {:?}", fp.error);
    let fp_rec = fp.data.unwrap()["false_positive"].clone();
    let fp_id = fp_rec["fp_id"].as_str().unwrap().to_string();
    assert_eq!(
        fp_rec["finding_scope"].as_str(),
        Some("filename_review"),
        "Scoped FP must bind to filename_review scope: {fp_rec}"
    );

    // 4. Rescan unchanged file with CLEAN CACHE ON -> MUST show 0 Filename reviews!
    let s2 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert!(s2.ok);
    let sum2 = s2.data.unwrap()["summary"].clone();
    assert_eq!(
        sum2["reviews"].as_u64(),
        Some(0),
        "Rescanning unchanged lecture.pdf.exe after scoped FP MUST suppress Filename review: {sum2}"
    );

    // 5. Cross-process restart check via rustyscanctl CLI -> still 0 reviews
    let cli_scan = run_ctl_json(
        &data,
        &[
            "scan",
            "start",
            "--path",
            scan_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(cli_scan["data"]["summary"]["reviews"].as_u64(), Some(0));

    // 6. Undo FP -> rescan with CLEAN CACHE ON immediately detects 1 Filename review again (1 -> 0 -> 1)
    let undo = execute_command(&ctx, "alerts.undo_false_positive", &json!({"fp_id": fp_id}));
    assert!(undo.ok);
    assert_eq!(undo.data.unwrap()["removed"].as_bool(), Some(true));
    let s3 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert_eq!(
        s3.data.unwrap()["summary"]["reviews"].as_u64(),
        Some(1),
        "Undoing scoped FP must restore Filename review even with clean cache ON"
    );

    // 7. Repeat 1 -> 0 -> 1 with CLEAN CACHE OFF
    plan_and_approve_settings(
        &ctx,
        &data,
        json!({"rules_cache.clean_cache_enabled": false}),
    );
    let fp2 = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": sha,
            "path": lecture.to_str().unwrap(),
            "finding_scope": "filename_review",
            "reason": "Cache-off test"
        }),
    );
    assert!(fp2.ok);
    let fp2_id = fp2.data.unwrap()["false_positive"]["fp_id"]
        .as_str()
        .unwrap()
        .to_string();
    let s_off_0 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert_eq!(
        s_off_0.data.unwrap()["summary"]["reviews"].as_u64(),
        Some(0)
    );
    assert!(
        execute_command(
            &ctx,
            "alerts.undo_false_positive",
            &json!({"fp_id": fp2_id})
        )
        .ok
    );
    let s_off_1 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": scan_dir.to_str().unwrap(), "async": false}),
    );
    assert_eq!(
        s_off_1.data.unwrap()["summary"]["reviews"].as_u64(),
        Some(1)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bug2_changed_content_other_path_unrelated_threat_no_digest_and_benign_sha256_preserved() {
    let root = fresh_temp_dir("bug2_isolation_matrix");
    let data = root.join("data");
    let dir_a = root.join("dir_a");
    let dir_b = root.join("dir_b");
    let dir_sig = root.join("dir_sig");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_sig).unwrap();

    let payload_v1 = b"lecture content version 1";
    let payload_v2 = b"lecture content version 2 modified";
    let sha_v1 = sha256_hex(payload_v1);
    let lecture_a = dir_a.join("lecture.pdf.exe");
    let lecture_b = dir_b.join("lecture.pdf.exe");
    fs::write(&lecture_a, payload_v1).unwrap();
    fs::write(&lecture_b, payload_v1).unwrap();

    let ctx = enable_isolated_agent(&data);

    // Seed scan and mark filename_review FP on dir_a/lecture.pdf.exe (v1)
    assert!(
        execute_command(
            &ctx,
            "scan.start",
            &json!({"path": dir_a.to_str().unwrap(), "async": false}),
        )
        .ok
    );
    let fp = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": sha_v1,
            "path": lecture_a.to_str().unwrap(),
            "reason": "Allow exact v1 filename review only"
        }),
    );
    assert!(fp.ok);

    // A. Same content at DIFFERENT path (dir_b/lecture.pdf.exe) MUST NOT be suppressed
    let sb = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_b.to_str().unwrap(), "async": false}),
    );
    assert_eq!(
        sb.data.unwrap()["summary"]["reviews"].as_u64(),
        Some(1),
        "Same content at another path must NOT be suppressed"
    );

    // B. CHANGED content at same path (dir_a/lecture.pdf.exe v2) MUST NOT be suppressed
    fs::write(&lecture_a, payload_v2).unwrap();
    let sa_mod = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_a.to_str().unwrap(), "async": false}),
    );
    assert_eq!(
        sa_mod.data.unwrap()["summary"]["reviews"].as_u64(),
        Some(1),
        "Changed content at same path must NOT be suppressed"
    );

    // C. UNRELATED finding on SAME file (confirmed signature_match while filename_review is suppressed)
    //    Review suppression MUST keep review strictly separate from confirmed threats!
    fs::write(&lecture_a, payload_v1).unwrap();
    scan_core::import_signature_list(&data, &format!("{sha_v1}:*:ConfirmedThreatRule")).unwrap();
    let sa_threat = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_a.to_str().unwrap(), "async": false}),
    );
    assert!(sa_threat.ok);
    let sum_t = sa_threat.data.unwrap()["summary"].clone();
    assert_eq!(
        sum_t["reviews"].as_u64(),
        Some(0),
        "Scoped filename_review FP should still suppress filename_review: {sum_t}"
    );
    assert_eq!(
        sum_t["matches"].as_u64(),
        Some(1),
        "Suppressing filename_review MUST NEVER suppress a confirmed signature_match on the same file: {sum_t}"
    );
    assert_eq!(
        sum_t["findings"][0]["verdict_kind"].as_str(),
        Some("signature_match")
    );

    // D. No digest / directory / unsupported scope -> explicitly report ERR_UNSUPPORTED (never false success)
    let no_digest = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({"sha256": "", "path": lecture_a.to_str().unwrap()}),
    );
    assert!(!no_digest.ok, "Empty digest must NOT return false success");
    assert_eq!(
        no_digest.error.as_ref().unwrap().code,
        "ERR_UNSUPPORTED",
        "Missing digest must explicitly report ERR_UNSUPPORTED: {:?}",
        no_digest.error
    );

    let dir_target = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({"sha256": sha_v1, "path": dir_a.to_str().unwrap()}),
    );
    assert!(
        !dir_target.ok,
        "Directory path must NOT return false success"
    );
    assert_eq!(dir_target.error.as_ref().unwrap().code, "ERR_UNSUPPORTED");

    let bad_scope = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": sha_v1,
            "path": lecture_a.to_str().unwrap(),
            "finding_scope": "task_review"
        }),
    );
    assert!(
        !bad_scope.ok,
        "Unsupported scope must NOT return false success"
    );
    assert_eq!(bad_scope.error.as_ref().unwrap().code, "ERR_UNSUPPORTED");

    // Seed a digest-less alert (e.g. unreadable/non-hashed finding) and verify referencing its alert_id returns ERR_UNSUPPORTED
    let digestless_root = fresh_temp_dir("bug2_digestless_alert");
    let digestless_data = digestless_root.join("data");
    fs::create_dir_all(digestless_data.join("Reports")).unwrap();
    let dl_rep = json!({
        "scan_id": "scan-dl-1",
        "mode": "folder",
        "when": "2026-01-01 00:00:00",
        "findings": [["Review", "Filename", "/tmp/unreadable/locked.pdf.exe", "Double extension"]],
        "structured_findings": [{
            "severity": "Review",
            "confidence": "Medium",
            "category": "Filename",
            "target": "/tmp/unreadable/locked.pdf.exe",
            "reason": "Double extension",
            "sha256": null,
            "rule_digest": "v4:test",
            "verdict_kind": "filename_review",
            "why_flagged": "Double extension",
            "alert_id": "alrt-nodigest0001"
        }]
    });
    fs::write(
        digestless_data.join("Reports").join("folder.json"),
        serde_json::to_string_pretty(&dl_rep).unwrap(),
    )
    .unwrap();
    let dl_ctx = enable_isolated_agent(&digestless_data);
    let dl_fp = execute_command(
        &dl_ctx,
        "alerts.mark_false_positive",
        &json!({"alert_id": "alrt-nodigest0001", "reason": "Try marking digest-less alert"}),
    );
    assert!(!dl_fp.ok, "Digest-less alert must NOT return false success");
    assert_eq!(
        dl_fp.error.as_ref().unwrap().code,
        "ERR_UNSUPPORTED",
        "Digest-less alert must report ERR_UNSUPPORTED: {:?}",
        dl_fp.error
    );
    let _ = fs::remove_dir_all(&digestless_root);

    // E. Preserve working imported benign SHA-256 test (1 -> 0 -> 1)
    let benign_payload = b"harmless imported benign sha256 test payload";
    let benign_sha = sha256_hex(benign_payload);
    let benign_file = dir_sig.join("benign.txt");
    fs::write(&benign_file, benign_payload).unwrap();
    scan_core::import_signature_list(&data, &format!("{benign_sha}:*:BenignImportedRule")).unwrap();

    let b1 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_sig.to_str().unwrap(), "async": false}),
    );
    assert_eq!(b1.data.unwrap()["summary"]["matches"].as_u64(), Some(1));

    let b_fp = execute_command(
        &ctx,
        "alerts.mark_false_positive",
        &json!({
            "sha256": benign_sha,
            "path": benign_file.to_str().unwrap(),
            "reason": "Known benign imported test"
        }),
    );
    assert!(
        b_fp.ok,
        "benign sha256 mark_false_positive failed: {:?}",
        b_fp.error
    );
    let b_fp_id = b_fp.data.unwrap()["false_positive"]["fp_id"]
        .as_str()
        .unwrap()
        .to_string();

    let b2 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_sig.to_str().unwrap(), "async": false}),
    );
    assert_eq!(b2.data.unwrap()["summary"]["matches"].as_u64(), Some(0));

    assert!(
        execute_command(
            &ctx,
            "alerts.undo_false_positive",
            &json!({"fp_id": b_fp_id})
        )
        .ok
    );
    let b3 = execute_command(
        &ctx,
        "scan.start",
        &json!({"path": dir_sig.to_str().unwrap(), "async": false}),
    );
    assert_eq!(b3.data.unwrap()["summary"]["matches"].as_u64(), Some(1));

    let _ = fs::remove_dir_all(&root);
}
