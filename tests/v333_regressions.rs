//! Failing-first regression suite for RustyScan v3.3.3:
//! 1. Privacy blocker: `self-test --isolated` & internal collector isolation with evidence-derived reporting
//!    (zero accesses to sentinel personal browser roots / host cleanup catalog without preset env flags).
//! 2. Data loss risk: LevelDB / Extension Settings / IndexedDB / Sync / SQLite sidecar protection
//!    before generic `.log` classification across nested roots and across preview, plan, and execution
//!    (including stale pre-fix plans).
//! 3. Concurrency / timing fixes: monitor stop state machine (never returning `actual_state: "starting"`)
//!    and high-contention concurrent CLI scans sharing a single `data_dir`.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use RustyScan::agent_core::{
    human_approve_and_execute_plan, load_plans, run_isolated_self_test, save_plans, ActionPlan,
    AgentPolicy, PlanStatus,
};
use RustyScan::cleanup_core::{
    fingerprint_tree, preview_in_root_with_policy, CleanupCandidate, CleanupPolicyContext,
    CleanupSafetyTier,
};
use RustyScan::data_root::{now_iso_utc, now_unix_secs};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "rustyscan_v333_{label}_{}_{}_{}",
        std::process::id(),
        n,
        RustyScan::data_root::now_unix_ms()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn ctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rustyscanctl"))
}

fn enable_agent(data_dir: &Path) {
    let mut pol = AgentPolicy::load(data_dir);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    pol.save(data_dir).unwrap();
}

fn run_ctl(data_dir: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(ctl_bin())
        .env("RUSTYSCAN_DATA_DIR", data_dir)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .args(args)
        .output()
        .expect("run rustyscanctl");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|_| json!({"raw_stdout": stdout, "stderr": stderr}));
    (code, parsed, stderr)
}

fn run_mcp_calls(data_dir: &Path, lines: &[Value]) -> Vec<Value> {
    let mut child = Command::new(ctl_bin())
        .env("RUSTYSCAN_DATA_DIR", data_dir)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for l in lines {
            writeln!(stdin, "{}", serde_json::to_string(l).unwrap()).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid mcp json line"))
        .collect()
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read sentinel file");
    hex::encode(Sha256::digest(&bytes))
}

fn build_synthetic_three_brave_profiles(local_appdata: &Path) -> PathBuf {
    let user_data = local_appdata
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data");
    fs::create_dir_all(&user_data).unwrap();
    fs::write(
        user_data.join("Local State"),
        r#"{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"},"Profile 2":{"name":"GuestTest"}}}}"#,
    )
    .unwrap();
    for prof in ["Default", "Profile 1", "Profile 2"] {
        let pdir = user_data.join(prof);
        let ext_dir = pdir
            .join("Extensions")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("1.0.0_0");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(
            pdir.join("Preferences"),
            r#"{"profile":{"name":"Synthetic"},"extensions":{"settings":{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"state":1}}}}"#,
        )
        .unwrap();
        fs::write(
            ext_dir.join("manifest.json"),
            r#"{"name":"Synthetic Sentinel Extension","version":"1.0.0","manifest_version":3,"permissions":["storage"]}"#,
        )
        .unwrap();
    }
    user_data
}

/// Item 1 (CLI): `rustyscanctl self-test --isolated --all --json` WITHOUT preset
/// `RUSTYSCAN_TEST_MODE` or `RUSTYSCAN_DATA_DIR`, with `LOCALAPPDATA`/`USERPROFILE`/`HOME`
/// redirected to a disposable fixture containing 3 synthetic Brave profiles.
/// Proves zero personal browser / host cleanup accesses via real evidence (not hardcoded).
#[test]
fn v333_selftest_cli_without_env_enforces_isolation_and_derives_privacy_evidence() {
    let root = fresh_temp_dir("selftest_cli_iso");
    let fake_local = root.join("LocalAppData");
    let fake_roaming = root.join("RoamingAppData");
    let fake_profile = root.join("UserProfile");
    fs::create_dir_all(&fake_local).unwrap();
    fs::create_dir_all(&fake_roaming).unwrap();
    fs::create_dir_all(&fake_profile).unwrap();

    let brave_user_data = build_synthetic_three_brave_profiles(&fake_local);
    // Also place a disposable cache under fake LOCALAPPDATA to verify host cleanup catalog is NOT probed
    let fake_host_cache = brave_user_data
        .join("Default")
        .join("Cache")
        .join("Cache_Data");
    fs::create_dir_all(&fake_host_cache).unwrap();
    fs::write(fake_host_cache.join("data_0"), b"synthetic host cache").unwrap();

    let out = Command::new(ctl_bin())
        .env_remove("RUSTYSCAN_TEST_MODE")
        .env_remove("RUSTYSCAN_DATA_DIR")
        .env("LOCALAPPDATA", &fake_local)
        .env("APPDATA", &fake_roaming)
        .env("USERPROFILE", &fake_profile)
        .env("HOME", &fake_profile)
        .args(["self-test", "--isolated", "--all", "--json"])
        .output()
        .expect("run self-test --isolated");

    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let report: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): stdout={stdout}\nstderr={stderr}"));

    assert_eq!(code, 0, "self-test exited {code}: {report}");
    assert_eq!(report["passed"], true, "self-test failed: {report}");
    assert_eq!(report["isolated"], true);
    assert_eq!(report["personal_browsers_read"], false);
    assert_eq!(report["live_state_modified"], false);

    // Must expose evidence-derived isolation counters (never hardcoded booleans)
    let ev = report
        .get("isolation_evidence")
        .unwrap_or_else(|| panic!("missing isolation_evidence in report: {report}"));
    assert_eq!(
        ev["personal_browser_root_probes"].as_u64(),
        Some(0),
        "must record 0 personal browser root probes: {ev}"
    );
    assert_eq!(
        ev["personal_browser_profiles_read"].as_u64(),
        Some(0),
        "must record 0 personal browser profiles read: {ev}"
    );
    assert_eq!(
        ev["host_cleanup_catalog_probes"].as_u64(),
        Some(0),
        "must record 0 host cleanup catalog probes: {ev}"
    );
    assert!(
        ev["isolated_guards_triggered"].as_u64().unwrap_or(0) >= 2,
        "isolated guards must have actively short-circuited browser + cleanup discovery: {ev}"
    );

    // Check 10 detail must reflect 0 personal browsers AND isolated default cleanup scope
    let chk10 = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "vault_plan_execution_and_browser_isolation")
        .expect("vault_plan_execution_and_browser_isolation check");
    assert_eq!(chk10["passed"], true, "check 10 failed: {chk10}");
    assert_eq!(chk10["detail"]["personal_browsers_read"], 0);
    assert_eq!(
        chk10["detail"]["default_cleanup_scope"],
        "isolated_test_mode"
    );

    // Ensure no RustyScan directory was created under redirected fake LOCALAPPDATA / HOME
    assert!(
        !fake_local.join("RustyScan").exists(),
        "self-test must not write into redirected LOCALAPPDATA\\RustyScan"
    );
    assert!(
        !fake_profile.join(".rustyscan").exists(),
        "self-test must not write into redirected HOME/.rustyscan"
    );

    let _ = fs::remove_dir_all(&root);
}

/// Item 1 (Direct Library): `run_isolated_self_test()` enforces isolation internally
/// without requiring or mutating process-wide `RUSTYSCAN_TEST_MODE`.
#[test]
fn v333_selftest_library_direct_call_enforces_isolation_without_global_env_mutation() {
    let before_tm = std::env::var_os("RUSTYSCAN_TEST_MODE");
    let before_dd = std::env::var_os("RUSTYSCAN_DATA_DIR");

    let report = run_isolated_self_test();

    // Must not mutate parent process environment variables
    assert_eq!(std::env::var_os("RUSTYSCAN_TEST_MODE"), before_tm);
    assert_eq!(std::env::var_os("RUSTYSCAN_DATA_DIR"), before_dd);

    assert_eq!(report["passed"], true, "library self-test failed: {report}");
    assert_eq!(report["personal_browsers_read"], false);
    assert_eq!(report["live_state_modified"], false);
    let ev = report
        .get("isolation_evidence")
        .unwrap_or_else(|| panic!("missing isolation_evidence: {report}"));
    assert_eq!(ev["personal_browser_root_probes"].as_u64(), Some(0));
    assert_eq!(ev["personal_browser_profiles_read"].as_u64(), Some(0));
    assert_eq!(ev["host_cleanup_catalog_probes"].as_u64(), Some(0));
    assert!(ev["isolated_guards_triggered"].as_u64().unwrap_or(0) >= 2);
}

/// Item 2: Protect LevelDB / Extension Settings / Sync / IndexedDB / SQLite sidecars
/// before generic `.log` classification across nested roots, across CLI + MCP + shared
/// `cleanup_core` (GUI), and across preview, plan, AND stale pre-fix plan execution.
#[test]
fn v333_brave_extension_settings_leveldb_wal_protected_in_preview_plan_and_exec() {
    let root = fresh_temp_dir("leveldb_protection");
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    enable_agent(&data);

    let user_data = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data");
    let default_profile = user_data.join("Default");
    let ext_settings_root = default_profile.join("Local Extension Settings");
    let ext_a_dir = ext_settings_root.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let sync_ext_dir = default_profile
        .join("Sync Extension Settings")
        .join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let idb_dir = default_profile
        .join("IndexedDB")
        .join("https_app.example_0.indexeddb.leveldb");
    let ls_dir = default_profile.join("Local Storage").join("leveldb");
    let standalone_ldb = root.join("CustomLevelDbStore");

    for d in [
        &ext_a_dir,
        &sync_ext_dir,
        &idb_dir,
        &ls_dir,
        &standalone_ldb,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // Exact user-reported Brave Local Extension Settings LevelDB files + sibling stores + SQLite sidecars
    let mut protected_files: BTreeMap<PathBuf, String> = BTreeMap::new();
    let specs: Vec<(PathBuf, &[u8])> = vec![
        (ext_a_dir.join("CURRENT"), b"MANIFEST-000001\n"),
        (ext_a_dir.join("LOCK"), b""),
        (ext_a_dir.join("MANIFEST-000001"), b"leveldb-manifest-bytes"),
        (ext_a_dir.join("000003.log"), b"leveldb-wal-extension-state"),
        (ext_a_dir.join("000004.ldb"), b"leveldb-sstable-bytes"),
        (ext_a_dir.join("LOG"), b"leveldb-info-log"),
        (sync_ext_dir.join("CURRENT"), b"MANIFEST-000002\n"),
        (sync_ext_dir.join("000007.log"), b"sync-extension-wal"),
        (idb_dir.join("CURRENT"), b"MANIFEST-000003\n"),
        (idb_dir.join("000009.log"), b"indexeddb-wal"),
        (ls_dir.join("CURRENT"), b"MANIFEST-000004\n"),
        (ls_dir.join("000011.log"), b"local-storage-wal"),
        // Standalone LevelDB directory with NO Chromium path ancestry (tests sibling marker detection!)
        (standalone_ldb.join("CURRENT"), b"MANIFEST-000005\n"),
        (standalone_ldb.join("LOCK"), b""),
        (standalone_ldb.join("MANIFEST-000005"), b"manifest-5"),
        (standalone_ldb.join("000015.log"), b"standalone-leveldb-wal"),
        // SQLite DBs & sidecars (-wal, -shm, -journal)
        (default_profile.join("History"), b"SQLite format 3\0history"),
        (default_profile.join("History-wal"), b"sqlite-history-wal"),
        (default_profile.join("History-shm"), b"sqlite-history-shm"),
        (
            default_profile.join("History-journal"),
            b"sqlite-history-journal",
        ),
        (default_profile.join("Cookies"), b"SQLite format 3\0cookies"),
        (default_profile.join("Cookies-wal"), b"sqlite-cookies-wal"),
        (
            default_profile.join("Login Data-journal"),
            b"sqlite-login-journal",
        ),
        (default_profile.join("Web Data-wal"), b"sqlite-webdata-wal"),
        (
            default_profile.join("app_state.sqlite-wal"),
            b"generic-sqlite-wal",
        ),
    ];
    for (p, content) in specs {
        fs::write(&p, content).unwrap();
        protected_files.insert(p.clone(), sha256_file(&p));
    }

    // Genuine disposable caches & ordinary non-DB .log that MUST remain cleanable
    let cache_data = default_profile.join("Cache").join("Cache_Data");
    let code_cache = default_profile.join("Code Cache").join("js");
    let gpu_cache = default_profile.join("GPUCache");
    fs::create_dir_all(&cache_data).unwrap();
    fs::create_dir_all(&code_cache).unwrap();
    fs::create_dir_all(&gpu_cache).unwrap();
    fs::write(cache_data.join("data_1"), b"disposable http cache bytes").unwrap();
    fs::write(
        code_cache.join("a1b2c3d4e5f60718_0"),
        b"disposable js bytecode",
    )
    .unwrap();
    fs::write(gpu_cache.join("data_0"), b"disposable shader cache").unwrap();
    let plain_log = default_profile.join("chrome_debug.log");
    fs::write(&plain_log, b"ordinary diagnostic log outside leveldb").unwrap();

    // 1. Preview across ALL nested roots (User Data, Default, Local Extension Settings, <32 'a'>, standalone LevelDB)
    let policy_ctx = CleanupPolicyContext::default();
    for check_root in [
        &user_data,
        &default_profile,
        &ext_settings_root,
        &ext_a_dir,
        &standalone_ldb,
    ] {
        // Shared cleanup_core (used by GUI cleaner + CLI + MCP)
        let prev = preview_in_root_with_policy(check_root, &policy_ctx);
        for item in &prev.items {
            let ip = PathBuf::from(&item.path);
            for prot in protected_files.keys() {
                assert!(
                    !prot.starts_with(&ip) && !ip.starts_with(prot),
                    "Protected store '{}' leaked into cleanup_core preview under root '{}' as candidate {:?}",
                    prot.display(),
                    check_root.display(),
                    item
                );
            }
        }

        // CLI preview
        let (code, cli_prev, _) = run_ctl(
            &data,
            &[
                "cleanup",
                "preview",
                "--root",
                check_root.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(code, 0, "CLI preview failed: {cli_prev}");
        let cli_items = cli_prev["data"]["items"].as_array().unwrap();
        for item in cli_items {
            let ip = PathBuf::from(item["path"].as_str().unwrap());
            for prot in protected_files.keys() {
                assert!(
                    !prot.starts_with(&ip) && !ip.starts_with(prot),
                    "Protected store '{}' leaked into CLI preview under root '{}': {item}",
                    prot.display(),
                    check_root.display()
                );
            }
        }
    }

    // 2. Verify MCP cleanup_preview also excludes all protected stores while keeping genuine caches
    let mcp_resps = run_mcp_calls(
        &data,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cleanup_preview","arguments":{"root": user_data.to_str().unwrap()}}}),
        ],
    );
    let mcp_payload: Value = serde_json::from_str(
        mcp_resps[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mcp_items = mcp_payload["data"]["items"].as_array().unwrap();
    for item in mcp_items {
        let ip = PathBuf::from(item["path"].as_str().unwrap());
        for prot in protected_files.keys() {
            assert!(
                !prot.starts_with(&ip) && !ip.starts_with(prot),
                "Protected store '{}' leaked into MCP preview: {item}",
                prot.display()
            );
        }
    }

    // Verify genuine disposable caches ARE still discovered & preselected, and plain .log is opt-in
    let has_cache_data = mcp_items.iter().any(|i| {
        let p = i["path"].as_str().unwrap_or("").replace('\\', "/");
        (p.ends_with("/Cache") || p.ends_with("/Cache/Cache_Data")) && i["preselected"] == true
    });
    let has_code_cache = mcp_items.iter().any(|i| {
        i["path"]
            .as_str()
            .unwrap_or("")
            .replace('\\', "/")
            .ends_with("/Code Cache")
            && i["preselected"] == true
    });
    let has_gpu_cache = mcp_items.iter().any(|i| {
        i["path"]
            .as_str()
            .unwrap_or("")
            .replace('\\', "/")
            .ends_with("/GPUCache")
            && i["preselected"] == true
    });
    let has_plain_log = mcp_items.iter().any(|i| {
        i["path"]
            .as_str()
            .unwrap_or("")
            .ends_with("chrome_debug.log")
            && i["preselected"] == false
    });
    assert!(
        has_cache_data,
        "Cache/Cache_Data must remain preselected: {mcp_items:?}"
    );
    assert!(
        has_code_cache,
        "Code Cache must remain preselected: {mcp_items:?}"
    );
    assert!(
        has_gpu_cache,
        "GPUCache must remain preselected: {mcp_items:?}"
    );
    assert!(
        has_plain_log,
        "Ordinary non-DB chrome_debug.log must remain opt-in: {mcp_items:?}"
    );

    // 3. Stale pre-fix plan execution guard: inject a stale Pending ActionPlan targeting 000003.log
    //    (simulating a plan saved by v3.3.2 before the fix) and execute via human_approve_and_execute_plan.
    let wal_path = ext_a_dir.join("000003.log");
    let (wal_fp, wal_files, wal_bytes) =
        fingerprint_tree(&wal_path).unwrap_or(("stale-fp".into(), 1, 27));
    let stale_cand = CleanupCandidate {
        id: "stale-ldb-wal".into(),
        key: "system.logs".into(),
        label: "000003.log".into(),
        path: wal_path.to_string_lossy().into_owned(),
        category: "logs".into(),
        scope: "explicit_root".into(),
        app_owner: None,
        bytes: wal_bytes,
        file_count: wal_files,
        state_fingerprint: wal_fp.clone(),
        preselected: false,
        category_enabled: true,
        excluded: false,
        blocked: false,
        blocked_reason: None,
        mixed_content: false,
        locked_or_active: false,
        reason: "Stale v3.3.2 plan candidate".into(),
        tier: CleanupSafetyTier::Moderate,
    };
    let stale_plan_id = "plan-stale-v332-leveldb-wal".to_string();
    let mut plans = load_plans(&data);
    plans.push(ActionPlan {
        plan_id: stale_plan_id.clone(),
        action: "cleanup.apply".into(),
        summary: "Stale v3.3.2 cleanup plan targeting LevelDB WAL".into(),
        targets: vec![wal_path.to_string_lossy().into_owned()],
        params: json!({"candidates": [stale_cand], "permanent": false}),
        state_fingerprint: wal_fp,
        created_at: now_iso_utc(),
        created_at_unix: now_unix_secs(),
        expires_at_unix: now_unix_secs() + 600,
        status: PlanStatus::Pending,
        created_by_session: "stale-test".into(),
        decision_note: None,
        execution_result: None,
    });
    save_plans(&data, &plans).unwrap();

    let exec_res = human_approve_and_execute_plan(&data, &stale_plan_id);
    if let Ok(done) = exec_res {
        let removed = done
            .execution_result
            .as_ref()
            .and_then(|v| v["removed_count"].as_u64())
            .unwrap_or(99);
        let skipped = done
            .execution_result
            .as_ref()
            .and_then(|v| v["skipped_count"].as_u64())
            .unwrap_or(0);
        assert_eq!(
            removed, 0,
            "Stale pre-fix plan MUST NOT delete 000003.log: {done:?}"
        );
        assert_eq!(
            skipped, 1,
            "Stale pre-fix plan MUST skip 000003.log: {done:?}"
        );
    }
    assert!(
        wal_path.exists(),
        "000003.log must still exist after stale plan execution"
    );

    // 4. Plan + execute genuine disposable caches via CLI and verify ALL protected sentinel SHA-256 hashes unchanged
    let cache_ids: Vec<String> = mcp_items
        .iter()
        .filter(|i| i["preselected"] == true)
        .filter_map(|i| i["id"].as_str().map(String::from))
        .collect();
    assert!(cache_ids.len() >= 3);
    let ids_csv = cache_ids.join(",");
    let (cp_code, cp_resp, _) = run_ctl(
        &data,
        &[
            "cleanup",
            "plan-apply",
            "--root",
            user_data.to_str().unwrap(),
            "--ids",
            &ids_csv,
            "--json",
        ],
    );
    assert_eq!(cp_code, 0, "cleanup plan-apply failed: {cp_resp}");
    let plan_id = cp_resp["data"]["plan"]["plan_id"].as_str().unwrap();
    let executed = human_approve_and_execute_plan(&data, plan_id).expect("execute cache cleanup");
    assert!(
        executed.execution_result.as_ref().unwrap()["removed_count"]
            .as_u64()
            .unwrap()
            >= 3
    );

    // Every single protected sentinel file MUST exist with identical SHA-256 hash
    for (p, expected_sha) in &protected_files {
        assert!(p.exists(), "Protected file was removed: {}", p.display());
        assert_eq!(
            &sha256_file(p),
            expected_sha,
            "Protected file hash changed: {}",
            p.display()
        );
    }

    let _ = fs::remove_dir_all(&root);
}

/// Item 3a: Overlapping monitor start / status / stop lifecycles across independent data roots
/// must NEVER return `actual_state: "starting"` on `monitor.stop`.
#[test]
fn v333_overlapping_monitor_start_status_stop_never_returns_starting_on_stop() {
    let handles: Vec<_> = (0..4)
        .map(|worker_idx| {
            thread::spawn(move || {
                let data = fresh_temp_dir(&format!("mon_overlap_{worker_idx}"));
                enable_agent(&data);
                for cycle in 0..3 {
                    let (c1, st1, _) = run_ctl(&data, &["monitor", "start", "--json"]);
                    assert_eq!(
                        c1, 0,
                        "worker {worker_idx} cycle {cycle} start failed: {st1}"
                    );
                    assert_eq!(st1["data"]["running"], true);
                    assert_eq!(st1["data"]["actual_state"], "running");

                    let (c2, st2, _) = run_ctl(&data, &["monitor", "status", "--json"]);
                    assert_eq!(
                        c2, 0,
                        "worker {worker_idx} cycle {cycle} status failed: {st2}"
                    );
                    assert_eq!(st2["data"]["actual_state"], "running");

                    let (c3, st3, _) = run_ctl(&data, &["monitor", "stop", "--json"]);
                    assert_eq!(
                        c3, 0,
                        "worker {worker_idx} cycle {cycle} stop failed: {st3}"
                    );
                    assert_eq!(
                        st3["data"]["running"], false,
                        "worker {worker_idx} cycle {cycle} stop running != false: {st3}"
                    );
                    assert_eq!(
                        st3["data"]["actual_state"], "stopped",
                        "worker {worker_idx} cycle {cycle} stop returned non-stopped state: {st3}"
                    );
                    assert!(
                        st3["data"]["pid"].is_null(),
                        "worker {worker_idx} cycle {cycle} stop still reported live PID: {st3}"
                    );
                }
                let _ = fs::remove_dir_all(&data);
            })
        })
        .collect();

    for h in handles {
        h.join().expect("monitor overlap thread panicked");
    }
}

/// Item 3b: High-contention concurrent CLI scans + readers sharing one `data_dir`
/// must never drop policy/jobs or fail with exit code 1.
#[test]
fn v333_high_contention_concurrent_cli_scans_share_data_dir_without_error() {
    let data = fresh_temp_dir("concurrent_scans_v333");
    let target = fresh_temp_dir("concurrent_target_v333");
    enable_agent(&data);

    for i in 0..25 {
        fs::write(target.join(format!("sample_{i}.txt")), format!("body-{i}")).unwrap();
    }

    let handles: Vec<_> = (0..8)
        .map(|idx| {
            let d = data.clone();
            let t = target.clone();
            thread::spawn(move || {
                let (code, resp, stderr) = run_ctl(
                    &d,
                    &["scan", "start", "--path", t.to_str().unwrap(), "--json"],
                );
                assert_eq!(
                    code, 0,
                    "concurrent scan #{idx} exited {code}: resp={resp} stderr={stderr}"
                );
                assert_eq!(resp["ok"], true, "concurrent scan #{idx} not ok: {resp}");
                assert_eq!(
                    resp["data"]["summary"]["files_seen"].as_u64(),
                    Some(25),
                    "concurrent scan #{idx} wrong files_seen: {resp}"
                );
            })
        })
        .collect();

    for h in handles {
        h.join().expect("concurrent scan thread panicked");
    }

    let (jc, jobs_resp, _) = run_ctl(&data, &["jobs", "list", "--json"]);
    assert_eq!(jc, 0);
    assert_eq!(jobs_resp["ok"], true);
    assert_eq!(
        jobs_resp["data"]["count"].as_u64(),
        Some(8),
        "all 8 concurrent scan jobs must be preserved without lost writes: {jobs_resp}"
    );

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&target);
}

/// Item 3a (Deterministic unit reproduction): When the worker process has persisted
/// `actual_state: "stopped"` (or `monitor_stop.flag` is present) while its PID/lock
/// has not yet exited, `monitor_status` MUST report `running: true, actual_state: "stopping"`,
/// NEVER `running: false, actual_state: "starting"`.
#[test]
fn v333_monitor_status_during_shutdown_never_reports_starting() {
    let data = fresh_temp_dir("mon_shutdown_window");
    RustyScan::monitor_core::write_desired_state(&data, false).unwrap();
    // Simulate exact teardown window in `run_monitor_worker`:
    // 1. Lock file still exists with a live PID (our current process PID).
    // 2. `monitor_state.json` was just written with `actual_state: "stopped", pid: None`.
    let lock_json = json!({
        "pid": std::process::id(),
        "started_at": now_unix_secs(),
        "data_dir": data.to_string_lossy(),
        "executable": "rustyscanctl"
    });
    RustyScan::data_root::write_json_in(&data, "monitor_worker.lock", &lock_json).unwrap();
    let state_json = json!({
        "actual_state": "stopped",
        "pid": null,
        "started_at": now_unix_secs(),
        "last_heartbeat": now_unix_secs(),
        "watched_roots": [],
        "canary_root_watched": false,
        "events_processed": 1,
        "alerts_recorded": 0,
        "backlog_count": 0,
        "lost_events": 0,
        "last_event_at": null,
        "last_error": null,
        "rule_digest": "test"
    });
    RustyScan::data_root::write_json_in(&data, "monitor_state.json", &state_json).unwrap();

    let st = RustyScan::monitor_core::monitor_status(&data);
    assert_ne!(
        st.actual_state, "starting",
        "Teardown window MUST NEVER masquerade as 'starting': {st:?}"
    );
    assert_eq!(
        st.actual_state, "stopping",
        "Live exiting worker during shutdown must report 'stopping': {st:?}"
    );
    assert!(
        st.running,
        "While exiting PID still holds lock, running must remain true so stop_monitor_worker waits for exit: {st:?}"
    );

    let _ = fs::remove_dir_all(&data);
}

/// Item 1 (Evidence integrity): Prove `IsolationAuditCounters` actually records real probes
/// when `isolated == false` and strictly zero probes + active guard triggers when `isolated == true`.
#[test]
fn v333_isolation_audit_counters_distinguish_isolated_vs_unisolated_and_prove_zero_probes() {
    let data = fresh_temp_dir("iso_audit_contrast");
    let iso_counters = RustyScan::data_root::IsolationAuditCounters::default();
    let policy_ctx = CleanupPolicyContext::default();

    let br_iso = RustyScan::native_collectors::collect_browser_inventory_ex(
        &data,
        None,
        None,
        true,
        Some(&iso_counters),
    );
    let cl_iso = RustyScan::cleanup_core::preview_default_scope_with_policy_ex(
        &policy_ctx,
        true,
        Some(&iso_counters),
    );
    let snap_iso = iso_counters.snapshot();
    assert_eq!(br_iso.meta.source, "isolated_test_mode");
    assert_eq!(cl_iso.scope_state, "isolated_test_mode");
    assert_eq!(snap_iso.personal_browser_root_probes, 0);
    assert_eq!(snap_iso.personal_browser_profiles_read, 0);
    assert_eq!(snap_iso.host_cleanup_catalog_probes, 0);
    assert_eq!(snap_iso.isolated_guards_triggered, 2);

    // Contrast: when `isolated == false` AND `RUSTYSCAN_TEST_MODE` is absent, default cleanup probe
    // MUST increment `host_cleanup_catalog_probes` (proving counters are live evidence, not constants).
    if !RustyScan::data_root::is_env_test_mode() {
        let live_counters = RustyScan::data_root::IsolationAuditCounters::default();
        let _ = RustyScan::cleanup_core::preview_default_scope_with_policy_ex(
            &policy_ctx,
            false,
            Some(&live_counters),
        );
        let snap_live = live_counters.snapshot();
        assert_eq!(snap_live.host_cleanup_catalog_probes, 1);
        assert_eq!(snap_live.isolated_guards_triggered, 0);
    }

    let _ = fs::remove_dir_all(&data);
}

/// Item 3 (Lock integrity): Verify `DataFileLock` checks its ownership token on Drop so a
/// displaced holder can NEVER unlink another process's newly acquired lockfile.
#[test]
fn v333_datafile_lock_token_prevents_stale_drop_from_deleting_active_lock() {
    let dir = fresh_temp_dir("lock_token");
    let lock1 = RustyScan::data_root::acquire_file_lock(&dir, "token_test", 1_000)
        .expect("acquire first lock");
    let lock_path = dir.join(".token_test.lock");
    assert!(lock_path.exists());

    // Simulate stale cleanup & re-acquisition by a different owner token
    fs::write(&lock_path, "999999 1700000000000 tok-other-owner\n").unwrap();

    // Dropping lock1 MUST NOT remove the lockfile belonging to tok-other-owner
    drop(lock1);
    assert!(
        lock_path.exists(),
        "Dropping displaced lock1 must NOT delete another owner's lockfile"
    );
    let content = fs::read_to_string(&lock_path).unwrap();
    assert!(content.contains("tok-other-owner"));

    let _ = fs::remove_dir_all(&dir);
}
