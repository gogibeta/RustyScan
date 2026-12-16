//! RustyScan v3.3.4 regression tests.
//!
//! 1. Positive cache-specific purity recognition (unknown/mixed files never swept by parent plans).
//! 2. Order-independent, complete LevelDB marker detection (>128 entries, nested roots, execution refusal).

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
use RustyScan::{
    agent_core::{
        execute_command, human_approve_and_execute_plan, load_plans, save_plans, ActionPlan,
        AgentPolicy, CommandContext, PlanStatus,
    },
    cleanup_core::{
        apply_candidates_with_policy, has_leveldb_markers, is_protected_user_store,
        preview_in_root_with_policy, CleanupCandidate, CleanupPolicyContext, CleanupSafetyTier,
    },
    data_root::{now_iso_utc, now_unix_secs},
};

static V334_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = V334_SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "rustyscan_v334_{label}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    hex::encode(Sha256::digest(&bytes))
}

fn enable_agent(data: &Path) {
    let mut pol = AgentPolicy::load(data);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    pol.save(data).unwrap();
}

fn run_ctl_json(data: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
        .args(args)
        .env("RUSTYSCAN_DATA_DIR", data)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .output()
        .expect("run rustyscanctl");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({"raw": stdout}));
    (code, parsed, stderr)
}

fn run_mcp_single(data: &Path, tool: &str, arguments: Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
        .args(["mcp", "--stdio"])
        .env("RUSTYSCAN_DATA_DIR", data)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            })
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .to_string();
    let resp: Value = serde_json::from_str(&line).expect("parse mcp json");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp content text");
    serde_json::from_str(text).expect("parse tool response")
}

/// Issue 1: Positive cache-specific recognition across all 5 Brave cache folders
/// (`GPUCache`, `Cache/Cache_Data`, `Code Cache/js`, `DawnGraphiteCache`, `DawnWebGPUCache`)
/// with `budget.ods` plus `.json`, `.avif`, `.eml`, `.ps1`, `.parquet`, `.tex`, and extensionless `notes`.
#[test]
fn v334_positive_cache_purity_blocks_unknown_files_in_all_five_brave_caches() {
    let root = fresh_temp_dir("brave_purity");
    let data = fresh_temp_dir("brave_purity_data");
    enable_agent(&data);

    let profile7 = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Profile 7");

    let five_caches = [
        profile7.join("GPUCache"),
        profile7.join("Cache").join("Cache_Data"),
        profile7.join("Code Cache").join("js"),
        profile7.join("DawnGraphiteCache"),
        profile7.join("DawnWebGPUCache"),
    ];

    let mut sentinel_hashes: BTreeMap<PathBuf, String> = BTreeMap::new();
    for dir in &five_caches {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("index"), b"chromium-cache-index").unwrap();
        fs::write(dir.join("data_0"), b"chromium-cache-data-0").unwrap();
        let ods = dir.join("budget.ods");
        fs::write(
            &ods,
            format!("budget spreadsheet sentinel in {}", dir.display()),
        )
        .unwrap();
        sentinel_hashes.insert(ods.clone(), sha256_file(&ods));
    }

    // 1. Shared cleanup_core preview MUST NOT preselect any of the 5 folders and MUST flag mixed=true & blocked=true
    let policy_ctx = CleanupPolicyContext::default();
    let prev = preview_in_root_with_policy(&profile7, &policy_ctx);
    assert!(
        !prev.items.is_empty(),
        "Expected inspected cache items under Profile 7"
    );
    for item in &prev.items {
        assert!(
            !item.preselected,
            "Mixed cache folder MUST NOT be preselected: {:?}",
            item
        );
        assert!(
            item.mixed_content,
            "Mixed cache folder MUST have mixed_content=true: {:?}",
            item
        );
        assert!(
            item.blocked,
            "Mixed cache folder MUST have blocked=true: {:?}",
            item
        );
    }

    // Verify CLI & MCP agree on zero preselected items
    let (code, cli_val, _) = run_ctl_json(
        &data,
        &[
            "cleanup",
            "preview",
            "--root",
            profile7.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(
        cli_val["data"]["preselected_count"].as_u64(),
        Some(0),
        "CLI preview must preselect 0 mixed cache folders: {cli_val}"
    );

    let mcp_val = run_mcp_single(
        &data,
        "cleanup_preview",
        json!({"root": profile7.to_str().unwrap()}),
    );
    assert_eq!(mcp_val["ok"], true);
    assert_eq!(
        mcp_val["data"]["preselected_count"].as_u64(),
        Some(0),
        "MCP preview must preselect 0 mixed cache folders: {mcp_val}"
    );

    // 2. Test all additional non-blacklisted unknown user files:
    // JSON, AVIF, EML, .ps1, parquet, TeX, and extensionless `notes`
    for sample_name in [
        "settings.json",
        "photo.avif",
        "correspondence.eml",
        "deploy.ps1",
        "analytics.parquet",
        "thesis.tex",
        "notes",
    ] {
        let sub_root = fresh_temp_dir(&format!("unknown_{}", sample_name.replace('.', "_")));
        let gpu = sub_root
            .join("BraveSoftware")
            .join("Brave-Browser")
            .join("User Data")
            .join("Default")
            .join("GPUCache");
        fs::create_dir_all(&gpu).unwrap();
        fs::write(gpu.join("index"), b"idx").unwrap();
        fs::write(gpu.join("data_0"), b"dat0").unwrap();
        fs::write(gpu.join(sample_name), b"user-important-content").unwrap();

        let p = preview_in_root_with_policy(&gpu.parent().unwrap(), &policy_ctx);
        let item = p
            .items
            .iter()
            .find(|i| i.path.ends_with("GPUCache"))
            .unwrap_or_else(|| panic!("GPUCache should be inspected for {sample_name}"));
        assert!(
            item.mixed_content && item.blocked && !item.preselected,
            "Unknown file '{sample_name}' inside GPUCache MUST set mixed_content=true, blocked=true, preselected=false; got {:?}",
            item
        );
        let _ = fs::remove_dir_all(&sub_root);
    }

    // 3. Stale pre-fix plan targeting a mixed folder MUST be refused on apply & preserve sentinel SHA-256
    let gpu_dir = &five_caches[0];
    let (fp, count, bytes) = RustyScan::cleanup_core::fingerprint_tree(gpu_dir).unwrap();
    let stale_candidate = CleanupCandidate {
        id: "cln-stale-mixed".into(),
        key: "brave.cache".into(),
        category: "shader_cache".into(),
        label: "GPUCache".into(),
        path: gpu_dir.to_string_lossy().into_owned(),
        bytes,
        file_count: count,
        state_fingerprint: fp.clone(),
        blocked: false,
        blocked_reason: None,
        preselected: true,
        category_enabled: true,
        excluded: false,
        mixed_content: false,
        locked_or_active: false,
        scope: "verified_app_cache".into(),
        app_owner: Some("Brave".into()),
        reason: "Stale v3.3.3 candidate".into(),
        tier: CleanupSafetyTier::Safe,
    };
    let direct_apply =
        apply_candidates_with_policy(&data, &[stale_candidate.clone()], false, &policy_ctx)
            .unwrap();
    assert_eq!(direct_apply.removed_count, 0);
    assert_eq!(direct_apply.skipped_count, 1);

    let mut plans = load_plans(&data);
    plans.push(ActionPlan {
        plan_id: "plan-stale-v333-mixed".into(),
        action: "cleanup.apply".into(),
        summary: "Stale v3.3.3 plan targeting mixed GPUCache".into(),
        targets: vec![gpu_dir.to_string_lossy().into_owned()],
        params: json!({
            "root": profile7.to_string_lossy(),
            "permanent": false,
            "candidates": [stale_candidate],
        }),
        state_fingerprint: fp,
        created_at: now_iso_utc(),
        created_at_unix: now_unix_secs(),
        expires_at_unix: now_unix_secs() + 600,
        status: PlanStatus::Pending,
        created_by_session: "test".into(),
        decision_note: None,
        execution_result: None,
    });
    save_plans(&data, &plans).unwrap();
    let plan_res = human_approve_and_execute_plan(&data, "plan-stale-v333-mixed");
    assert!(
        plan_res.is_err()
            || plan_res
                .as_ref()
                .ok()
                .and_then(|p| p.execution_result.as_ref())
                .and_then(|r| r["removed_count"].as_u64())
                == Some(0),
        "Stale plan targeting mixed cache must remove 0 items: {:?}",
        plan_res
    );

    // 4. Genuine pure cache MUST remain preselected AND recheck on apply catches late-dropped sentinel
    let pure_profile = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Profile 8");
    let pure_cache = pure_profile.join("Cache").join("Cache_Data");
    let pure_code = pure_profile.join("Code Cache").join("js");
    fs::create_dir_all(&pure_cache).unwrap();
    fs::create_dir_all(&pure_code).unwrap();
    fs::write(pure_cache.join("index"), b"idx").unwrap();
    fs::write(pure_cache.join("data_0"), b"data0").unwrap();
    fs::write(pure_cache.join("f_000001"), b"entry1").unwrap();
    fs::write(pure_code.join("0123456789abcdef_0"), b"v8-bytecode").unwrap();

    let pure_prev = preview_in_root_with_policy(&pure_profile, &policy_ctx);
    assert!(
        pure_prev
            .items
            .iter()
            .all(|i| i.preselected && !i.blocked && !i.mixed_content),
        "Genuine pure Brave caches must remain preselected: {:?}",
        pure_prev.items
    );

    // Drop a user file AFTER preview -> apply MUST refuse!
    let late_sentinel = pure_cache.join("budget.ods");
    fs::write(&late_sentinel, b"late-dropped-budget").unwrap();
    let late_hash = sha256_file(&late_sentinel);
    let after_drop =
        apply_candidates_with_policy(&data, &pure_prev.items, false, &policy_ctx).unwrap();
    assert!(
        late_sentinel.exists() && sha256_file(&late_sentinel) == late_hash,
        "Late-dropped sentinel must survive apply untouched: {:?}",
        after_drop
    );

    // Verify all 5 original sentinel hashes are byte-for-byte untouched
    for (p, expected) in &sentinel_hashes {
        assert!(p.exists(), "Sentinel disappeared: {}", p.display());
        assert_eq!(
            sha256_file(p),
            *expected,
            "Sentinel modified: {}",
            p.display()
        );
    }

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&data);
}

/// Issue 2: `has_leveldb_markers` must NOT cap at 128 entries; 180 `!misc0000` files sorting before
/// `CURRENT`, `MANIFEST-000002`, `LOCK`, `000003.log`, `backup.tmp` in generic `AppState` MUST stay protected.
#[test]
fn v334_large_leveldb_folder_over_128_entries_protected_order_independent() {
    let root = fresh_temp_dir("large_leveldb");
    let data = fresh_temp_dir("large_leveldb_data");
    enable_agent(&data);

    let app_state = root.join("AppState");
    fs::create_dir_all(&app_state).unwrap();

    // 180 entries sorting before CURRENT / LOCK / MANIFEST
    for i in 0..180 {
        fs::write(app_state.join(format!("!misc{i:04}")), b"padding").unwrap();
    }
    let current = app_state.join("CURRENT");
    let manifest = app_state.join("MANIFEST-000002");
    let lock = app_state.join("LOCK");
    let wal = app_state.join("000003.log");
    let tmp = app_state.join("backup.tmp");
    fs::write(&current, b"MANIFEST-000002\n").unwrap();
    fs::write(&manifest, b"leveldb-manifest").unwrap();
    fs::write(&lock, b"").unwrap();
    fs::write(&wal, b"leveldb-wal-journal").unwrap();
    fs::write(&tmp, b"leveldb-temp-checkpoint").unwrap();

    let wal_hash = sha256_file(&wal);
    let tmp_hash = sha256_file(&tmp);

    // 1. Direct marker and protection checks must succeed despite 180 preceding entries
    assert!(
        has_leveldb_markers(&app_state),
        "has_leveldb_markers MUST detect LevelDB markers past 128 entries"
    );
    assert!(is_protected_user_store(&app_state));
    assert!(is_protected_user_store(&wal));
    assert!(is_protected_user_store(&tmp));

    // 2. Preview at parent root AND nested root directly at AppState must yield 0 items
    let policy_ctx = CleanupPolicyContext::default();
    let prev_parent = preview_in_root_with_policy(&root, &policy_ctx);
    assert!(
        prev_parent.items.is_empty(),
        "Preview on parent of large AppState LevelDB must return empty, got: {:?}",
        prev_parent.items
    );

    let prev_nested = preview_in_root_with_policy(&app_state, &policy_ctx);
    assert_eq!(prev_nested.scope_state, "protected");
    assert!(
        prev_nested.items.is_empty(),
        "Preview on nested AppState root must return empty, got: {:?}",
        prev_nested.items
    );

    // 3. CLI & MCP must also return 0 items
    let (code, cli_val, _) = run_ctl_json(
        &data,
        &[
            "cleanup",
            "preview",
            "--root",
            root.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(cli_val["data"]["items"].as_array().unwrap().len(), 0);

    let mcp_val = run_mcp_single(
        &data,
        "cleanup_preview",
        json!({"root": app_state.to_str().unwrap()}),
    );
    assert_eq!(mcp_val["ok"], true);
    assert_eq!(mcp_val["data"]["items"].as_array().unwrap().len(), 0);

    // 4. Execution refusal on stale plan targeting 000003.log and backup.tmp
    let mut stale_cands = Vec::new();
    for (lbl, p) in [("000003.log", &wal), ("backup.tmp", &tmp)] {
        let meta = fs::metadata(p).unwrap();
        stale_cands.push(CleanupCandidate {
            id: format!("cln-stale-{lbl}"),
            key: "system.logs".into(),
            category: "logs".into(),
            label: lbl.into(),
            path: p.to_string_lossy().into_owned(),
            bytes: meta.len(),
            file_count: 1,
            state_fingerprint: "stale-fp".into(),
            blocked: false,
            blocked_reason: None,
            preselected: false,
            category_enabled: true,
            excluded: false,
            mixed_content: false,
            locked_or_active: false,
            scope: "custom_root_unverified".into(),
            app_owner: None,
            reason: "Stale pre-fix candidate".into(),
            tier: CleanupSafetyTier::Moderate,
        });
    }
    let apply_res = apply_candidates_with_policy(&data, &stale_cands, false, &policy_ctx).unwrap();
    assert_eq!(apply_res.removed_count, 0);
    assert_eq!(apply_res.skipped_count, 2);

    // Also refuse cleanup.plan_apply via agent_core
    let ctx = CommandContext::new_isolated(data.clone(), "v334-test", "test");
    let plan_err = execute_command(
        &ctx,
        "cleanup.plan_apply",
        &json!({"root": app_state.to_str().unwrap(), "ids": ["cln-stale-000003.log"]}),
    );
    assert!(
        !plan_err.ok,
        "Planning cleanup inside protected LevelDB dir must fail"
    );

    assert_eq!(sha256_file(&wal), wal_hash);
    assert_eq!(sha256_file(&tmp), tmp_hash);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&data);
}

// ============================================================================
// Issue 3: Spike Ring Buffer, Short-Lived Build & RustyScan Workers, Overhead,
// Zero Raw Command Lines/URLs, Zero Fabricated Temperature/RPM
// ============================================================================

#[test]
fn v334_spike_ring_buffer_bounded_captures_exited_builds_and_rustyscan_workers() {
    use RustyScan::memory_core::{
        accounting::MemoryAccountingEngine,
        model::*,
        spikes::{SpikeRingBuffer, MAX_RING_SAMPLES, MAX_SPIKE_EVENTS, SPIKE_HISTORY_FILE},
        tree::ProcessTreeEngine,
    };

    let data = fresh_temp_dir("spike_ring_data");
    enable_agent(&data);

    let mut acct = MemoryAccountingEngine::new(300);
    let mut tree = ProcessTreeEngine::new(4);
    let mut ring = SpikeRingBuffer::new(MAX_RING_SAMPLES);

    let make_sys = |mono_ms: u64, avail_gib: u64| SystemMemoryRaw {
        timestamp_unix_ms: 1_765_000_000_000 + mono_ms,
        monotonic_ms: mono_ms,
        installed_physical_bytes: Some(16 * GIB),
        usable_physical_bytes: 16 * GIB,
        available_physical_bytes: avail_gib * GIB,
        commit_current_bytes: Some((16 - avail_gib) * GIB),
        commit_limit_bytes: Some(24 * GIB),
        commit_peak_bytes: Some(14 * GIB),
        system_cache_bytes: Some(GIB),
        total_paged_pool_bytes: Some(500 * MIB),
        nonpaged_pool_bytes: Some(250 * MIB),
        perf: PerfCountersRaw::default(),
    };

    let make_p =
        |pid: u32, name: &str, ct: u64, pws_mib: u64, cpu_100ns: u64, io_b: u64| RawProcessSample {
            pid,
            parent_pid: 4,
            name: name.to_string(),
            create_time_100ns: Some(ct),
            private_working_set_bytes: Some(pws_mib * MIB),
            total_working_set_bytes: Some((pws_mib + 20) * MIB),
            private_commit_bytes: Some((pws_mib + 10) * MIB),
            cpu_time_100ns: Some(cpu_100ns),
            session_id: Some(1),
            is_elevated: Some(false),
            is_current_user: Some(true),
            owner_id: Some("S-1-5-21-1000".into()),
            io_read_bytes: Some(io_b),
            io_write_bytes: Some(io_b / 2),
            ..Default::default()
        };

    // 1. Feed baseline samples (low CPU, normal RAM)
    for i in 0..8u64 {
        let mono = 10_000 + i * 2_000;
        let procs = vec![
            make_p(
                500,
                "editor.exe",
                1000,
                200,
                1_000_000 + i * 50_000,
                i * 100_000,
            ),
            make_p(
                600,
                "rustyscanctl.exe",
                1000,
                64,
                500_000 + i * 20_000,
                i * 50_000,
            ),
        ];
        let b = acct.ingest(&make_sys(mono, 10), &procs);
        let (rows, _) = tree.process_snapshot(&procs, b.timestamp_unix_ms, mono, false);
        ring.record_sample(&b, &rows, 4.2, 2, false, true);
    }

    // 2. Inject a strong CPU/RAM spike with a short-lived `rustc.exe` build worker + RustyScan worker
    let mono_spike1 = 28_000;
    let procs_spike1 = vec![
        make_p(500, "editor.exe", 1000, 220, 1_500_000, 900_000),
        make_p(600, "rustyscanctl.exe", 1000, 180, 12_000_000, 10_000_000),
        make_p(777, "rustc.exe", 27_000, 1200, 100_000, 5_000_000),
    ];
    let b_s1 = acct.ingest(&make_sys(mono_spike1, 6), &procs_spike1);
    let (rows_s1, _) =
        tree.process_snapshot(&procs_spike1, b_s1.timestamp_unix_ms, mono_spike1, false);
    ring.record_sample(&b_s1, &rows_s1, 6.5, 2, false, true);

    // Second tick of the spike so delta CPU for rustc.exe is huge (~85% across 4 cores)
    let mono_spike2 = 30_000;
    let procs_spike2 = vec![
        make_p(500, "editor.exe", 1000, 220, 1_550_000, 950_000),
        make_p(600, "rustyscanctl.exe", 1000, 220, 28_000_000, 60_000_000),
        make_p(777, "rustc.exe", 27_000, 2400, 65_000_000, 250_000_000),
    ];
    let b_s2 = acct.ingest(&make_sys(mono_spike2, 3), &procs_spike2);
    let (rows_s2, _) =
        tree.process_snapshot(&procs_spike2, b_s2.timestamp_unix_ms, mono_spike2, false);
    ring.record_sample(&b_s2, &rows_s2, 7.8, 2, false, true);

    // 3. `rustc.exe` EXITS on the next sample (short-lived build finished)
    let mono_after = 32_000;
    let procs_after = vec![
        make_p(500, "editor.exe", 1000, 220, 1_600_000, 1_000_000),
        make_p(600, "rustyscanctl.exe", 1000, 70, 28_100_000, 60_100_000),
    ];
    let b_after = acct.ingest(&make_sys(mono_after, 10), &procs_after);
    let (rows_after, _) =
        tree.process_snapshot(&procs_after, b_after.timestamp_unix_ms, mono_after, false);
    let snap_after = ring.record_sample(&b_after, &rows_after, 3.9, 2, false, true);

    assert!(
        !snap_after.spikes.is_empty(),
        "Expected spike event to be captured"
    );
    let spike = snap_after.spikes.last().unwrap();
    let rustc_contrib = spike
        .contributors
        .iter()
        .find(|c| c.name == "rustc.exe")
        .expect("rustc.exe must be preserved as a contributor after exiting");
    assert!(
        !rustc_contrib.still_running,
        "Exited rustc.exe must be marked still_running=false"
    );
    assert!(
        rustc_contrib.short_lived,
        "rustc.exe must be marked short_lived=true"
    );
    let rs_contrib = spike
        .contributors
        .iter()
        .find(|c| c.name == "rustyscanctl.exe")
        .expect("RustyScan worker must be reported honestly in spike contributors");
    assert!(
        rs_contrib.is_rustyscan_worker,
        "RustyScan worker must be marked is_rustyscan_worker=true"
    );

    // Verify measured sampler overhead and zero fabricated hardware sensors
    assert!(snap_after.overhead.last_sample_ms > 0.0);
    assert!(snap_after.overhead.avg_sample_ms > 0.0);
    assert!(snap_after.overhead.ring_buffer_capacity == MAX_RING_SAMPLES);
    assert!(
        snap_after
            .overhead
            .hardware_sensors_note
            .to_ascii_lowercase()
            .contains("not fabricated")
            || snap_after
                .overhead
                .hardware_sensors_note
                .to_ascii_lowercase()
                .contains("never fabricated")
            || snap_after
                .overhead
                .hardware_sensors_note
                .to_ascii_lowercase()
                .contains("unavailable")
    );

    // 4. Persist and verify ring bounds over 420 samples + zero raw cmdlines/URLs/temp/RPM
    let mut final_snap = snap_after;
    for i in 0..420u64 {
        let mono = 40_000 + i * 2_000;
        let avail = if i % 8 == 4 { 2 } else { 10 };
        let procs = vec![make_p(
            500,
            "editor.exe",
            1000,
            if i % 8 == 4 { 1800 } else { 200 },
            2_000_000 + i * 100_000,
            1_000_000 + i * 100_000,
        )];
        let b = acct.ingest(&make_sys(mono, avail), &procs);
        let (rows, _) = tree.process_snapshot(&procs, b.timestamp_unix_ms, mono, false);
        final_snap = ring.record_sample(&b, &rows, 3.1, 2, false, true);
    }
    assert!(final_snap.recent_samples.len() <= MAX_RING_SAMPLES);
    assert!(final_snap.spikes.len() <= MAX_SPIKE_EVENTS);

    ring.persist(&data, &final_snap);
    let raw_json = fs::read_to_string(data.join(SPIKE_HISTORY_FILE)).unwrap();
    let lower = raw_json.to_ascii_lowercase();
    assert!(!lower.contains("http://"));
    assert!(!lower.contains("https://"));
    assert!(!lower.contains("--profile-directory"));
    assert!(!lower.contains("\"temperature_c\""));
    assert!(!lower.contains("\"fan_rpm\""));

    // 5. Headless CLI & MCP `memory spikes` and `rustyscan://memory/spikes`
    let (code, cli_spikes, _) = run_ctl_json(&data, &["memory", "spikes", "--json"]);
    assert_eq!(code, 0, "CLI memory spikes failed: {cli_spikes}");
    assert_eq!(cli_spikes["ok"], true);
    assert!(
        cli_spikes["data"]["spike_history"]["overhead"]["ring_buffer_capacity"].as_u64()
            == Some(MAX_RING_SAMPLES as u64)
    );

    let mcp_spikes = run_mcp_single(&data, "memory_spikes", json!({}));
    assert_eq!(mcp_spikes["ok"], true);
    assert!(mcp_spikes["data"]["spike_history"]["spikes"].is_array());

    let (p_code, cli_procs, _) =
        run_ctl_json(&data, &["memory", "processes", "--limit", "20", "--json"]);
    assert_eq!(p_code, 0, "CLI memory processes failed: {cli_procs}");
    assert_eq!(cli_procs["ok"], true);
    assert!(cli_procs["data"]["processes"].is_array());
    assert!(!cli_procs["data"]["processes"]
        .as_array()
        .unwrap()
        .is_empty());

    let mcp_procs = run_mcp_single(&data, "memory_processes", json!({"limit": 10}));
    assert_eq!(mcp_procs["ok"], true);
    assert!(mcp_procs["data"]["processes"].is_array());

    // MCP resource read for rustyscan://memory/spikes
    let mut mcp_res = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
        .args(["mcp", "--stdio"])
        .env("RUSTYSCAN_DATA_DIR", &data)
        .env("RUSTYSCAN_TEST_MODE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp resource read");
    {
        let stdin = mcp_res.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": { "uri": "rustyscan://memory/spikes" }
            })
        )
        .unwrap();
    }
    let res_out = mcp_res.wait_with_output().unwrap();
    assert!(res_out.status.success());
    let res_line = String::from_utf8_lossy(&res_out.stdout)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .to_string();
    let res_json: Value = serde_json::from_str(&res_line).unwrap();
    assert!(res_json["result"]["contents"][0]["text"].is_string());

    let _ = fs::remove_dir_all(&data);
}

// ============================================================================
// Issue 4: Evidence-Based Browser Roles, Real Profile Display Names,
// No Launch-Flag Stamping, Installed vs Running, Consent Tab Bridge & Brave Limitation
// ============================================================================

#[test]
fn v334_browser_attribution_evidence_only_no_flag_stamping_and_consent_tab_bridge() {
    use RustyScan::data_root::{now_unix_ms, write_typed_in};
    use RustyScan::memory_core::{
        browser_procs::{
            build_browser_runtime_summary, classify_browser_process, inspect_tab_integration,
            parse_sanitized_browser_flags_from_cmdline, LocalTabBridgeSnapshot,
            VerifiedBrowserCatalog, TAB_BRIDGE_ACTION_QUEUE_FILE, TAB_BRIDGE_SNAPSHOT_FILE,
        },
        model::*,
    };

    let root = fresh_temp_dir("browser_attr_root");
    let data = fresh_temp_dir("browser_attr_data");
    enable_agent(&data);

    // Create synthetic Brave User Data with 3 profiles + 1 extension in Profile 1
    let brave_ud = root.join("Brave").join("User Data");
    fs::create_dir_all(brave_ud.join("Default")).unwrap();
    fs::create_dir_all(
        brave_ud
            .join("Profile 1")
            .join("Extensions")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("1.0"),
    )
    .unwrap();
    fs::create_dir_all(brave_ud.join("Profile 7")).unwrap();
    fs::write(
        brave_ud.join("Local State"),
        json!({
            "profile": {
                "info_cache": {
                    "Default": { "name": "Personal" },
                    "Profile 1": { "name": "Work" },
                    "Profile 7": { "name": "Research" }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        brave_ud
            .join("Profile 1")
            .join("Extensions")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("1.0")
            .join("manifest.json"),
        json!({ "name": "Synthetic Blocker", "version": "1.0" }).to_string(),
    )
    .unwrap();

    // Create synthetic Chrome User Data that is installed on disk but NOT running
    let chrome_ud = root.join("Chrome").join("User Data");
    fs::create_dir_all(chrome_ud.join("Default")).unwrap();
    fs::write(
        chrome_ud.join("Local State"),
        json!({ "profile": { "info_cache": { "Default": { "name": "Chrome Default" } } } })
            .to_string(),
    )
    .unwrap();

    let mut catalog = VerifiedBrowserCatalog::default();
    catalog.load_from_explicit_root("Brave", &brave_ud);
    catalog.load_from_explicit_root("Chrome", &chrome_ud);

    // 1. Parse sanitized flags in memory — ensure URL/secret tokens are discarded!
    let main_flags = parse_sanitized_browser_flags_from_cmdline(
        r#""C:\Program Files\BraveSoftware\brave.exe" --profile-directory="Profile 1" https://secret.example.com/private?token=xyz"#,
    );
    assert_eq!(
        main_flags.profile_directory_flag.as_deref(),
        Some("Profile 1")
    );
    assert_eq!(main_flags.process_type, None);

    let gpu_flags = parse_sanitized_browser_flags_from_cmdline(
        r#"brave.exe --type=gpu-process --gpu-preferences=abc"#,
    );
    let util_flags = parse_sanitized_browser_flags_from_cmdline(
        r#"brave.exe --type=utility --utility-sub-type=network.mojom.NetworkService"#,
    );
    let crash_flags =
        parse_sanitized_browser_flags_from_cmdline(r#"brave.exe --type=crashpad-handler"#);
    let rend_flags = parse_sanitized_browser_flags_from_cmdline(r#"brave.exe --type=renderer"#);
    let ext_flags = parse_sanitized_browser_flags_from_cmdline(
        r#"brave.exe --type=renderer --extension-process --extension-id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"#,
    );

    let make_browser_row = |pid: u32, ppid: u32, pws_mib: u64| FlatProcessRow {
        identity: Some(ProcessIdentity {
            pid,
            create_time_100ns: 1000 + pid as u64,
        }),
        pid,
        parent_pid: ppid,
        name: "brave.exe".into(),
        parent_status: ParentLinkStatus::Root,
        age_secs: Some(600),
        private_ws_bytes: Some(pws_mib * MIB),
        private_ws_is_estimate: false,
        total_ws_bytes: Some((pws_mib + 40) * MIB),
        private_commit_bytes: Some((pws_mib + 20) * MIB),
        cpu_pct: Some(1.0),
        private_ws_delta_bytes: Some(0),
        session_id: Some(1),
        has_visible_window: pid == 100,
        window_title: (pid == 100).then(|| "Brave".into()),
        is_elevated: Some(false),
        is_protected: false,
        is_service: false,
        access_denied: false,
        image_path: None,
        child_pids: vec![],
        tree_depth: if pid == 100 { 0 } else { 1 },
        publisher: Some("Brave Software, Inc.".into()),
        publisher_verified: true,
        io_read_bytes_per_sec: None,
        io_write_bytes_per_sec: None,
        io_bytes_per_sec: None,
        gpu_pct: None,
        gpu_dedicated_bytes: None,
        sustained_cpu_pct: Some(1.0),
        sustained_private_ws_bytes: Some(pws_mib * MIB),
        sustained_high_secs: 0,
        peak_cpu_pct: Some(1.0),
        peak_private_ws_bytes: Some(pws_mib * MIB),
        is_current_user: Some(true),
        owner_id: Some("S-1-5-21-1000".into()),
        is_rustyscan_worker: false,
        is_short_lived_build_tool: false,
        browser_attribution: None,
        recommendation: None,
    };

    // Consent disabled initially
    let tab_disabled = inspect_tab_integration(&data, false);
    assert!(!tab_disabled.consent_enabled);
    assert!(!tab_disabled.bridge_connected);
    assert!(!tab_disabled.capabilities.brave_stable_process_api_supported);
    assert!(!tab_disabled.capabilities.remote_debugging_used);
    assert!(!tab_disabled.capabilities.urls_or_secrets_collected);
    assert!(tab_disabled
        .capabilities
        .fallback_guidance
        .contains("Shift+Esc"));

    let mut rows = vec![
        make_browser_row(100, 4, 240),
        make_browser_row(101, 100, 180),
        make_browser_row(102, 100, 95),
        make_browser_row(103, 100, 20),
        make_browser_row(104, 100, 410),
        make_browser_row(105, 100, 75),
    ];
    let flag_list = [
        &main_flags,
        &gpu_flags,
        &util_flags,
        &crash_flags,
        &rend_flags,
        &ext_flags,
    ];
    for (r, fl) in rows.iter_mut().zip(flag_list.iter()) {
        r.browser_attribution = classify_browser_process(r, Some(fl), &catalog, &tab_disabled);
    }

    // Multi-profile Brave (3 profiles): Chromium shares one main process across open profiles!
    // Launch flag referencing "Work" MUST NOT falsely claim exclusive ownership or stamp children.
    let a_main = rows[0].browser_attribution.as_ref().unwrap();
    assert_eq!(a_main.role, BrowserProcessRole::MainBrowser);
    assert_eq!(a_main.profile_display_name, None);
    assert_eq!(
        a_main.profile_scope,
        ProfileAttributionScope::SharedAcrossProfiles
    );
    assert!(a_main.is_shared_or_unknown);
    assert!(a_main.evidence_note.contains("Work"));

    // Single-profile Brave (1 profile): MainBrowser with verified flag resolves real display name "Work",
    // while child GPU/Utility/Crashpad processes STILL stay SharedAcrossProfiles!
    let mut single_cat = VerifiedBrowserCatalog::default();
    single_cat.profile_names.insert(
        "Brave".into(),
        std::collections::HashMap::from([("profile 1".into(), "Work".into())]),
    );
    single_cat
        .installed_profile_counts
        .insert("Brave".into(), 1);
    let single_main =
        classify_browser_process(&rows[0], Some(&main_flags), &single_cat, &tab_disabled).unwrap();
    assert_eq!(single_main.role, BrowserProcessRole::MainBrowser);
    assert_eq!(single_main.profile_display_name.as_deref(), Some("Work"));
    assert_eq!(
        single_main.profile_scope,
        ProfileAttributionScope::VerifiedSingleProfile
    );
    assert!(!single_main.is_shared_or_unknown);
    let single_gpu =
        classify_browser_process(&rows[1], Some(&gpu_flags), &single_cat, &tab_disabled).unwrap();
    assert_eq!(single_gpu.role, BrowserProcessRole::Gpu);
    assert_eq!(single_gpu.profile_display_name, None);
    assert!(single_gpu.is_shared_or_unknown);

    // GPU, Utility, Crashpad, and multi-profile Renderer MUST NOT be stamped with "Work"!
    let a_gpu = rows[1].browser_attribution.as_ref().unwrap();
    assert_eq!(a_gpu.role, BrowserProcessRole::Gpu);
    assert_eq!(a_gpu.profile_display_name, None);
    assert!(a_gpu.is_shared_or_unknown);

    let a_util = rows[2].browser_attribution.as_ref().unwrap();
    assert_eq!(a_util.role, BrowserProcessRole::Utility);
    assert_eq!(a_util.profile_display_name, None);
    assert!(a_util.is_shared_or_unknown);

    let a_crash = rows[3].browser_attribution.as_ref().unwrap();
    assert_eq!(a_crash.role, BrowserProcessRole::Crashpad);
    assert_eq!(a_crash.profile_display_name, None);
    assert!(a_crash.is_shared_or_unknown);

    let a_rend = rows[4].browser_attribution.as_ref().unwrap();
    assert_eq!(a_rend.role, BrowserProcessRole::Renderer);
    assert_eq!(a_rend.profile_display_name, None);
    assert!(a_rend.is_shared_or_unknown);

    // Extension process resolves verified extension name from catalog
    let a_ext = rows[5].browser_attribution.as_ref().unwrap();
    assert_eq!(a_ext.role, BrowserProcessRole::Extension);
    assert_eq!(a_ext.extension_name.as_deref(), Some("Synthetic Blocker"));

    // Installed vs running distinction: Brave running (3 installed profiles), Chrome installed-only
    let summary = build_browser_runtime_summary(&rows, &catalog, tab_disabled);
    assert!(summary.installed_families.contains(&"Brave".to_string()));
    assert!(summary.installed_families.contains(&"Chrome".to_string()));
    assert!(summary
        .installed_only_families
        .contains(&"Chrome".to_string()));
    assert!(!summary
        .installed_only_families
        .contains(&"Brave".to_string()));
    let brave_run = summary
        .running_families
        .iter()
        .find(|f| f.browser_family == "Brave")
        .unwrap();
    assert_eq!(brave_run.installed_profile_count, 3);
    assert_eq!(brave_run.running_process_count, 6);
    assert!(brave_run.shared_or_unknown_count >= 4);

    // 2. Test consent-based local tab bridge & safe tab action plan/approval/refusal
    let ctx = CommandContext::new_isolated(data.clone(), "v334-tab-test", "test");
    // Without consent, memory.plan_tab_action MUST refuse with Shift+Esc guidance
    let r_no_consent = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-42", "action": "discard"}),
    );
    assert!(!r_no_consent.ok);
    assert_eq!(
        r_no_consent.error.as_ref().unwrap().code,
        "ERR_TAB_ATTRIBUTION_UNVERIFIED"
    );
    assert!(r_no_consent
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("Shift+Esc"));

    // Enable consent in memory_settings.json + write fresh local companion snapshot
    let mut mem_settings = MemorySettings::default();
    mem_settings.tab_attribution_consent = true;
    write_typed_in(&data, "memory_settings.json", &mem_settings).unwrap();

    let now_ts = now_unix_ms();
    let bridge_snap = LocalTabBridgeSnapshot {
        updated_unix_ms: now_ts,
        bridge_epoch: "epoch-v334-1".into(),
        browser_family: "Brave".into(),
        browser_instance_id: "brave-inst-v334-1".into(),
        browser_channel: "stable".into(),
        main_pid: Some(100),
        main_create_time_100ns: Some(100_000),
        process_api_available: false,
        consumer_active: true,
        consumer_heartbeat_unix_ms: Some(now_ts),
        consumer_id: Some("test-companion-v334".into()),
        supported_actions: vec!["discard".into(), "close".into()],
        tabs: vec![
            TabBridgeEntry {
                tab_id: "tab-42".into(),
                title: "Idle Docs Tab".into(),
                browser_family: "Brave".into(),
                profile_display_name: Some("Work".into()),
                profile_id: Some("Profile 1".into()),
                browser_instance_id: Some("brave-inst-v334-1".into()),
                os_pid: Some(104),
                pid_create_time_100ns: Some(104_000),
                discardable: true,
                audible: false,
                pinned: false,
                verified_mapping: true,
                discarded: false,
            },
            TabBridgeEntry {
                tab_id: "tab-pinned".into(),
                title: "Active Audio Call".into(),
                browser_family: "Brave".into(),
                profile_display_name: Some("Work".into()),
                profile_id: Some("Profile 1".into()),
                browser_instance_id: Some("brave-inst-v334-1".into()),
                os_pid: Some(104),
                pid_create_time_100ns: Some(104_000),
                discardable: false,
                audible: true,
                pinned: true,
                verified_mapping: true,
                discarded: false,
            },
        ],
    };
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &bridge_snap).unwrap();

    // Non-discardable audible/pinned tab MUST refuse discard
    let r_pinned = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-pinned", "action": "discard"}),
    );
    assert!(!r_pinned.ok);
    assert_eq!(
        r_pinned.error.as_ref().unwrap().code,
        "ERR_TAB_NOT_DISCARDABLE"
    );

    // Verified discardable tab succeeds in creating a human-approval plan
    let r_plan = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-42", "action": "discard"}),
    );
    assert!(
        r_plan.ok,
        "Expected verified tab discard plan: {:?}",
        r_plan.error
    );
    let tab_plan_id = r_plan.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Agent CANNOT self-approve tab action
    let r_self = execute_command(&ctx, "plans.approve", &json!({"plan_id": tab_plan_id}));
    assert!(!r_self.ok);
    assert_eq!(
        r_self.error.as_ref().unwrap().code,
        "ERR_HUMAN_APPROVAL_REQUIRED"
    );

    // Spawn a real local companion consumer worker that processes the queued discard action
    // and updates the live snapshot observably so independent verification passes.
    let stop_consumer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop_consumer.clone();
    let data_c = data.clone();
    let consumer_thread = std::thread::spawn(move || {
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = RustyScan::memory_core::browser_procs::process_pending_tab_actions_with_handler(
                &data_c,
                "test-companion-v334",
                "brave-inst-v334-1",
                |req, _tab| {
                    if req.action == "discard" {
                        RustyScan::memory_core::browser_procs::TabCompanionHandlerOutcome::Discarded {
                            message: format!("Discarded synthetic tab {}", req.tab_id),
                        }
                    } else {
                        RustyScan::memory_core::browser_procs::TabCompanionHandlerOutcome::Closed {
                            message: format!("Closed synthetic tab {}", req.tab_id),
                        }
                    }
                },
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });

    // Human approval executes, awaits companion receipt, and independently verifies post-action state!
    let exec = human_approve_and_execute_plan(&data, &tab_plan_id).unwrap();
    stop_consumer.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = consumer_thread.join();
    assert_eq!(exec.status, PlanStatus::Executed);
    assert!(data.join(TAB_BRIDGE_ACTION_QUEUE_FILE).exists());
    let post_snap: LocalTabBridgeSnapshot =
        RustyScan::data_root::read_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE).unwrap();
    assert!(
        post_snap
            .tabs
            .iter()
            .find(|t| t.tab_id == "tab-42")
            .is_some_and(|t| t.discarded),
        "Expected independently verified discarded=true on tab-42"
    );

    // Stale bridge snapshot (> 15s old) MUST refuse planning
    let mut stale_snap = bridge_snap;
    stale_snap.updated_unix_ms = now_unix_ms().saturating_sub(60_000);
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &stale_snap).unwrap();
    let r_stale = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-42", "action": "discard"}),
    );
    assert!(!r_stale.ok);
    assert_eq!(
        r_stale.error.as_ref().unwrap().code,
        "ERR_TAB_ATTRIBUTION_UNVERIFIED"
    );

    // CLI & MCP `memory browsers` / `memory_browser_attribution` with explicit fixture root
    let (b_code, cli_browsers, _) = run_ctl_json(
        &data,
        &[
            "memory",
            "browsers",
            "--browser",
            "Brave",
            "--root",
            brave_ud.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(b_code, 0, "CLI memory browsers failed: {cli_browsers}");
    assert_eq!(cli_browsers["ok"], true);
    assert_eq!(
        cli_browsers["data"]["browser_summary"]["tab_integration"]["capabilities"]
            ["remote_debugging_used"],
        false
    );
    assert_eq!(
        cli_browsers["data"]["browser_summary"]["tab_integration"]["capabilities"]
            ["urls_or_secrets_collected"],
        false
    );

    let mcp_browsers = run_mcp_single(
        &data,
        "memory_browser_attribution",
        json!({"browser": "Brave", "root": brave_ud.to_str().unwrap()}),
    );
    assert_eq!(mcp_browsers["ok"], true);
    assert!(
        mcp_browsers["data"]["browser_summary"]["installed_families"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("Brave"))
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&data);
}

// ============================================================================
// Issue 5: Multi-Factor Recommendations (Keep / Review / ConsiderClosing)
// & Separate Human-Gated Force-End Safety Matrix + Real Disposable Child Test
// ============================================================================

#[test]
fn v334_multifactor_recommendations_never_flag_high_ram_alone() {
    use RustyScan::memory_core::{
        accounting::MemoryAccountingEngine, cleanup::CloseContext, model::*,
        recommendations::evaluate_process_recommendation,
    };

    let mut acct = MemoryAccountingEngine::new(300);
    let sys = SystemMemoryRaw {
        timestamp_unix_ms: 1_765_000_000_000,
        monotonic_ms: 10_000,
        installed_physical_bytes: Some(16 * GIB),
        usable_physical_bytes: 16 * GIB,
        available_physical_bytes: 4 * GIB,
        commit_current_bytes: Some(12 * GIB),
        commit_limit_bytes: Some(24 * GIB),
        commit_peak_bytes: Some(13 * GIB),
        system_cache_bytes: Some(GIB),
        total_paged_pool_bytes: Some(500 * MIB),
        nonpaged_pool_bytes: Some(250 * MIB),
        perf: PerfCountersRaw::default(),
    };
    let breakdown = acct.ingest(&sys, &[]);
    let ctx = CloseContext {
        current_pid: 4242,
        current_session_id: 1,
        current_is_elevated: false,
    };

    let base_row = |pid: u32, name: &str| FlatProcessRow {
        identity: Some(ProcessIdentity {
            pid,
            create_time_100ns: 1000,
        }),
        pid,
        parent_pid: 4,
        name: name.into(),
        parent_status: ParentLinkStatus::Root,
        age_secs: Some(600),
        private_ws_bytes: Some(4 * GIB),
        private_ws_is_estimate: false,
        total_ws_bytes: Some(4 * GIB + 100 * MIB),
        private_commit_bytes: Some(4 * GIB + 200 * MIB),
        cpu_pct: Some(12.0),
        private_ws_delta_bytes: Some(0),
        session_id: Some(1),
        has_visible_window: true,
        window_title: Some("Project - Active Editor".into()),
        is_elevated: Some(false),
        is_protected: false,
        is_service: false,
        access_denied: false,
        image_path: None,
        child_pids: vec![],
        tree_depth: 0,
        publisher: None,
        publisher_verified: false,
        io_read_bytes_per_sec: None,
        io_write_bytes_per_sec: None,
        io_bytes_per_sec: None,
        gpu_pct: None,
        gpu_dedicated_bytes: None,
        sustained_cpu_pct: Some(12.0),
        sustained_private_ws_bytes: Some(4 * GIB),
        sustained_high_secs: 120,
        peak_cpu_pct: Some(18.0),
        peak_private_ws_bytes: Some(4 * GIB),
        is_current_user: Some(true),
        owner_id: Some("S-1-5-21-1000".into()),
        is_rustyscan_worker: false,
        is_short_lived_build_tool: false,
        browser_attribution: None,
        recommendation: None,
    };

    // 1. Active visible user app using 4 GiB RAM MUST be Keep (high RAM alone != ConsiderClosing!)
    let active_editor = base_row(500, "code_editor.exe");
    let rec_editor = evaluate_process_recommendation(&active_editor, &breakdown, &[], &ctx);
    assert_eq!(
        rec_editor.verdict,
        RecommendationVerdict::Keep,
        "Active visible 4 GiB app must NOT be ConsiderClosing: {:?}",
        rec_editor
    );

    // 2. Active short-lived build tool using 2 GiB RAM + high CPU MUST be Keep
    let mut build_row = base_row(501, "rustc.exe");
    build_row.has_visible_window = false;
    build_row.window_title = None;
    build_row.is_short_lived_build_tool = true;
    build_row.private_ws_bytes = Some(2 * GIB);
    build_row.cpu_pct = Some(65.0);
    build_row.sustained_cpu_pct = Some(60.0);
    let rec_build = evaluate_process_recommendation(&build_row, &breakdown, &[], &ctx);
    assert_eq!(rec_build.verdict, RecommendationVerdict::Keep);

    // 3. Shared browser GPU process MUST be Keep
    let mut gpu_row = base_row(502, "brave.exe");
    gpu_row.has_visible_window = false;
    gpu_row.browser_attribution = Some(BrowserProcessAttribution {
        browser_family: "Brave".into(),
        role: BrowserProcessRole::Gpu,
        utility_sub_service: None,
        profile_dir: None,
        profile_display_name: None,
        profile_scope: ProfileAttributionScope::SharedAcrossProfiles,
        extension_name: None,
        tab_titles: vec![],
        verified_tab_ids: vec![],
        is_shared_or_unknown: true,
        evidence_note: "Shared GPU process".into(),
    });
    let rec_gpu = evaluate_process_recommendation(&gpu_row, &breakdown, &[], &ctx);
    assert_eq!(rec_gpu.verdict, RecommendationVerdict::Keep);

    // 4. Abandoned idle background helper whose parent exited + finding -> ConsiderClosing
    let mut abandoned = base_row(503, "orphan_helper.exe");
    abandoned.has_visible_window = false;
    abandoned.window_title = None;
    abandoned.private_ws_bytes = Some(600 * MIB);
    abandoned.sustained_private_ws_bytes = Some(600 * MIB);
    abandoned.cpu_pct = Some(0.0);
    abandoned.sustained_cpu_pct = Some(0.0);
    abandoned.parent_status = ParentLinkStatus::ExitedParent {
        parent_pid: 400,
        parent_name: "launcher.exe".into(),
        exited_at_ms: 1_000,
    };
    let finding = MemoryFinding {
        key: "abandoned:503:1000".into(),
        kind: FindingKind::PossibleAbandonedWorker,
        pid: 503,
        create_time_100ns: 1000,
        process_name: "orphan_helper.exe".into(),
        confidence: Confidence::High,
        observed_duration_secs: 300,
        private_ws_bytes: 600 * MIB,
        growth_bytes: Some(0),
        evidence: "Parent exited 300s ago while helper stayed idle".into(),
        recommendation: "Review before closing".into(),
    };
    let rec_abandoned = evaluate_process_recommendation(&abandoned, &breakdown, &[finding], &ctx);
    assert_eq!(
        rec_abandoned.verdict,
        RecommendationVerdict::ConsiderClosing,
        "Abandoned idle helper with exited parent should be ConsiderClosing: {:?}",
        rec_abandoned
    );
    assert!(rec_abandoned.factors.len() >= 2);
}

#[test]
fn v334_force_end_safety_matrix_no_agent_bypass_and_disposable_child_termination() {
    use RustyScan::memory_core::{
        cleanup::CloseContext, model::*, recommendations::evaluate_force_end_eligibility,
    };

    let ctx_close = CloseContext {
        current_pid: 4242,
        current_session_id: 1,
        current_is_elevated: false,
    };

    let make_row = |pid: u32, name: &str| FlatProcessRow {
        identity: Some(ProcessIdentity {
            pid,
            create_time_100ns: 5555,
        }),
        pid,
        parent_pid: 4,
        name: name.into(),
        parent_status: ParentLinkStatus::Root,
        age_secs: Some(60),
        private_ws_bytes: Some(64 * MIB),
        private_ws_is_estimate: false,
        total_ws_bytes: Some(80 * MIB),
        private_commit_bytes: Some(70 * MIB),
        cpu_pct: Some(0.1),
        private_ws_delta_bytes: Some(0),
        session_id: Some(1),
        has_visible_window: false,
        window_title: None,
        is_elevated: Some(false),
        is_protected: false,
        is_service: false,
        access_denied: false,
        image_path: None,
        child_pids: vec![],
        tree_depth: 0,
        publisher: None,
        publisher_verified: false,
        io_read_bytes_per_sec: None,
        io_write_bytes_per_sec: None,
        io_bytes_per_sec: None,
        gpu_pct: None,
        gpu_dedicated_bytes: None,
        sustained_cpu_pct: Some(0.1),
        sustained_private_ws_bytes: Some(64 * MIB),
        sustained_high_secs: 0,
        peak_cpu_pct: Some(0.1),
        peak_private_ws_bytes: Some(64 * MIB),
        is_current_user: Some(true),
        owner_id: Some("S-1-5-21-1000".into()),
        is_rustyscan_worker: false,
        is_short_lived_build_tool: false,
        browser_attribution: None,
        recommendation: None,
    };

    // 1. Complete refusal matrix
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(4, "System"), &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SystemOrCritical,
            ..
        }
    ));
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(120, "csrss.exe"), &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SystemOrCritical,
            ..
        }
    ));
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(121, "MsMpEng.exe"), &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SecurityOrAntivirus,
            ..
        }
    ));
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(122, "svchost.exe"), &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ServiceHost,
            ..
        }
    ));
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(4242, "RustyScan.exe"), &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SelfProcess,
            ..
        }
    ));

    let mut prot = make_row(123, "protected.exe");
    prot.is_protected = true;
    assert!(matches!(
        evaluate_force_end_eligibility(&prot, &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ProtectedProcess,
            ..
        }
    ));

    let mut elev = make_row(124, "elevated.exe");
    elev.is_elevated = Some(true);
    assert!(matches!(
        evaluate_force_end_eligibility(&elev, &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ElevatedNoEscalation,
            ..
        }
    ));

    let mut other_user = make_row(125, "other.exe");
    other_user.is_current_user = Some(false);
    assert!(matches!(
        evaluate_force_end_eligibility(&other_user, &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::OtherUserOrSession,
            ..
        }
    ));

    let mut shared_browser = make_row(126, "brave.exe");
    shared_browser.browser_attribution = Some(BrowserProcessAttribution {
        browser_family: "Brave".into(),
        role: BrowserProcessRole::Gpu,
        utility_sub_service: None,
        profile_dir: None,
        profile_display_name: None,
        profile_scope: ProfileAttributionScope::SharedAcrossProfiles,
        extension_name: None,
        tab_titles: vec![],
        verified_tab_ids: vec![],
        is_shared_or_unknown: true,
        evidence_note: "Shared GPU".into(),
    });
    assert!(matches!(
        evaluate_force_end_eligibility(&shared_browser, &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SharedOrUnknownBrowser,
            ..
        }
    ));

    let mut missing_id = make_row(127, "user_worker.exe");
    missing_id.identity = None;
    assert!(matches!(
        evaluate_force_end_eligibility(&missing_id, &ctx_close),
        ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::MissingOrUnverifiedIdentity,
            ..
        }
    ));

    // Ordinary current-user disposable process IS eligible with warning
    assert!(matches!(
        evaluate_force_end_eligibility(&make_row(128, "disposable_worker.exe"), &ctx_close),
        ForceEndEligibility::Eligible { .. }
    ));

    // 2. End-to-end test with a REAL disposable child process (only our own spawned child!)
    let data = fresh_temp_dir("force_end_child_data");
    enable_agent(&data);
    let ctx = CommandContext::new_isolated(data.clone(), "v334-force-end", "test");

    #[cfg(unix)]
    let mut child = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn disposable sleep child");
    #[cfg(windows)]
    let mut child = Command::new("cmd")
        .args(["/C", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .expect("spawn disposable child");

    let child_pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(120));

    // Plan force-end via headless agent_core
    let plan_resp = execute_command(&ctx, "memory.plan_force_end", &json!({"pid": child_pid}));
    // On elevated Windows runners the child inherits elevation. Its refusal is mandatory.
    // Windows CI separately exercises the entire approved path with a standard user token.
    #[cfg(windows)]
    if RustyScan::native_collectors::win_native::current_session_and_elevation().1 {
        assert!(std::env::var_os("RUSTYSCAN_REQUIRE_STANDARD_USER").is_none());
        assert!(!plan_resp.ok);
        let error = plan_resp.error.unwrap();
        assert_eq!(error.code, "ERR_FORCE_END_REFUSED");
        assert!(error.message.contains("ElevatedNoEscalation"));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = fs::remove_dir_all(&data);
        return;
    }
    assert!(
        plan_resp.ok,
        "Planning force-end on disposable child PID {child_pid} should succeed: {:?}",
        plan_resp.error
    );
    let plan_obj = &plan_resp.data.as_ref().unwrap()["plan"];
    let plan_id = plan_obj["plan_id"].as_str().unwrap().to_string();
    assert_eq!(plan_obj["action"], "memory.force_end_process");
    let real_ct = plan_obj["params"]["target"]["create_time_100ns"]
        .as_u64()
        .expect("target create_time_100ns");

    // Stale expected_create_time_100ns MUST be rejected at plan time!
    let stale_plan_resp = execute_command(
        &ctx,
        "memory.plan_force_end",
        &json!({"pid": child_pid, "expected_create_time_100ns": real_ct.wrapping_add(99_999)}),
    );
    assert!(!stale_plan_resp.ok);
    assert_eq!(
        stale_plan_resp.error.as_ref().unwrap().code,
        "ERR_STALE_TARGET"
    );

    // Agent MUST NOT be able to self-approve force-end!
    let self_approve = execute_command(&ctx, "plans.approve", &json!({"plan_id": plan_id}));
    assert!(!self_approve.ok);
    assert_eq!(
        self_approve.error.as_ref().unwrap().code,
        "ERR_HUMAN_APPROVAL_REQUIRED"
    );
    // Child MUST still be alive!
    assert!(
        child.try_wait().unwrap().is_none(),
        "Disposable child must still be alive after blocked agent approval"
    );

    // Inject a forged plan with wrong create_time_100ns -> live recheck on human execution MUST abort!
    let mut plans = load_plans(&data);
    let mut stale_exec_plan = plans.iter().find(|p| p.plan_id == plan_id).unwrap().clone();
    stale_exec_plan.plan_id = "plan-stale-ct-check".into();
    stale_exec_plan.params["target"]["create_time_100ns"] = json!(real_ct.wrapping_add(77_777));
    plans.push(stale_exec_plan);
    save_plans(&data, &plans).unwrap();

    let stale_exec = human_approve_and_execute_plan(&data, "plan-stale-ct-check").unwrap();
    let stale_outcome = stale_exec
        .execution_result
        .as_ref()
        .and_then(|r| r["outcome"].as_str())
        .unwrap_or("");
    assert_eq!(
        stale_outcome, "IdentityOrOwnerChangedAborted",
        "Stale create_time must abort live force-end: {:?}",
        stale_exec.execution_result
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "Child must remain alive after IdentityOrOwnerChangedAborted"
    );

    // Now execute the genuine human-approved plan -> child terminates cleanly!
    let real_exec = human_approve_and_execute_plan(&data, &plan_id).unwrap();
    assert_eq!(real_exec.status, PlanStatus::Executed);
    let real_outcome = real_exec
        .execution_result
        .as_ref()
        .and_then(|r| r["outcome"].as_str())
        .unwrap_or("");
    assert_eq!(
        real_outcome, "Terminated",
        "Genuine human-approved force-end must terminate disposable child: {:?}",
        real_exec.execution_result
    );

    let status = child.wait().expect("reap terminated child");
    assert!(
        !status.success(),
        "Force-ended child should exit non-zero/signaled"
    );

    // In-process self-PID force-end must refuse cleanly
    let self_ref = execute_command(
        &ctx,
        "memory.plan_force_end",
        &json!({"pid": std::process::id()}),
    );
    assert!(!self_ref.ok);
    assert_eq!(
        self_ref.error.as_ref().unwrap().code,
        "ERR_FORCE_END_REFUSED"
    );

    // CLI system-PID (PID 1 / PID 4) force-end must refuse cleanly
    #[cfg(unix)]
    let sys_pid_str = "1";
    #[cfg(windows)]
    let sys_pid_str = "4";
    let (cli_code, cli_val, _) = run_ctl_json(
        &data,
        &["memory", "plan-force-end", "--pid", sys_pid_str, "--json"],
    );
    assert_ne!(
        cli_code, 0,
        "System PID force-end must exit non-zero: {cli_val}"
    );
    assert_eq!(cli_val["ok"], false);
    assert_eq!(cli_val["error"]["code"], "ERR_FORCE_END_REFUSED");

    let _ = fs::remove_dir_all(&data);
}
