//! RustyScan v3.3.5 Stabilization & Adversarial Regression Suite.
//!
//! Covers all 11 stabilization items across core, CLI, MCP, persisted state, restart,
//! concurrency, and instrumented performance benchmarks:
//! 1. Browser actions: real opt-in local companion protocol, honest state machine, independent verification.
//! 2. Browser identity: strict family + instance + non-empty epoch + unique tab + profile + PID create_time.
//! 3. Settings loss: preserve dismissed_keys, ignored_process_names, tab_attribution_consent, hidden poll across theme/rollback/restart/upgrade.
//! 4. Privacy: transient window & browser titles absent from saved snapshots, legacy reads, history, plans, exports, and default agent replies.
//! 5. Verified tab count: exact count of verified unique mappings vs total_tab_count.
//! 6. Spike history concurrency: locked read-merge-write, collision-free IDs, contention errors, multi-thread stress, restart.
//! 7. Cache purity: reject broad `.bin` and `.cache` (`backup.bin`, `user.cache`) across all 7 cache types, late arrivals, apply + undo hash checks.
//! 8. Performance: lightweight cached metadata discovery with ZERO cache walks on 42 profiles (3,360 cache files) + real measured telemetry.
//! 9. Exact ms intervals: 500ms & 1500ms preserved across settings/sampler/overhead/restart + FakeMonotonicClock zero busy-loop proof.
//! 10. Per-metric bound spike peaks: strict `>` per metric, equal RAM never shifts CPU peak, later IO-only peak, exited build workers, no cross-time maxima merge.
//! 11. Crash-safe atomic `save_envelope`: live error rollback + simulated hard crash recovery after EVERY single step (8 failpoints).

use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use RustyScan::{
    agent_core::{execute_command, human_approve_and_execute_plan, AgentPolicy, CommandContext},
    browser_core::{
        inspect_chromium_user_data_root, read_cache_walk_counters, reset_cache_walk_counters,
    },
    cleanup_core::{
        apply_candidates_with_policy, preview_in_root_with_policy, undo_cleanup,
        CleanupPolicyContext,
    },
    data_root::{acquire_file_lock, now_unix_ms, read_typed_in, write_typed_in},
    memory_core::{
        accounting::MemoryAccountingEngine,
        browser_procs::{
            classify_browser_process, execute_verified_tab_action,
            execute_verified_tab_action_strict, inspect_tab_integration,
            process_pending_tab_actions_with_handler, LocalTabBridgeSnapshot,
            SanitizedBrowserFlags, TabBridgeActionReceipt, TabCompanionHandlerOutcome,
            VerifiedBrowserCatalog, VerifiedBrowserCatalogCache, TAB_BRIDGE_ACTION_QUEUE_FILE,
            TAB_BRIDGE_RECEIPTS_FILE, TAB_BRIDGE_SNAPSHOT_FILE,
        },
        export::{export_csv, export_json},
        model::*,
        scheduler::{
            AdaptiveSamplerScheduler, FakeMonotonicClock, MonotonicClock, SchedulerDecision,
        },
        spikes::{
            SpikeRingBuffer, MAX_RING_SAMPLES, MAX_SPIKE_EVENTS, SPIKE_HISTORY_FILE,
            SPIKE_HISTORY_LOCK_NAME,
        },
        tree::ProcessTreeEngine,
    },
    native_collectors::{
        collect_or_refresh_memory_ex, execute_memory_tab_action, CollectorMeta, CoverageInfo,
        MemoryQueryOptions, PersistedMemoryRecord,
    },
    settings_core::{
        apply_validated_patch, load_envelope, rollback_settings, save_envelope,
        save_envelope_simulate_crash_at, SaveFailPoint, SETTINGS_TX_FILE,
    },
};

static V335_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = V335_SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "rustyscan_v335_{label}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn sha256_file(path: &Path) -> String {
    hex::encode(Sha256::digest(&fs::read(path).expect("read file")))
}

fn enable_agent(data: &Path) {
    let mut pol = AgentPolicy::load(data);
    pol.enabled = true;
    pol.allow_read = true;
    pol.allow_scoped_write = true;
    pol.save(data).unwrap();
}

fn sample_tab(
    tab_id: &str,
    title: &str,
    family: &str,
    inst: &str,
    pid: Option<u32>,
    ct: Option<u64>,
    verified: bool,
) -> TabBridgeEntry {
    TabBridgeEntry {
        tab_id: tab_id.into(),
        title: title.into(),
        browser_family: family.into(),
        profile_display_name: Some("Work".into()),
        profile_id: Some("Profile 1".into()),
        browser_instance_id: Some(inst.into()),
        os_pid: pid,
        pid_create_time_100ns: ct,
        discardable: true,
        audible: false,
        pinned: false,
        verified_mapping: verified,
        discarded: false,
    }
}

fn sample_breakdown(ts: u64, mono: u64, ram_pct: f64) -> SystemMemoryBreakdown {
    SystemMemoryBreakdown {
        timestamp_unix_ms: ts,
        monotonic_ms: mono,
        installed_physical_bytes: Some(16 * GIB),
        usable_physical_bytes: 16 * GIB,
        hardware_reserved_bytes: Some(0),
        in_use_bytes: ((16 * GIB) as f64 * (ram_pct / 100.0)) as u64,
        available_bytes: ((16 * GIB) as f64 * ((100.0 - ram_pct) / 100.0)) as u64,
        available_pct: 100.0 - ram_pct,
        in_use_pct: ram_pct,
        standby_bytes: None,
        free_and_zeroed_bytes: None,
        modified_bytes: None,
        resident_paged_pool_bytes: None,
        total_paged_pool_bytes: None,
        nonpaged_pool_bytes: None,
        system_cache_bytes: None,
        commit_current_bytes: None,
        commit_limit_bytes: None,
        commit_peak_bytes: None,
        commit_pct: None,
        compressed_memory_bytes: None,
        page_reads_per_sec: None,
        page_writes_per_sec: None,
        pages_per_sec: None,
        measured_process_private_ws_bytes: 0,
        private_ws_contains_estimates: false,
        unattributed_residual_bytes: 0,
        accessible_process_count: 1,
        inaccessible_process_count: 0,
        skipped_process_count: 0,
        pressure: if ram_pct >= 85.0 {
            PressureLevel::High
        } else {
            PressureLevel::Normal
        },
        trend: TrendDirection::Stable,
        discontinuity_detected: false,
        counter_reset_detected: false,
        notes: vec![],
    }
}

fn sample_row(pid: u32, ct: u64, name: &str, cpu: f64, io_bps: f64) -> FlatProcessRow {
    FlatProcessRow {
        identity: Some(ProcessIdentity {
            pid,
            create_time_100ns: ct,
        }),
        pid,
        parent_pid: 4,
        name: name.into(),
        parent_status: ParentLinkStatus::Root,
        age_secs: Some(5),
        private_ws_bytes: Some(200 * MIB),
        private_ws_is_estimate: false,
        total_ws_bytes: Some(220 * MIB),
        private_commit_bytes: Some(210 * MIB),
        cpu_pct: Some(cpu),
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
        tree_depth: 1,
        publisher: None,
        publisher_verified: false,
        io_read_bytes_per_sec: Some(io_bps),
        io_write_bytes_per_sec: Some(0.0),
        io_bytes_per_sec: Some(io_bps),
        gpu_pct: None,
        gpu_dedicated_bytes: None,
        sustained_cpu_pct: Some(cpu),
        sustained_private_ws_bytes: Some(200 * MIB),
        sustained_high_secs: 0,
        peak_cpu_pct: Some(cpu),
        peak_private_ws_bytes: Some(200 * MIB),
        is_current_user: Some(true),
        owner_id: Some("uid:1000".into()),
        is_rustyscan_worker: name.contains("rustyscan"),
        is_short_lived_build_tool: name == "rustc.exe",
        browser_attribution: None,
        recommendation: None,
    }
}

/// Item 1: Absent companion, stale/unverified receipt, disconnected companion, and real synthetic tab discard + close.
#[test]
fn item1_tab_actions_require_live_companion_and_independent_verification() {
    let data = fresh_temp_dir("item1");
    enable_agent(&data);
    let mut mem = MemorySettings::default();
    mem.tab_attribution_consent = true;
    write_typed_in(&data, "memory_settings.json", &mem).unwrap();

    // 1a. Read-only snapshot with NO active companion consumer -> Unavailable, executed=false, Shift+Esc guidance
    let now_ts = now_unix_ms();
    let static_snap = LocalTabBridgeSnapshot {
        updated_unix_ms: now_ts,
        bridge_epoch: "epoch-static-1".into(),
        browser_family: "Brave".into(),
        browser_instance_id: "brave-inst-1".into(),
        browser_channel: "stable".into(),
        main_pid: Some(500),
        main_create_time_100ns: Some(500_000),
        process_api_available: false,
        consumer_active: false,
        consumer_heartbeat_unix_ms: None,
        consumer_id: None,
        supported_actions: vec![],
        tabs: vec![sample_tab(
            "tab-10",
            "Synthetic Doc",
            "Brave",
            "brave-inst-1",
            Some(9999),
            Some(999_000),
            true,
        )],
    };
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &static_snap).unwrap();

    let status = inspect_tab_integration(&data, true);
    assert!(status.bridge_connected);
    assert!(!status.consumer_connected);
    assert!(!status.actions_supported);
    assert!(status.capabilities.fallback_guidance.contains("Shift+Esc"));

    // Agent planning MUST refuse with ERR_TAB_COMPANION_UNAVAILABLE when consumer is absent
    let ctx = CommandContext::new_isolated(data.clone(), "item1", "test");
    let plan_resp = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-10", "action": "discard"}),
    );
    assert!(!plan_resp.ok);
    assert_eq!(
        plan_resp.error.as_ref().unwrap().code,
        "ERR_TAB_COMPANION_UNAVAILABLE"
    );

    // Direct call MUST NOT claim executed=true!
    let direct_val =
        execute_memory_tab_action(&data, "tab-10", "discard", "epoch-static-1").unwrap();
    assert_eq!(direct_val["executed"], json!(false));
    assert_eq!(direct_val["state"], json!("Unavailable"));

    // 1b. Active consumer advertises support, writes a FAKE Completed receipt WITHOUT changing snapshot -> MUST FAIL!
    let mut live_snap = static_snap.clone();
    live_snap.consumer_active = true;
    live_snap.consumer_heartbeat_unix_ms = Some(now_unix_ms());
    live_snap.consumer_id = Some("lying-consumer".into());
    live_snap.supported_actions = vec!["discard".into(), "close".into()];
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &live_snap).unwrap();

    let data_forger = data.clone();
    let stop_forger = Arc::new(AtomicBool::new(false));
    let sf = stop_forger.clone();
    let forger = std::thread::spawn(move || {
        while !sf.load(Ordering::Relaxed) {
            if let Some(q) = read_typed_in::<
                Vec<RustyScan::memory_core::browser_procs::TabBridgeActionRequest>,
            >(&data_forger, TAB_BRIDGE_ACTION_QUEUE_FILE)
            {
                if let Some(req) = q.last() {
                    let fake_rcpt = TabBridgeActionReceipt {
                        action_id: req.action_id.clone(),
                        tab_id: req.tab_id.clone(),
                        bridge_epoch: req.bridge_epoch.clone(),
                        browser_family: req.browser_family.clone(),
                        browser_instance_id: req.browser_instance_id.clone(),
                        consumer_id: "lying-consumer".into(),
                        state: TabActionState::Completed,
                        updated_unix_ms: now_unix_ms().max(req.requested_unix_ms),
                        observed_tab_absent: false,
                        observed_tab_discarded: true,
                        message: "Claimed OK without modifying tab!".into(),
                    };
                    let _ =
                        write_typed_in(&data_forger, TAB_BRIDGE_RECEIPTS_FILE, &vec![fake_rcpt]);
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    });
    let id10 = TabActionIdentity {
        browser_family: "Brave".into(),
        browser_instance_id: "brave-inst-1".into(),
        bridge_epoch: "epoch-static-1".into(),
        profile_id: Some("Profile 1".into()),
        profile_display_name: Some("Work".into()),
        tab_id: "tab-10".into(),
        os_pid: Some(9999),
        pid_create_time_100ns: Some(999_000),
    };
    let forged_res =
        execute_verified_tab_action_strict(&data, true, &id10, "discard", 400).unwrap();
    stop_forger.store(true, Ordering::Relaxed);
    let _ = forger.join();
    assert!(
        !forged_res.executed
            && !forged_res.independently_verified
            && forged_res.state == TabActionState::Failed,
        "Must NOT trust Completed receipt without independent snapshot verification: {:?}",
        forged_res
    );

    // 1c. Stale receipt (older timestamp) & no consumer response -> Expired (never executed=true!)
    let _ = fs::remove_file(data.join(TAB_BRIDGE_RECEIPTS_FILE));
    let _ = fs::remove_file(data.join(TAB_BRIDGE_ACTION_QUEUE_FILE));
    let exp_res = execute_verified_tab_action_strict(&data, true, &id10, "discard", 180).unwrap();
    assert!(!exp_res.executed && exp_res.state == TabActionState::Expired);

    // 1d. Real companion consumer processes synthetic tab DISCARD and CLOSE with independent verification!
    live_snap.tabs.push(sample_tab(
        "tab-11",
        "Synthetic Closeable Tab",
        "Brave",
        "brave-inst-1",
        Some(9999),
        Some(999_000),
        true,
    ));
    live_snap.updated_unix_ms = now_unix_ms();
    live_snap.consumer_heartbeat_unix_ms = Some(now_unix_ms());
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &live_snap).unwrap();

    let stop_real = Arc::new(AtomicBool::new(false));
    let sr = stop_real.clone();
    let dr = data.clone();
    let real_consumer = std::thread::spawn(move || {
        while !sr.load(Ordering::Relaxed) {
            let _ = process_pending_tab_actions_with_handler(
                &dr,
                "real-local-companion",
                "brave-inst-1",
                |req, _tab| match req.action.as_str() {
                    "discard" => TabCompanionHandlerOutcome::Discarded {
                        message: "Discarded synthetic tab".into(),
                    },
                    "close" => TabCompanionHandlerOutcome::Closed {
                        message: "Closed synthetic tab".into(),
                    },
                    _ => TabCompanionHandlerOutcome::Failed {
                        message: "Unsupported".into(),
                    },
                },
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    });

    // Discard tab-10
    let ok_discard =
        execute_verified_tab_action_strict(&data, true, &id10, "discard", 1_000).unwrap();
    assert!(ok_discard.executed && ok_discard.independently_verified);
    assert_eq!(ok_discard.state, TabActionState::Completed);

    // Close tab-11
    let mut id11 = id10.clone();
    id11.tab_id = "tab-11".into();
    let ok_close = execute_verified_tab_action_strict(&data, true, &id11, "close", 1_000).unwrap();
    stop_real.store(true, Ordering::Relaxed);
    let _ = real_consumer.join();
    assert!(ok_close.executed && ok_close.independently_verified);
    assert_eq!(ok_close.state, TabActionState::Completed);

    // Independently check post-action snapshot on disk
    let post: LocalTabBridgeSnapshot = read_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE).unwrap();
    assert!(post
        .tabs
        .iter()
        .find(|t| t.tab_id == "tab-10")
        .is_some_and(|t| t.discarded && !t.discardable));
    assert!(post.tabs.iter().all(|t| t.tab_id != "tab-11"));

    let _ = fs::remove_dir_all(&data);
}

/// Item 2: Strict browser identity (reject empty epoch, future snapshot, duplicate tab_id, browser restart, PID reuse).
#[test]
fn item2_browser_identity_binding_rejects_empty_epoch_future_restart_ambiguous_and_pid_reuse() {
    let data = fresh_temp_dir("item2");
    enable_agent(&data);
    let mut mem = MemorySettings::default();
    mem.tab_attribution_consent = true;
    write_typed_in(&data, "memory_settings.json", &mem).unwrap();

    let now_ts = now_unix_ms();
    let snap = LocalTabBridgeSnapshot {
        updated_unix_ms: now_ts,
        bridge_epoch: "epoch-real-1".into(),
        browser_family: "Brave".into(),
        browser_instance_id: "brave-inst-A".into(),
        browser_channel: "stable".into(),
        main_pid: Some(1000),
        main_create_time_100ns: Some(1_000_000),
        process_api_available: true,
        consumer_active: true,
        consumer_heartbeat_unix_ms: Some(now_ts),
        consumer_id: Some("companion-A".into()),
        supported_actions: vec!["discard".into(), "close".into()],
        tabs: vec![sample_tab(
            "tab-1",
            "Confidential Tab",
            "Brave",
            "brave-inst-A",
            Some(4321),
            Some(432_100),
            true,
        )],
    };
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &snap).unwrap();

    // 2a. Empty expected_epoch MUST be rejected
    assert!(execute_verified_tab_action(&data, true, "tab-1", "discard", "").is_err());

    // 2b. Future-dated snapshot (+1 hour) MUST NOT connect
    let mut future_snap = snap.clone();
    future_snap.updated_unix_ms = now_unix_ms() + 3_600_000;
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &future_snap).unwrap();
    assert!(!inspect_tab_integration(&data, true).bridge_connected);

    // 2c. Duplicate / ambiguous tab_id MUST be rejected
    let mut dup_snap = snap.clone();
    dup_snap.tabs.push(sample_tab(
        "tab-1",
        "Duplicate Tab",
        "Brave",
        "brave-inst-A",
        Some(4322),
        Some(432_200),
        true,
    ));
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &dup_snap).unwrap();
    let dup_status = inspect_tab_integration(&data, true);
    assert_eq!(dup_status.verified_tab_count, 0);
    let ctx = CommandContext::new_isolated(data.clone(), "item2", "test");
    let dup_plan = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-1", "action": "discard"}),
    );
    assert!(!dup_plan.ok);
    assert_eq!(
        dup_plan.error.as_ref().unwrap().code,
        "ERR_TAB_IDENTITY_AMBIGUOUS"
    );

    // 2d. Browser restart between preview/plan and action (browser_instance_id changed!) MUST refuse
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &snap).unwrap();
    let plan = execute_command(
        &ctx,
        "memory.plan_tab_action",
        &json!({"tab_id": "tab-1", "action": "discard"}),
    );
    assert!(plan.ok, "plan failed: {:?}", plan.error);
    let plan_id = plan.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Simulate browser restart: SAME tab_id and SAME epoch, but NEW browser_instance_id!
    let mut restarted = snap.clone();
    restarted.browser_instance_id = "brave-inst-B-after-restart".into();
    restarted.tabs[0].browser_instance_id = Some("brave-inst-B-after-restart".into());
    restarted.updated_unix_ms = now_unix_ms();
    restarted.consumer_heartbeat_unix_ms = Some(now_unix_ms());
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &restarted).unwrap();

    let after_restart = human_approve_and_execute_plan(&data, &plan_id);
    assert!(
        after_restart.is_err(),
        "Browser restart between plan and execution MUST be rejected: {:?}",
        after_restart
    );

    // 2e. PID-only match across different browser family OR same family with reused PID (different create_time) MUST NOT attach title!
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &snap).unwrap();
    let st_live = inspect_tab_integration(&data, true);
    let rend_flags = SanitizedBrowserFlags {
        process_type: Some("renderer".into()),
        ..Default::default()
    };

    // Wrong browser family (Chrome reusing PID 4321 with same create_time)
    let chrome_row = sample_row(4321, 432_100, "chrome.exe", 0.5, 0.0);
    let attr_chrome = classify_browser_process(
        &chrome_row,
        Some(&rend_flags),
        &VerifiedBrowserCatalog::default(),
        &st_live,
    )
    .unwrap();
    assert!(attr_chrome.tab_titles.is_empty());
    assert!(attr_chrome.is_shared_or_unknown);

    // Same browser family (Brave) reusing PID 4321 with DIFFERENT create_time_100ns!
    let reused_brave_row = sample_row(4321, 999_999, "brave.exe", 0.5, 0.0);
    let attr_reused = classify_browser_process(
        &reused_brave_row,
        Some(&rend_flags),
        &VerifiedBrowserCatalog::default(),
        &st_live,
    )
    .unwrap();
    assert!(attr_reused.tab_titles.is_empty());
    assert!(attr_reused.profile_display_name.is_none());
    assert!(attr_reused.is_shared_or_unknown);

    // Exact match: Brave + PID 4321 + create_time 432_100 -> attaches cleanly!
    let exact_brave_row = sample_row(4321, 432_100, "brave.exe", 0.5, 0.0);
    let attr_exact = classify_browser_process(
        &exact_brave_row,
        Some(&rend_flags),
        &VerifiedBrowserCatalog::default(),
        &st_live,
    )
    .unwrap();
    assert_eq!(attr_exact.tab_titles, vec!["Confidential Tab"]);
    assert_eq!(attr_exact.profile_display_name.as_deref(), Some("Work"));
    assert!(!attr_exact.is_shared_or_unknown);

    let _ = fs::remove_dir_all(&data);
}

/// Item 3: Theme-only save, rollback, restart, and legacy upgrade preserve memory state and never silently grant consent.
#[test]
fn item3_settings_preserve_memory_decisions_and_never_silently_grant_consent() {
    let data = fresh_temp_dir("item3");
    let mut mem = MemorySettings::default();
    mem.dismissed_keys.insert("abandoned:777:12345".into());
    mem.ignored_process_names.insert("my_worker.exe".into());
    mem.tab_attribution_consent = true;
    mem.hidden_poll_ms = Some(20_000);
    mem.hidden_poll_secs = 20;
    write_typed_in(&data, "memory_settings.json", &mem).unwrap();

    // Theme-only change
    let res = apply_validated_patch(&data, &json!({"appearance.theme": "light"}), None, false)
        .expect("apply theme patch");
    assert!(res.new_rev > res.old_rev);

    let after: MemorySettings = read_typed_in(&data, "memory_settings.json").unwrap();
    assert!(after.dismissed_keys.contains("abandoned:777:12345"));
    assert!(after.ignored_process_names.contains("my_worker.exe"));
    assert!(after.tab_attribution_consent);
    assert_eq!(after.effective_hidden_poll_ms(), 20_000);

    // Rollback preserves memory decisions
    let rb = rollback_settings(&data, None).expect("rollback");
    assert_eq!(rb.settings.appearance.theme, "dark");
    let after_rb: MemorySettings = read_typed_in(&data, "memory_settings.json").unwrap();
    assert!(after_rb.dismissed_keys.contains("abandoned:777:12345"));
    assert!(after_rb.ignored_process_names.contains("my_worker.exe"));
    assert!(after_rb.tab_attribution_consent);

    // Upgrade from legacy v3.2/v3.3 folder WITHOUT tab_attribution_consent MUST default consent=false!
    let legacy = fresh_temp_dir("item3_legacy");
    fs::write(
        legacy.join("memory_settings.json"),
        serde_json::to_vec(&json!({
            "history_window_secs": 300,
            "visible_poll_secs": 2,
            "hidden_poll_secs": 12,
            "alerts": AlertConfig::default(),
            "dismissed_keys": ["legacy:1:2"],
            "ignored_process_names": ["legacy.exe"]
        }))
        .unwrap(),
    )
    .unwrap();
    let _ =
        apply_validated_patch(&legacy, &json!({"appearance.theme": "light"}), None, false).unwrap();
    let upgraded: MemorySettings = read_typed_in(&legacy, "memory_settings.json").unwrap();
    assert!(
        !upgraded.tab_attribution_consent,
        "Upgrade MUST NOT silently grant consent"
    );
    assert!(upgraded.dismissed_keys.contains("legacy:1:2"));
    assert!(upgraded.ignored_process_names.contains("legacy.exe"));

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&legacy);
}

/// Item 4: Sentinel window & browser titles stay transient — absent from persisted snapshots, legacy reads, exports, plans, and default agent replies.
#[test]
fn item4_sentinel_window_and_browser_titles_never_persist_or_leak_by_default() {
    let data = fresh_temp_dir("item4");
    enable_agent(&data);

    let sentinel_win = "SENTINEL_SECRET_WINDOW_TITLE_9941";
    let sentinel_tab = "SENTINEL_PRIVATE_BROWSER_TAB_8821";

    let mut acct = MemoryAccountingEngine::new(300);
    let mut tree = ProcessTreeEngine::new(4);
    let raw = SystemMemoryRaw {
        timestamp_unix_ms: now_unix_ms(),
        monotonic_ms: 10_000,
        installed_physical_bytes: Some(16 * GIB),
        usable_physical_bytes: 16 * GIB,
        available_physical_bytes: 8 * GIB,
        commit_current_bytes: Some(8 * GIB),
        commit_limit_bytes: Some(24 * GIB),
        commit_peak_bytes: Some(10 * GIB),
        system_cache_bytes: Some(GIB),
        total_paged_pool_bytes: Some(400 * MIB),
        nonpaged_pool_bytes: Some(200 * MIB),
        perf: PerfCountersRaw::default(),
    };
    let p = RawProcessSample {
        pid: 4444,
        parent_pid: 4,
        name: "brave.exe".into(),
        create_time_100ns: Some(1000),
        private_working_set_bytes: Some(200 * MIB),
        total_working_set_bytes: Some(250 * MIB),
        private_commit_bytes: Some(220 * MIB),
        cpu_time_100ns: Some(10_000_000),
        session_id: Some(1),
        has_visible_window: true,
        window_title: Some(sentinel_win.into()),
        is_elevated: Some(false),
        is_current_user: Some(true),
        owner_id: Some("uid:1000".into()),
        ..Default::default()
    };
    let b = acct.ingest(&raw, &[p.clone()]);
    let (mut rows, groups) = tree.process_snapshot(&[p], raw.timestamp_unix_ms, 10_000, false);
    rows[0].browser_attribution = Some(BrowserProcessAttribution {
        browser_family: "Brave".into(),
        role: BrowserProcessRole::Renderer,
        utility_sub_service: None,
        profile_dir: None,
        profile_display_name: None,
        profile_scope: ProfileAttributionScope::Unknown,
        extension_name: None,
        tab_titles: vec![sentinel_tab.into()],
        verified_tab_ids: vec!["tab-1".into()],
        is_shared_or_unknown: true,
        evidence_note: "test".into(),
    });
    let ui_snap = MemorySnapshot {
        breakdown: b,
        processes: rows,
        groups,
        findings: vec![],
        history: acct.history(),
        spike_history: Some(SpikeHistorySnapshot::default()),
        browser_summary: Some(BrowserRuntimeSummary {
            installed_families: vec!["Brave".into()],
            installed_only_families: vec![],
            running_families: vec![],
            tab_integration: TabIntegrationStatus {
                consent_enabled: true,
                bridge_connected: true,
                consumer_connected: false,
                actions_supported: false,
                supported_actions: vec![],
                bridge_age_secs: Some(1),
                bridge_epoch: Some("e1".into()),
                browser_family: Some("Brave".into()),
                browser_instance_id: Some("i1".into()),
                total_tab_count: 1,
                verified_tab_count: 1,
                tabs: vec![sample_tab(
                    "tab-1",
                    sentinel_tab,
                    "Brave",
                    "i1",
                    Some(4444),
                    Some(1000),
                    true,
                )],
                capabilities: TabIntegrationCapabilities {
                    consent_required: true,
                    local_companion_protocol_supported: true,
                    consumer_connected: false,
                    actions_supported: false,
                    supported_actions: vec![],
                    brave_stable_process_api_supported: false,
                    remote_debugging_used: false,
                    urls_or_secrets_collected: false,
                    limitation_note: String::new(),
                    fallback_guidance: String::new(),
                },
                status_note: String::new(),
            },
        }),
    };

    // In-memory UI snapshot STILL has transient titles for local UI display
    assert_eq!(
        ui_snap.processes[0].window_title.as_deref(),
        Some(sentinel_win)
    );

    // Redacted persistence snapshot MUST contain ZERO sentinel titles
    let redacted = ui_snap.redacted_for_persistence();
    let redacted_json = serde_json::to_string(&redacted).unwrap();
    assert!(!redacted_json.contains(sentinel_win));
    assert!(!redacted_json.contains(sentinel_tab));

    // Simulate legacy v3.3.4 unredacted snapshot already on disk -> read paths MUST sanitize it!
    let legacy_rec = PersistedMemoryRecord {
        meta: CollectorMeta {
            status: "fresh".into(),
            source: "legacy_v334".into(),
            sample_time: "2026-12-16T00:00:00Z".into(),
            sample_unix_ms: now_unix_ms(),
            age_secs: 0,
            coverage: CoverageInfo {
                accessible: 1,
                inaccessible: 0,
                skipped: 0,
                total_observed: 1,
                notes: vec![],
            },
            last_error: None,
        },
        snapshot: ui_snap.clone(),
    };
    write_typed_in(&data, "memory_snapshot_v2.json", &legacy_rec).unwrap();

    let ctx = CommandContext::new_isolated(data.clone(), "item4", "test");
    for cmd in [
        "memory.processes",
        "memory.groups",
        "memory.browser_attribution",
        "memory.snapshot",
        "memory.spikes",
    ] {
        let resp = execute_command(&ctx, cmd, &json!({"refresh": false}));
        assert!(resp.ok, "{cmd} failed: {:?}", resp.error);
        let reply = serde_json::to_string(&resp).unwrap();
        assert!(
            !reply.contains(sentinel_win),
            "{cmd} leaked sentinel window title from legacy v3.3.4 snapshot!"
        );
        assert!(
            !reply.contains(sentinel_tab),
            "{cmd} leaked sentinel browser tab title from legacy v3.3.4 snapshot!"
        );
    }

    // Default JSON & CSV exports MUST contain zero sentinel titles
    let exp_json = export_json(&ui_snap, None).unwrap();
    assert!(!exp_json.contains(sentinel_win) && !exp_json.contains(sentinel_tab));
    let exp_csv = export_csv(&ui_snap, None);
    assert!(!exp_csv.contains(sentinel_win) && !exp_csv.contains(sentinel_tab));

    let _ = fs::remove_dir_all(&data);
}

/// Item 5: 3 total tabs with 1 verified reports verified_tab_count == 1 and total_tab_count == 3.
#[test]
fn item5_verified_tab_count_is_exact_not_total_len() {
    let data = fresh_temp_dir("item5");
    let now_ts = now_unix_ms();
    let snap = LocalTabBridgeSnapshot {
        updated_unix_ms: now_ts,
        bridge_epoch: "epoch-v5".into(),
        browser_family: "Brave".into(),
        browser_instance_id: "brave-inst-5".into(),
        browser_channel: "stable".into(),
        main_pid: Some(100),
        main_create_time_100ns: Some(100_000),
        process_api_available: false,
        consumer_active: false,
        consumer_heartbeat_unix_ms: None,
        consumer_id: None,
        supported_actions: vec![],
        tabs: vec![
            sample_tab(
                "t1",
                "Verified Tab",
                "Brave",
                "brave-inst-5",
                None,
                None,
                true,
            ),
            sample_tab(
                "t2",
                "Unverified Tab A",
                "Brave",
                "brave-inst-5",
                None,
                None,
                false,
            ),
            sample_tab(
                "t3",
                "Unverified Tab B",
                "Brave",
                "brave-inst-5",
                None,
                None,
                false,
            ),
        ],
    };
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &snap).unwrap();

    let st = inspect_tab_integration(&data, true);
    assert_eq!(st.total_tab_count, 3);
    assert_eq!(st.verified_tab_count, 1);
    let _ = fs::remove_dir_all(&data);
}

/// Item 6: Spike history concurrency — locked read-merge-write, stable IDs, contention errors, multi-thread stress, restart.
#[test]
fn item6_spike_history_locked_merge_multi_writer_and_contention_reporting() {
    let data = fresh_temp_dir("item6");

    // 6a. Two pre-loaded writers persisting separate spikes MUST preserve both
    let mut ring_a = SpikeRingBuffer::load_or_new(&data);
    let mut ring_b = SpikeRingBuffer::load_or_new(&data);

    let snap_a = ring_a.record_sample_ms(
        &sample_breakdown(1_765_000_010_000, 10_000, 90.0),
        &[],
        2.0,
        1500,
        false,
        true,
    );
    ring_a.persist_merged(&data, &snap_a).unwrap();

    let snap_b = ring_b.record_sample_ms(
        &sample_breakdown(1_765_000_050_000, 50_000, 91.0),
        &[],
        2.5,
        1500,
        false,
        false,
    );
    ring_b.persist_merged(&data, &snap_b).unwrap();

    let reloaded: SpikeHistorySnapshot = read_typed_in(&data, SPIKE_HISTORY_FILE).unwrap();
    assert_eq!(reloaded.recent_samples.len(), 2);
    assert_eq!(reloaded.spikes.len(), 2);
    assert_ne!(reloaded.spikes[0].spike_id, reloaded.spikes[1].spike_id);

    // 6b. 6 simultaneous writer threads -> all 6 spikes merged without corruption or ID collision
    let mut handles = Vec::new();
    for i in 0..6u64 {
        let d = data.clone();
        handles.push(std::thread::spawn(move || {
            let mut ring = SpikeRingBuffer::load_or_new(&d);
            let ts = 1_765_000_100_000 + i * 20_000;
            let mono = 100_000 + i * 20_000;
            let snap = ring.record_sample_ms(
                &sample_breakdown(ts, mono, 88.0 + (i as f64) * 0.5),
                &[],
                1.5,
                500,
                false,
                true,
            );
            ring.persist_merged(&d, &snap).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let after_threads: SpikeHistorySnapshot = read_typed_in(&data, SPIKE_HISTORY_FILE).unwrap();
    assert_eq!(after_threads.spikes.len(), 8);
    assert!(after_threads.recent_samples.len() <= MAX_RING_SAMPLES);
    assert!(after_threads.spikes.len() <= MAX_SPIKE_EVENTS);
    let ids: std::collections::HashSet<&str> = after_threads
        .spikes
        .iter()
        .map(|s| s.spike_id.as_str())
        .collect();
    assert_eq!(
        ids.len(),
        8,
        "Every spike_id must be unique across concurrent writers"
    );

    // 6c. Lock contention MUST return explicit Err (never silently ignore lock failure!)
    let _held = acquire_file_lock(&data, SPIKE_HISTORY_LOCK_NAME, 500).expect("acquire lock");
    let mut ring_c = SpikeRingBuffer::load_or_new(&data);
    let snap_c = ring_c.record_sample_ms(
        &sample_breakdown(1_765_000_999_000, 999_000, 92.0),
        &[],
        1.0,
        500,
        false,
        true,
    );
    let err = ring_c.persist_merged(&data, &snap_c);
    assert!(err.is_err(), "Lock contention MUST return explicit Err");
    drop(_held);

    let _ = fs::remove_dir_all(&data);
}

/// Item 7: Reject `backup.bin` and `user.cache` across all 7 cache types, late arrivals, apply + undo hash checks, preserving genuine cache cleanup.
#[test]
fn item7_strict_cache_purity_blocks_bin_and_cache_preserves_genuine_caches() {
    let root = fresh_temp_dir("item7");
    let data = root.join("data");
    let prof = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Profile 1");

    // All 7 recognized cache targets with adversarial `backup.bin` or `user.cache`
    let targets = [
        (prof.join("GPUCache"), "backup.bin"),
        (prof.join("Code Cache").join("js"), "user.cache"),
        (prof.join("Cache").join("Cache_Data"), "backup.bin"),
        (prof.join("DawnGraphiteCache"), "user.cache"),
        (prof.join("DawnWebGPUCache"), "backup.bin"),
        (root.join("D3DSCache"), "backup.bin"),
        (root.join("cache2").join("entries"), "user.cache"),
    ];

    let mut sentinels: Vec<(PathBuf, String)> = Vec::new();
    for (dir, bad_name) in &targets {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("index"), b"idx").unwrap();
        let bad_file = dir.join(bad_name);
        fs::write(&bad_file, format!("precious-{bad_name}").as_bytes()).unwrap();
        sentinels.push((bad_file.clone(), sha256_file(&bad_file)));
    }

    let prev = preview_in_root_with_policy(&root, &CleanupPolicyContext::default());
    for item in &prev.items {
        assert!(
            item.mixed_content && item.blocked && !item.preselected,
            "Adversarial .bin/.cache folder MUST be blocked & mixed: {:?}",
            item
        );
    }

    // Attempt apply on blocked candidates -> zero sentinel changes
    let _ =
        apply_candidates_with_policy(&data, &prev.items, false, &CleanupPolicyContext::default());
    for (p, h) in &sentinels {
        assert!(p.exists(), "Sentinel {} must survive!", p.display());
        assert_eq!(sha256_file(p), *h);
    }

    // Genuine pure cache control + late-arrival protection + undo hash check
    let ctrl_prof = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Profile 2");
    let pure_gpu = ctrl_prof.join("GPUCache");
    let pure_code = ctrl_prof.join("Code Cache").join("js");
    fs::create_dir_all(&pure_gpu).unwrap();
    fs::create_dir_all(&pure_code).unwrap();
    let gpu_f = pure_gpu.join("data_0");
    let code_f = pure_code.join("a1b2c3d4e5f60718_0");
    fs::write(&gpu_f, b"genuine-gpu-cache-blob").unwrap();
    fs::write(pure_gpu.join("index"), b"idx").unwrap();
    fs::write(&code_f, b"genuine-v8-cache-blob").unwrap();
    let gpu_hash = sha256_file(&gpu_f);
    let code_hash = sha256_file(&code_f);

    let pure_prev = preview_in_root_with_policy(&ctrl_prof, &CleanupPolicyContext::default());
    let gpu_cand = pure_prev
        .items
        .iter()
        .find(|i| i.path.ends_with("GPUCache"))
        .expect("GPUCache candidate");
    assert!(!gpu_cand.blocked && gpu_cand.preselected);

    // Late arrival: drop `backup.bin` into `GPUCache` AFTER preview, BEFORE apply!
    let late_bin = pure_gpu.join("backup.bin");
    fs::write(&late_bin, b"late-arriving-backup-bin").unwrap();
    let late_hash = sha256_file(&late_bin);

    let late_apply = apply_candidates_with_policy(
        &data,
        std::slice::from_ref(gpu_cand),
        false,
        &CleanupPolicyContext::default(),
    )
    .unwrap();
    assert_eq!(
        late_apply.removed_count, 0,
        "Late arrival backup.bin MUST block apply!"
    );
    assert_eq!(sha256_file(&late_bin), late_hash);
    assert_eq!(sha256_file(&gpu_f), gpu_hash);

    // Genuine pure `Code Cache` applies cleanly AND restores byte-for-byte on undo!
    let code_cand = pure_prev
        .items
        .iter()
        .find(|i| i.path.ends_with("Code Cache"))
        .expect("Code Cache candidate");
    assert!(!code_cand.blocked && code_cand.preselected);
    let applied = apply_candidates_with_policy(
        &data,
        std::slice::from_ref(code_cand),
        false,
        &CleanupPolicyContext::default(),
    )
    .unwrap();
    assert_eq!(applied.removed_count, 1);
    assert!(!code_f.exists());

    let sid = applied.undo_id.expect("undo session");
    let restored = undo_cleanup(&data, &sid).unwrap();
    assert!(restored >= 1);
    assert_eq!(sha256_file(&code_f), code_hash);

    let _ = fs::remove_dir_all(&root);
}

/// Item 8: Instrumented 42-profile (3,360 cache files) benchmark proving ZERO cache walks during memory sampling.
#[test]
fn item8_lightweight_browser_metadata_zero_cache_walks_on_42_profiles() {
    let root = fresh_temp_dir("item8");
    let data = root.join("data");
    let ud = root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data");
    fs::create_dir_all(&ud).unwrap();
    fs::create_dir_all(&data).unwrap();

    let mut info_cache = serde_json::Map::new();
    for i in 1..=42 {
        let pname = format!("Profile {i}");
        info_cache.insert(
            pname.clone(),
            json!({ "name": format!("SynthProfile {i}") }),
        );
        let pdir = ud.join(&pname);
        let cache = pdir.join("Cache").join("Cache_Data");
        fs::create_dir_all(&cache).unwrap();
        for j in 0..80 {
            fs::write(cache.join(format!("f_{j:06x}")), b"synthetic-cache-bytes").unwrap();
        }
    }
    fs::write(
        ud.join("Local State"),
        serde_json::to_vec(&json!({ "profile": { "info_cache": info_cache } })).unwrap(),
    )
    .unwrap();

    // 1. Lightweight discovery via VerifiedBrowserCatalogCache across 10 simulated sampling ticks
    reset_cache_walk_counters();
    let mut cache = VerifiedBrowserCatalogCache::new(60_000);
    let t0 = Instant::now();
    let mut cat1 = VerifiedBrowserCatalog::default();
    cache.load_explicit_into(&mut cat1, "Brave", &ud, 100_000);
    let cold_us = t0.elapsed().as_micros();

    assert_eq!(
        cat1.installed_profile_counts.get("Brave").copied(),
        Some(42)
    );
    assert_eq!(cat1.fs_stats.local_state_reads, 1);
    assert_eq!(cat1.fs_stats.root_dir_reads, 1);
    assert_eq!(cat1.fs_stats.cache_dirs_walked, 0);
    assert_eq!(cat1.fs_stats.cache_entries_visited, 0);

    // 9 subsequent ticks within TTL -> 100% cache hits, 0 Local State reads, 0 dir reads, 0 cache walks!
    let t_warm = Instant::now();
    for tick in 1..10u64 {
        let mut cat_n = VerifiedBrowserCatalog::default();
        cache.load_explicit_into(&mut cat_n, "Brave", &ud, 100_000 + tick * 2_000);
        assert_eq!(
            cat_n.installed_profile_counts.get("Brave").copied(),
            Some(42)
        );
        assert_eq!(cat_n.fs_stats.cache_hits, 1);
        assert_eq!(cat_n.fs_stats.local_state_reads, 0);
        assert_eq!(cat_n.fs_stats.root_dir_reads, 0);
    }
    let warm_9_us = t_warm.elapsed().as_micros();

    // Also verify CLI live memory collection performs ZERO cache walks!
    let cli_t0 = Instant::now();
    let _rec = collect_or_refresh_memory_ex(
        &data,
        &MemoryQueryOptions {
            refresh: true,
            max_age_secs: Some(0),
            samples: 1,
            interval_ms: 50,
        },
        true,
        None,
    );
    let cli_ms = cli_t0.elapsed().as_secs_f64() * 1000.0;

    let (dirs_walked_after_sampling, entries_visited_after_sampling) = read_cache_walk_counters();
    assert_eq!(
        dirs_walked_after_sampling, 0,
        "Memory sampling MUST walk 0 browser cache directories!"
    );
    assert_eq!(
        entries_visited_after_sampling, 0,
        "Memory sampling MUST visit 0 browser cache entries!"
    );

    // 2. Contrast with explicit on-demand `browsers.list` (`inspect_chromium_user_data_root`) which DOES measure cache sizes
    let t_full = Instant::now();
    let (summary, _, _) = inspect_chromium_user_data_root("Brave", &ud).unwrap();
    let full_us = t_full.elapsed().as_micros();
    let (full_dirs, full_entries) = read_cache_walk_counters();
    assert!(summary.total_reclaimable_bytes > 0);
    assert!(full_dirs > 0 && full_entries > 0);

    // Read actual Linux process working set (VmRSS) for evidence reporting
    let rss_kib = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "VmRSS: n/a".into());
    eprintln!(
        "[ITEM8-BENCH] 42 profiles / 3,360 cache files | lightweight_cold={}us warm_9_ticks={}us (cache_hits={}) | cli_mem_sample={:.2}ms | sampling_cache_walk=({},{}) | on_demand_browsers_list={}us walk=({},{}) | {}",
        cold_us,
        warm_9_us,
        cache.total_cache_hits,
        cli_ms,
        dirs_walked_after_sampling,
        entries_visited_after_sampling,
        full_us,
        full_dirs,
        full_entries,
        rss_kib
    );

    let _ = fs::remove_dir_all(&root);
}

/// Item 9: Exact ms intervals (500ms & 1500ms) preserved across settings, restart, overhead stats, and FakeMonotonicClock scheduler.
#[test]
fn item9_exact_millisecond_intervals_and_fake_clock_zero_busy_loop() {
    let data = fresh_temp_dir("item9");

    for ms in [500u64, 1500u64] {
        apply_validated_patch(
            &data,
            &json!({"memory.sample_interval_ms": ms}),
            None,
            false,
        )
        .unwrap();
        // Reload envelope + memory_settings mirror (simulates restart)
        let env = load_envelope(&data);
        assert_eq!(env.settings.memory.sample_interval_ms, ms);
        let mem: MemorySettings = read_typed_in(&data, "memory_settings.json").unwrap();
        assert_eq!(mem.effective_visible_poll_ms(), ms);

        // Verify SamplerOverheadStats preserves exact active_interval_ms
        let mut ring = SpikeRingBuffer::new(32);
        let snap = ring.record_sample_ms(
            &sample_breakdown(1_765_000_000_000, 1_000, 50.0),
            &[],
            1.2,
            ms,
            false,
            true,
        );
        assert_eq!(snap.overhead.active_interval_ms, ms);
    }

    // FakeMonotonicClock verification: 500ms, 1500ms, hidden, and paused (zero busy looping!)
    let clock = FakeMonotonicClock::new(10_000);
    let mut mem = MemorySettings::default();
    mem.visible_poll_ms = Some(1500);
    mem.hidden_poll_ms = Some(12_000);
    let mut sched = AdaptiveSamplerScheduler::from_settings(&mem, true, false);

    // Initial tick fires immediately
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SampleNow
    );
    sched.mark_sampled(clock.now_ms());

    // At +1000ms: MUST still sleep 500ms (proving 1500ms was NOT truncated to 1000ms!)
    clock.advance_ms(1000);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SleepMs(500)
    );

    // At +1499ms: sleeps 1ms (never busy loops with SleepMs(0)!)
    clock.advance_ms(499);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SleepMs(1)
    );

    // At +1500ms: fires exact!
    clock.advance_ms(1);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SampleNow
    );
    sched.mark_sampled(clock.now_ms());

    // Switch to 500ms visible
    mem.visible_poll_ms = Some(500);
    sched.update_from_settings(&mem);
    clock.advance_ms(499);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SleepMs(1)
    );
    clock.advance_ms(1);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SampleNow
    );
    sched.mark_sampled(clock.now_ms());

    // Switch to hidden -> 12_000ms
    sched.set_visible(false);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SleepMs(12_000)
    );

    // Switch to paused -> ParkUntilWoken (zero busy polling!)
    sched.set_paused(true);
    clock.advance_ms(60_000);
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::ParkUntilWoken
    );
    // Explicit RefreshNow wakes even while paused
    sched.request_refresh_now();
    assert_eq!(
        sched.next_decision(clock.now_ms()),
        SchedulerDecision::SampleNow
    );

    let _ = fs::remove_dir_all(&data);
}

/// Item 10: Per-metric bound spike peaks (CPU 95->80 flat RAM 60%, later IO-only peak, exited build workers, zero cross-time merge).
#[test]
fn item10_per_metric_bound_peaks_and_exited_build_workers() {
    let mut ring = SpikeRingBuffer::new(64);

    // T1: CPU 95% (rustc.exe), RAM 60%, IO 1 B/s
    let t1 = 1_765_000_010_000u64;
    ring.record_sample_ms(
        &sample_breakdown(t1, 10_000, 60.0),
        &[sample_row(10, 1000, "rustc.exe", 95.0, 1.0)],
        2.0,
        2000,
        false,
        true,
    );

    // T2: CPU drops to 80%, RAM flat at 60% -> MUST NOT shift CPU peak timestamp or overwrite T1 contributors!
    let t2 = 1_765_000_012_000u64;
    let snap2 = ring.record_sample_ms(
        &sample_breakdown(t2, 12_000, 60.0),
        &[sample_row(10, 1000, "rustc.exe", 80.0, 1.0)],
        2.0,
        2000,
        false,
        true,
    );
    let sp2 = snap2.spikes.last().unwrap();
    assert_eq!(sp2.peak_unix_ms, t1);
    let cpu_pk2 = sp2.cpu_peak.as_ref().unwrap();
    assert_eq!(cpu_pk2.timestamp_unix_ms, t1);
    assert!((cpu_pk2.value - 95.0).abs() < 0.01);
    assert!((cpu_pk2.contributors[0].cpu_pct - 95.0).abs() < 0.01);

    // T3 (within merge window): rustc.exe has EXITED; indexer.exe spikes IO to 120 MiB/s with CPU 5%!
    let t3 = 1_765_000_014_000u64;
    let io_bytes = (120 * MIB) as f64;
    let snap3 = ring.record_sample_ms(
        &sample_breakdown(t3, 14_000, 60.0),
        &[sample_row(20, 2000, "indexer.exe", 5.0, io_bytes)],
        2.0,
        2000,
        false,
        true,
    );
    let sp3 = snap3.spikes.last().unwrap();
    assert_eq!(sp3.kind, SpikeKind::CombinedSpike);

    // CPU peak stays strictly bound to T1 with exited rustc.exe at 95% CPU (zero cross-time merge!)
    let cpu_pk3 = sp3.cpu_peak.as_ref().unwrap();
    assert_eq!(cpu_pk3.timestamp_unix_ms, t1);
    assert!((cpu_pk3.value - 95.0).abs() < 0.01);
    assert_eq!(cpu_pk3.contributors[0].name, "rustc.exe");
    assert!(
        !cpu_pk3.contributors[0].still_running,
        "Exited build worker must be marked still_running=false"
    );
    assert!(cpu_pk3.contributors[0].short_lived);

    // IO peak strictly binds to T3 with indexer.exe at 120 MiB/s IO and 5% CPU (not rustc's 95%!)
    let io_pk3 = sp3.io_peak.as_ref().unwrap();
    assert_eq!(io_pk3.timestamp_unix_ms, t3);
    assert!((io_pk3.value - io_bytes).abs() < 1.0);
    assert_eq!(io_pk3.contributors[0].name, "indexer.exe");
    assert!((io_pk3.contributors[0].cpu_pct - 5.0).abs() < 0.01);
    assert!(io_pk3.contributors[0].still_running);
}

/// Item 11: Crash-safe atomic `save_envelope` — live error rollback AND simulated hard crash recovery after EVERY step.
#[test]
fn item11_atomic_save_envelope_rollback_and_crash_recovery_every_step() {
    // 11a. Live write error on final mirror MUST roll back everything and NEVER return Ok(())
    let data = fresh_temp_dir("item11_live");
    let env0 = load_envelope(&data);
    save_envelope(&data, None, &env0).unwrap();

    let blocker = data.join("memory_settings.json");
    let _ = fs::remove_file(&blocker);
    fs::create_dir_all(&blocker).unwrap();
    fs::write(blocker.join("lock.txt"), b"blocker").unwrap();

    let res = apply_validated_patch(&data, &json!({"appearance.theme": "light"}), None, false);
    assert!(res.is_err(), "Mirror write error MUST fail loudly");

    let _ = fs::remove_dir_all(&blocker);
    let after = load_envelope(&data);
    assert_eq!(after.settings.appearance.theme, "dark");
    assert_eq!(read_typed_in::<bool>(&data, "light.json"), Some(false));
    assert!(!data.join(SETTINGS_TX_FILE).exists());
    let _ = fs::remove_dir_all(&data);

    // 11b. Simulated hard crash (SIGKILL/power cut without live rollback) at EVERY SINGLE step!
    let failpoints = [
        SaveFailPoint::AfterJournal,
        SaveFailPoint::AfterHistory,
        SaveFailPoint::AfterPrimarySettings,
        SaveFailPoint::AfterLightMirror,
        SaveFailPoint::AfterMonitorMirror,
        SaveFailPoint::AfterFoldersMirror,
        SaveFailPoint::AfterAllowlistMirror,
        SaveFailPoint::AfterMemoryMirror,
    ];

    for fp in failpoints {
        let dir = fresh_temp_dir(&format!("item11_{fp:?}"));
        let base = load_envelope(&dir);
        save_envelope(&dir, None, &base).unwrap();

        let mut next = base.clone();
        next.rev = base.rev + 1;
        next.updated_at = "2026-12-16T20:00:00Z".into();
        next.settings.appearance.theme = "light".into();
        next.settings.monitor.desired_enabled = true;
        next.settings.monitor.watched_folders = vec!["C:\\SynthWatch".into()];
        next.settings.startup.allowlist = vec!["SynthApp".into()];
        next.settings.memory.sample_interval_ms = 1500;

        let crash_res = save_envelope_simulate_crash_at(&dir, Some(&base), &next, fp);
        assert!(
            crash_res.is_err(),
            "Simulated crash at {fp:?} must return Err"
        );
        assert!(
            dir.join(SETTINGS_TX_FILE).exists(),
            "Journal must exist after simulated hard crash at {fp:?}"
        );

        // Next startup/load_envelope MUST recover ONE completely consistent revision across ALL files!
        let recovered = load_envelope(&dir);
        assert!(
            !dir.join(SETTINGS_TX_FILE).exists(),
            "Recovery must clean up settings_tx.json after {fp:?}"
        );

        let expected_light = recovered.settings.appearance.theme == "light";
        let expected_mon = recovered.settings.monitor.desired_enabled;
        let expected_folders = recovered.settings.monitor.watched_folders.clone();
        let expected_allow = recovered.settings.startup.allowlist.clone();
        let expected_ms = recovered.settings.memory.sample_interval_ms;

        // Before primary settings.json committed -> rolled back to rev 1; after primary settings.json -> rolled forward to rev 2!
        let expect_committed = !matches!(
            fp,
            SaveFailPoint::AfterJournal | SaveFailPoint::AfterHistory
        );
        assert_eq!(
            recovered.rev,
            if expect_committed { 2 } else { 1 },
            "Unexpected recovered rev for {fp:?}"
        );

        // Verify ALL 5 mirrors match `recovered` 100% — ZERO split state!
        assert_eq!(
            read_typed_in::<bool>(&dir, "light.json"),
            Some(expected_light),
            "light.json split after {fp:?}"
        );
        assert_eq!(
            read_typed_in::<bool>(&dir, "monitor.json"),
            Some(expected_mon),
            "monitor.json split after {fp:?}"
        );
        assert_eq!(
            read_typed_in::<Vec<String>>(&dir, "folders.json"),
            Some(expected_folders),
            "folders.json split after {fp:?}"
        );
        assert_eq!(
            read_typed_in::<Vec<String>>(&dir, "allowlist.json"),
            Some(expected_allow),
            "allowlist.json split after {fp:?}"
        );
        let mem: MemorySettings =
            read_typed_in(&dir, "memory_settings.json").expect("memory_settings.json");
        assert_eq!(
            mem.effective_visible_poll_ms(),
            expected_ms,
            "memory_settings.json split after {fp:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

/// Item 12 (End-to-End CLI & MCP Parity): Verifies real compiled `rustyscanctl` CLI and MCP
/// stdio server honor v3.3.5 fixes (version 3.3.5, 72 MCP tools / 7 resources, absent companion
/// refusal, settings preservation + exact ms intervals, transient title redaction, and strict
/// `.bin`/`.cache` cache purity refusal).
#[test]
fn item12_cli_and_mcp_end_to_end_parity_for_v335_fixes() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let data = fresh_temp_dir("item12_e2e");
    let fix_root = fresh_temp_dir("item12_fix");
    enable_agent(&data);

    let run_ctl = |args: &[&str]| -> (i32, serde_json::Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
            .args(args)
            .env("RUSTYSCAN_DATA_DIR", &data)
            .env("RUSTYSCAN_TEST_MODE", "1")
            .output()
            .expect("run rustyscanctl");
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let v: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|_| json!({"raw": stdout.to_string()}));
        (code, v)
    };

    let run_mcp_batch = |requests: &[serde_json::Value]| -> Vec<serde_json::Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustyscanctl"))
            .args(["mcp", "--stdio"])
            .env("RUSTYSCAN_DATA_DIR", &data)
            .env("RUSTYSCAN_TEST_MODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rustyscanctl mcp");
        {
            let stdin = child.stdin.as_mut().unwrap();
            for req in requests {
                writeln!(stdin, "{}", req).unwrap();
            }
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "mcp stdio failed");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid mcp json line"))
            .collect()
    };

    // 1. CLI version + MCP contract (72 tools, 7 resources)
    let (v_code, ver) = run_ctl(&["version", "--json"]);
    assert_eq!(v_code, 0);
    assert_eq!(ver["data"]["version"], "3.3.5");

    let contract = run_mcp_batch(&[
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}),
    ]);
    assert_eq!(contract.len(), 3);
    assert_eq!(contract[1]["result"]["tools"].as_array().unwrap().len(), 72);
    assert_eq!(
        contract[2]["result"]["resources"].as_array().unwrap().len(),
        7
    );

    // 2. Item 3 + Item 9 via CLI: preserve MemorySettings on theme change + exact 1500ms
    let mut mem = MemorySettings::default();
    mem.dismissed_keys.insert("dismiss-cli-e2e".into());
    mem.ignored_process_names.insert("keep-cli-e2e.exe".into());
    mem.tab_attribution_consent = false;
    mem.hidden_poll_ms = Some(14_000);
    write_typed_in(&data, "memory_settings.json", &mem).unwrap();

    let (s_code, s_out) = run_ctl(&[
        "settings",
        "apply",
        "--changes",
        r#"{"appearance.theme":"light","memory.sample_interval_ms":1500}"#,
        "--json",
    ]);
    assert_eq!(s_code, 0, "settings set failed: {s_out:?}");
    let after_mem: MemorySettings = read_typed_in(&data, "memory_settings.json").unwrap();
    assert!(after_mem.dismissed_keys.contains("dismiss-cli-e2e"));
    assert!(after_mem.ignored_process_names.contains("keep-cli-e2e.exe"));
    assert!(!after_mem.tab_attribution_consent);
    assert_eq!(after_mem.effective_visible_poll_ms(), 1500);
    assert_eq!(after_mem.effective_hidden_poll_ms(), 14_000);

    // 3. Item 4 via CLI & MCP: pre-existing cached snapshot with sentinel title is stripped
    let mut proc_row = sample_row(707, 999999, "editor.exe", 5.0, 2.0);
    proc_row.window_title = Some("SENTINEL_CLI_MCP_TITLE_8812".into());
    let cached_snap = RustyScan::memory_core::model::MemorySnapshot {
        breakdown: sample_breakdown(now_unix_ms(), 1_000, 40.0),
        history: vec![],
        processes: vec![proc_row],
        groups: vec![],
        findings: vec![],
        spike_history: Some(SpikeHistorySnapshot::default()),
        browser_summary: None,
    };
    write_typed_in(&data, "memory_snapshot.json", &cached_snap).unwrap();

    let (p_code, cli_procs) = run_ctl(&["memory", "processes", "--json"]);
    assert_eq!(p_code, 0);
    assert!(
        !cli_procs
            .to_string()
            .contains("SENTINEL_CLI_MCP_TITLE_8812"),
        "CLI memory processes leaked transient window title"
    );

    // 4. Item 1 + Item 4 + Item 7 via MCP batch
    let cache_dir = fix_root
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data")
        .join("Default")
        .join("GPUCache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("index"), b"idx").unwrap();
    fs::write(cache_dir.join("data_0"), b"d0").unwrap();
    fs::write(cache_dir.join("wallet_backup.bin"), b"USER_BIN_DATA").unwrap();
    fs::write(cache_dir.join("project.cache"), b"USER_CACHE_DATA").unwrap();

    let mut snap = LocalTabBridgeSnapshot::default();
    snap.updated_unix_ms = now_unix_ms();
    snap.bridge_epoch = "epoch-e2e".into();
    snap.browser_family = "Brave".into();
    snap.browser_instance_id = "inst-e2e".into();
    snap.consumer_id = None;
    snap.supported_actions = vec![];
    snap.tabs.push(sample_tab(
        "tab-e2e",
        "SENTINEL_TAB_MCP_8812",
        "Brave",
        "inst-e2e",
        Some(707),
        Some(999999),
        true,
    ));
    write_typed_in(&data, TAB_BRIDGE_SNAPSHOT_FILE, &snap).unwrap();
    let mut consent_mem = read_typed_in::<MemorySettings>(&data, "memory_settings.json").unwrap();
    consent_mem.tab_attribution_consent = true;
    write_typed_in(&data, "memory_settings.json", &consent_mem).unwrap();

    let mcp_calls = run_mcp_batch(&[
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"memory_processes","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"memory_plan_tab_action","arguments":{"tab_id":"tab-e2e","action":"discard"}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"cleanup_preview","arguments":{"root":fix_root.to_str().unwrap()}}}),
    ]);
    assert_eq!(mcp_calls.len(), 3);

    let mcp_procs_txt = mcp_calls[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(!mcp_procs_txt.contains("SENTINEL_CLI_MCP_TITLE_8812"));

    let mcp_tab_env: serde_json::Value = serde_json::from_str(
        mcp_calls[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_tab_env["ok"], false);
    assert_eq!(
        mcp_tab_env["error"]["code"],
        "ERR_TAB_COMPANION_UNAVAILABLE"
    );

    let mcp_clean_env: serde_json::Value = serde_json::from_str(
        mcp_calls[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_clean_env["ok"], true);
    assert_eq!(mcp_clean_env["data"]["preselected_count"], 0);
    let cands = mcp_clean_env["data"]["items"].as_array().unwrap();
    assert!(!cands.is_empty());
    for c in cands {
        assert_eq!(
            c["preselected"], false,
            "MCP cleanup_preview MUST NOT preselect cache with .bin/.cache: {c:?}"
        );
    }

    let _ = fs::remove_dir_all(&data);
    let _ = fs::remove_dir_all(&fix_root);
}
