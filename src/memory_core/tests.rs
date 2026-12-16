use crate::memory_core::{
    accounting::MemoryAccountingEngine,
    alerts::LowMemoryAlertEngine,
    cleanup::{
        evaluate_close_eligibility, execute_review_close, CloseContext, ProcessCloseExecutor,
    },
    export::{export_csv, export_json, sanitize_path},
    model::*,
    policy::{MemoryPolicyEngine, PolicyConfig},
    tree::{collect_subtree_unique_pids, ProcessTreeEngine},
};
use std::collections::HashMap;

fn make_sys_raw(mono_ms: u64, usable_gib: u64, avail_gib: u64) -> SystemMemoryRaw {
    SystemMemoryRaw {
        timestamp_unix_ms: 1_700_000_000_000 + mono_ms,
        monotonic_ms: mono_ms,
        installed_physical_bytes: Some(16 * GIB),
        usable_physical_bytes: usable_gib * GIB,
        available_physical_bytes: avail_gib * GIB,
        commit_current_bytes: Some(10 * GIB),
        commit_limit_bytes: Some(24 * GIB), // Commit limit != installed RAM
        commit_peak_bytes: Some(12 * GIB),
        system_cache_bytes: Some(2 * GIB),
        total_paged_pool_bytes: Some(600 * MIB),
        nonpaged_pool_bytes: Some(300 * MIB),
        perf: PerfCountersRaw {
            standby_bytes: Some(3 * GIB),
            free_and_zeroed_bytes: Some(1 * GIB),
            modified_bytes: Some(120 * MIB),
            resident_paged_pool_bytes: Some(400 * MIB),
            compressed_memory_bytes: Some(200 * MIB),
            page_reads_per_sec: Some(12.5),
            page_writes_per_sec: Some(4.0),
            pages_per_sec: Some(16.5),
            cumulative_page_reads: None,
            pdh_available: true,
            pdh_error: None,
        },
    }
}

fn make_proc(
    pid: u32,
    ppid: u32,
    name: &str,
    ct: u64,
    pws_mib: u64,
    tws_mib: u64,
) -> RawProcessSample {
    RawProcessSample {
        pid,
        parent_pid: ppid,
        name: name.to_string(),
        create_time_100ns: Some(ct),
        private_working_set_bytes: Some(pws_mib * MIB),
        private_ws_is_estimate: false,
        total_working_set_bytes: Some(tws_mib * MIB),
        private_commit_bytes: Some((pws_mib + 16) * MIB),
        cpu_time_100ns: Some(10_000_000),
        session_id: Some(1),
        has_visible_window: false,
        window_title: None,
        is_elevated: Some(false),
        is_protected: false,
        is_service: false,
        access_denied: false,
        image_path: None,
        ..Default::default()
    }
}

#[test]
fn accounting_arithmetic_standby_residual_and_pools() {
    let mut eng = MemoryAccountingEngine::new(300);
    // 16 GiB installed, 15 GiB usable (1 GiB hardware reserved), 5 GiB available (3 GiB standby inside available)
    let raw = make_sys_raw(10_000, 15, 5);
    let p1 = make_proc(100, 4, "app.exe", 1000, 2048, 4096); // 2 GiB private, 4 GiB total WS
    let p2 = make_proc(101, 100, "app.exe", 1100, 1024, 3072); // 1 GiB private, 3 GiB total WS
    let b = eng.ingest(&raw, &[p1, p2]);

    assert_eq!(b.installed_physical_bytes, Some(16 * GIB));
    assert_eq!(b.usable_physical_bytes, 15 * GIB);
    assert_eq!(b.hardware_reserved_bytes, Some(GIB));
    // Physical in use = usable - available = 10 GiB (standby is inside available, NOT added)
    assert_eq!(b.in_use_bytes, 10 * GIB);
    assert_eq!(b.available_bytes, 5 * GIB);
    assert_eq!(b.standby_bytes, Some(3 * GIB));
    // Distinct pools and commit limit != installed
    assert_eq!(b.resident_paged_pool_bytes, Some(400 * MIB));
    assert_eq!(b.total_paged_pool_bytes, Some(600 * MIB));
    assert_eq!(b.commit_limit_bytes, Some(24 * GIB));
    // Measured process private WS = 3 GiB (NEVER 7 GiB total WS)
    assert_eq!(b.measured_process_private_ws_bytes, 3 * GIB);
    // Known resident kernel = 400 MiB (resident paged, NOT 600 MiB total) + 300 MiB (nonpaged) + 200 MiB (compressed) = 900 MiB
    let expected_residual = (10 * GIB) - (3 * GIB) - (900 * MIB);
    assert_eq!(b.unattributed_residual_bytes, expected_residual);
}

#[test]
fn accounting_missing_counters_reset_and_resume_discontinuity() {
    let mut eng = MemoryAccountingEngine::new(300);
    let mut raw1 = make_sys_raw(10_000, 16, 8);
    raw1.perf = PerfCountersRaw {
        pdh_available: false,
        pdh_error: Some("PDH disabled".into()),
        cumulative_page_reads: Some(500),
        ..Default::default()
    };
    let b1 = eng.ingest(&raw1, &[]);
    // Missing counters stay None, never coerced to 0
    assert_eq!(b1.standby_bytes, None);
    assert_eq!(b1.resident_paged_pool_bytes, None);
    assert_eq!(b1.compressed_memory_bytes, None);
    assert_eq!(b1.page_reads_per_sec, None); // First sample has no delta

    // Counter reset (cumulative_page_reads drops from 500 -> 100)
    let mut raw2 = raw1.clone();
    raw2.monotonic_ms = 12_000;
    raw2.timestamp_unix_ms += 2_000;
    raw2.perf.cumulative_page_reads = Some(100);
    let b2 = eng.ingest(&raw2, &[]);
    assert!(b2.counter_reset_detected);
    assert_eq!(b2.page_reads_per_sec, None);

    // Suspend/resume jump (60s gap)
    let mut raw3 = raw2.clone();
    raw3.monotonic_ms = 72_000;
    raw3.timestamp_unix_ms += 60_000;
    raw3.perf.cumulative_page_reads = Some(400);
    let b3 = eng.ingest(&raw3, &[]);
    assert!(b3.discontinuity_detected);
    assert_eq!(b3.page_reads_per_sec, None);
}

#[test]
fn tree_pid_reuse_cycle_guard_grouping_and_unique_descendants() {
    let mut tree = ProcessTreeEngine::new(4);

    // Parent 500 started AFTER child 501 => PID reuse mismatch!
    let p_reused_parent = make_proc(500, 4, "new.exe", 2000, 50, 80);
    let p_older_child = make_proc(501, 500, "old_child.exe", 1000, 100, 150);

    // Cycle: 600 -> 601 -> 600 with equal timestamps
    let p_cyc_a = make_proc(600, 601, "cyc.exe", 1000, 40, 60);
    let p_cyc_b = make_proc(601, 600, "cyc.exe", 1000, 60, 90);

    // Valid tree: 700 -> 701 -> 702 + duplicate PID 701 in input slice
    let p_root = make_proc(700, 4, "browser.exe", 500, 200, 400);
    let p_child = make_proc(701, 700, "browser.exe", 600, 300, 500);
    let p_grand = make_proc(702, 701, "browser.exe", 700, 150, 250);
    let p_dup = make_proc(701, 700, "browser.exe", 600, 300, 500);

    let (rows, groups) = tree.process_snapshot(
        &[
            p_reused_parent,
            p_older_child,
            p_cyc_a,
            p_cyc_b,
            p_root,
            p_child,
            p_grand,
            p_dup,
        ],
        1_700_000_010_000,
        10_000,
        false,
    );

    let by_pid: HashMap<u32, &FlatProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();

    // PID reuse rejected
    assert_eq!(
        by_pid[&501].parent_status,
        ParentLinkStatus::PidReusedMismatch { parent_pid: 500 }
    );
    // Cycle broken cleanly (at least one of 600/601 has CycleBroken)
    assert!(
        matches!(
            by_pid[&600].parent_status,
            ParentLinkStatus::CycleBroken { .. }
        ) || matches!(
            by_pid[&601].parent_status,
            ParentLinkStatus::CycleBroken { .. }
        )
    );

    // Unique descendants counted once
    let sub = collect_subtree_unique_pids(700, &by_pid);
    assert_eq!(sub, vec![700, 701, 702]);

    // App group counted each browser process once (200 + 300 + 150 = 650 MiB, NOT 950 MiB)
    let bg = groups
        .iter()
        .find(|g| g.group_key == "browser.exe")
        .unwrap();
    assert_eq!(bg.process_count, 3);
    assert_eq!(bg.sum_private_ws_bytes, 650 * MIB);
    // Max total WS is 500 MiB (never summed to 1150 MiB!)
    assert_eq!(bg.max_total_ws_bytes, 500 * MIB);
}

#[test]
fn policy_abandoned_worker_grace_period_legit_detached_and_dismiss_undo() {
    let mut tree = ProcessTreeEngine::new(4);
    let mut policy = MemoryPolicyEngine::new(PolicyConfig {
        abandoned_grace_secs: 60,
        abandoned_min_private_bytes: 64 * MIB,
        abandoned_max_idle_cpu_pct: 0.5,
        ..Default::default()
    });

    // T=0s: parent 800 alive, worker 801 alive, unknown-parent 802 alive, svchost 803 alive
    let p_parent = make_proc(800, 4, "launcher.exe", 1000, 100, 150);
    let p_worker = make_proc(801, 800, "worker.exe", 1100, 128, 160);
    let p_unknown = make_proc(802, 9999, "orphan_unknown.exe", 1200, 200, 220);
    let mut p_svc = make_proc(803, 800, "svchost.exe", 1150, 200, 250);
    p_svc.is_service = true;

    let (rows0, _) = tree.process_snapshot(
        &[p_parent, p_worker.clone(), p_unknown.clone(), p_svc.clone()],
        1_700_000_000_000,
        10_000,
        false,
    );
    assert!(policy.evaluate(&rows0, 10_000, false).is_empty());

    // T=20s: parent 800 exits! Worker 801 stays idle with 128 MiB. Grace period (60s) NOT elapsed yet.
    let (rows1, _) = tree.process_snapshot(
        &[p_worker.clone(), p_unknown.clone(), p_svc.clone()],
        1_700_000_020_000,
        30_000,
        false,
    );
    assert!(policy.evaluate(&rows1, 30_000, false).is_empty());

    // T=95s (65s after exit): grace period elapsed!
    let (rows2, _) = tree.process_snapshot(
        &[p_worker.clone(), p_unknown.clone(), p_svc.clone()],
        1_700_000_095_000,
        105_000,
        false,
    );
    let f2 = policy.evaluate(&rows2, 105_000, false);
    // Only worker 801 should be flagged; unknown parent 802 and service host 803 must NOT be flagged!
    assert_eq!(f2.len(), 1);
    assert_eq!(f2[0].pid, 801);
    assert_eq!(f2[0].kind, FindingKind::PossibleAbandonedWorker);

    // Dismiss -> disappears -> Undo -> reappears
    let key = f2[0].key.clone();
    policy.dismiss(key);
    assert!(policy.evaluate(&rows2, 106_000, false).is_empty());
    assert!(policy.undo().is_some());
    assert_eq!(policy.evaluate(&rows2, 107_000, false).len(), 1);

    // Ignore by process name -> disappears
    policy.ignore_process_name("worker.exe");
    assert!(policy.evaluate(&rows2, 108_000, false).is_empty());
}

#[test]
fn policy_sustained_growth_vs_single_spike() {
    let mut tree = ProcessTreeEngine::new(4);
    let mut policy = MemoryPolicyEngine::new(PolicyConfig {
        growth_min_duration_secs: 60,
        growth_min_samples: 5,
        growth_min_delta_bytes: 50 * MIB,
        growth_min_pct: 20.0,
        ..Default::default()
    });

    // Steady growth over 5 samples (0s..80s): 100 -> 120 -> 140 -> 160 -> 180 MiB
    // Single spike process: 100 -> 200 -> 100 -> 100 -> 100 MiB (must NOT trigger)
    let mut last_findings = Vec::new();
    for i in 0..5u64 {
        let t_ms = 10_000 + i * 20_000;
        let p_grow = make_proc(900, 4, "leaker.exe", 500, 100 + i * 20, 150 + i * 20);
        let spike_mib = if i == 1 { 220 } else { 100 };
        let p_spike = make_proc(901, 4, "spiky.exe", 500, spike_mib, spike_mib + 20);
        let (rows, _) =
            tree.process_snapshot(&[p_grow, p_spike], 1_700_000_000_000 + t_ms, t_ms, false);
        last_findings = policy.evaluate(&rows, t_ms, false);
    }

    assert_eq!(last_findings.len(), 1);
    assert_eq!(last_findings[0].pid, 900);
    assert_eq!(last_findings[0].kind, FindingKind::SustainedMemoryGrowth);
}

#[test]
fn alerts_thresholds_sustain_cooldown_hysteresis_and_wake_suppression() {
    let mut acc = MemoryAccountingEngine::new(300);
    let mut alerts = LowMemoryAlertEngine::new();
    let cfg = AlertConfig {
        enabled: true,
        available_mib_threshold: 1024,
        available_pct_threshold: 10.0,
        sustain_secs: 30,
        require_corroboration: true,
        commit_pct_threshold: 85.0,
        pages_per_sec_threshold: 200.0,
        cooldown_secs: 300,
        recovery_margin_mib: 512,
        recovery_margin_pct: 5.0,
        resume_grace_secs: 60,
    };

    let mut make_low = |mono_ms: u64, avail_mib: u64, commit_gib: u64| {
        let mut r = make_sys_raw(mono_ms, 16, 1);
        r.available_physical_bytes = avail_mib * MIB;
        r.commit_current_bytes = Some(commit_gib * GIB);
        r.commit_limit_bytes = Some(20 * GIB);
        acc.ingest(&r, &[])
    };

    // Low RAM (900 MiB) WITHOUT corroboration (commit 10/20 = 50%, pages=16.5) -> no alert
    let b0 = make_low(10_000, 900, 10);
    assert!(alerts.evaluate(&cfg, &b0, &[]).is_none());

    // Low RAM WITH corroboration (commit 18/20 = 90%) starts sustain timer at T=20s
    let b1 = make_low(20_000, 900, 18);
    assert!(alerts.evaluate(&cfg, &b1, &[]).is_none()); // 0s sustained < 30s
    let b1b = make_low(35_000, 880, 18);
    assert!(alerts.evaluate(&cfg, &b1b, &[]).is_none()); // 15s sustained < 30s

    // Still low at T=55s (35s sustained) -> FIRES!
    let b2 = make_low(55_000, 850, 18);
    let ev = alerts.evaluate(&cfg, &b2, &[]);
    assert!(ev.is_some());
    assert!(alerts.is_latched());

    // Stays latched while below hysteresis recovery (1024 + 512 = 1536 MiB AND 15% = 2457 MiB)
    let b3 = make_low(65_000, 1400, 18);
    assert!(alerts.evaluate(&cfg, &b3, &[]).is_none());
    assert!(alerts.is_latched());

    // Recovers well above hysteresis (4096 MiB = 25%) -> unlatches
    let b4 = make_low(75_000, 4096, 10);
    assert!(alerts.evaluate(&cfg, &b4, &[]).is_none());
    assert!(!alerts.is_latched());

    // Drops low again within cooldown (300s) -> suppressed by cooldown
    for t in [90_000, 105_000, 120_000, 135_000] {
        let bx = make_low(t, 800, 18);
        assert!(alerts.evaluate(&cfg, &bx, &[]).is_none());
    }

    // Wake/resume discontinuity (60s jump from 135s -> 400s) suppresses during resume_grace_secs (60s)
    let bw = make_low(400_000, 800, 18);
    assert!(bw.discontinuity_detected);
    assert!(alerts.evaluate(&cfg, &bw, &[]).is_none());
    for t in [415_000, 430_000, 450_000] {
        let bx = make_low(t, 800, 18);
        assert!(alerts.evaluate(&cfg, &bx, &[]).is_none());
    }

    // After resume grace expires (T=465s) + sustain 35s (T=500s) -> fires again!
    let b7 = make_low(465_000, 800, 18);
    assert!(alerts.evaluate(&cfg, &b7, &[]).is_none());
    let b7b = make_low(485_000, 800, 18);
    assert!(alerts.evaluate(&cfg, &b7b, &[]).is_none());
    let b8 = make_low(500_000, 800, 18);
    assert!(alerts.evaluate(&cfg, &b8, &[]).is_some());
}

struct FakeCloseExecutor {
    now: u64,
    avail: u64,
    outcomes: HashMap<u32, (CloseActionOutcome, u64, i64)>,
    priv_mem: HashMap<u32, u64>,
}

impl ProcessCloseExecutor for FakeCloseExecutor {
    fn now_unix_ms(&self) -> u64 {
        self.now
    }
    fn read_available_bytes(&self) -> u64 {
        self.avail
    }
    fn read_target_private_bytes(&self, target: &CloseTarget) -> u64 {
        *self.priv_mem.get(&target.pid).unwrap_or(&0)
    }
    fn revalidate_and_request_close(&mut self, target: &CloseTarget) -> CloseActionOutcome {
        self.now += 1500;
        if let Some((out, remaining_priv, avail_delta)) = self.outcomes.get(&target.pid).cloned() {
            self.priv_mem.insert(target.pid, remaining_priv);
            self.avail = (self.avail as i64 + avail_delta).max(0) as u64;
            out
        } else {
            CloseActionOutcome::AlreadyExited
        }
    }
}

#[test]
fn safe_close_eligibility_and_fake_executor_verification() {
    let ctx = CloseContext {
        current_pid: 4242,
        current_session_id: 1,
        current_is_elevated: false,
    };

    let make_row = |pid: u32, name: &str, visible: bool| FlatProcessRow {
        identity: Some(ProcessIdentity {
            pid,
            create_time_100ns: 1000,
        }),
        pid,
        parent_pid: 4,
        name: name.into(),
        parent_status: ParentLinkStatus::Root,
        age_secs: Some(300),
        private_ws_bytes: Some(256 * MIB),
        private_ws_is_estimate: false,
        total_ws_bytes: Some(300 * MIB),
        private_commit_bytes: Some(280 * MIB),
        cpu_pct: Some(0.1),
        private_ws_delta_bytes: Some(0),
        session_id: Some(1),
        has_visible_window: visible,
        window_title: visible.then(|| "Document - Editor".into()),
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
        sustained_high_secs: 0,
        peak_cpu_pct: Some(0.1),
        peak_private_ws_bytes: Some(256 * MIB),
        sustained_private_ws_bytes: Some(256 * MIB),
        is_current_user: Some(true),
        owner_id: Some("S-1-5-21-1000".into()),
        is_rustyscan_worker: false,
        is_short_lived_build_tool: false,
        browser_attribution: None,
        recommendation: None,
    };

    assert!(matches!(
        evaluate_close_eligibility(&make_row(4242, "RustyScan.exe", true), &ctx),
        CloseEligibility::Excluded(ExcludeReason::SelfProcess)
    ));
    assert!(matches!(
        evaluate_close_eligibility(&make_row(4, "System", false), &ctx),
        CloseEligibility::Excluded(ExcludeReason::SystemProcess)
    ));
    assert!(matches!(
        evaluate_close_eligibility(&make_row(200, "MsMpEng.exe", false), &ctx),
        CloseEligibility::Excluded(ExcludeReason::SecurityOrAntivirus)
    ));
    assert!(matches!(
        evaluate_close_eligibility(&make_row(201, "svchost.exe", false), &ctx),
        CloseEligibility::Excluded(ExcludeReason::ServiceHost)
    ));

    let mut elev = make_row(202, "admin_tool.exe", true);
    elev.is_elevated = Some(true);
    assert!(matches!(
        evaluate_close_eligibility(&elev, &ctx),
        CloseEligibility::Excluded(ExcludeReason::ElevatedProcess)
    ));

    let mut other_sess = make_row(203, "user_app.exe", true);
    other_sess.session_id = Some(2);
    assert!(matches!(
        evaluate_close_eligibility(&other_sess, &ctx),
        CloseEligibility::Excluded(ExcludeReason::OtherUserSession)
    ));

    // Background helper without visible window -> GuidanceOnly
    assert!(matches!(
        evaluate_close_eligibility(&make_row(204, "helper.exe", false), &ctx),
        CloseEligibility::GuidanceOnly { .. }
    ));

    // Visible user app -> Eligible
    assert!(matches!(
        evaluate_close_eligibility(&make_row(205, "notepad.exe", true), &ctx),
        CloseEligibility::Eligible { .. }
    ));

    // Fake executor: 1 graceful close, 1 user refusal, 1 identity change abort, negative net available delta
    let targets = vec![
        CloseTarget {
            pid: 205,
            create_time_100ns: 1000,
            name: "notepad.exe".into(),
            session_id: 1,
            window_title: Some("Notes".into()),
            private_ws_bytes: 200 * MIB,
        },
        CloseTarget {
            pid: 206,
            create_time_100ns: 1000,
            name: "editor.exe".into(),
            session_id: 1,
            window_title: Some("Unsaved".into()),
            private_ws_bytes: 300 * MIB,
        },
        CloseTarget {
            pid: 207,
            create_time_100ns: 1000,
            name: "stale.exe".into(),
            session_id: 1,
            window_title: None,
            private_ws_bytes: 100 * MIB,
        },
    ];

    let mut fake = FakeCloseExecutor {
        now: 1_700_000_000_000,
        avail: 2000 * MIB,
        outcomes: HashMap::from([
            (
                205,
                (CloseActionOutcome::ClosedGracefully, 0, -(50 * MIB as i64)),
            ),
            (
                206,
                (
                    CloseActionOutcome::StillRunningUserPromptOrRefused,
                    300 * MIB,
                    0,
                ),
            ),
            (
                207,
                (CloseActionOutcome::IdentityChangedAborted, 100 * MIB, 0),
            ),
        ]),
        priv_mem: HashMap::from([(205, 200 * MIB), (206, 300 * MIB), (207, 100 * MIB)]),
    };

    let rep = execute_review_close(&mut fake, &targets);
    assert_eq!(rep.items[0].outcome, CloseActionOutcome::ClosedGracefully);
    assert_eq!(
        rep.items[1].outcome,
        CloseActionOutcome::StillRunningUserPromptOrRefused
    );
    assert_eq!(
        rep.items[2].outcome,
        CloseActionOutcome::IdentityChangedAborted
    );
    // Honestly reports negative system delta and actual private RAM freed
    assert_eq!(rep.available_delta_bytes, -(50 * MIB as i64));
    assert_eq!(rep.private_delta_bytes, 200 * MIB as i64);
    assert!(rep.finished_unix_ms > rep.started_unix_ms);
}

#[test]
fn export_sanitizes_user_paths_and_window_titles() {
    assert_eq!(
        sanitize_path(
            r"C:\Users\Alice\AppData\Local\App\app.exe",
            Some(r"C:\Users\Alice")
        ),
        r"<USER_PROFILE>\AppData\Local\App\app.exe"
    );
    assert_eq!(
        sanitize_path(r"C:\Users\Bob\Downloads\tool.exe", None),
        r"C:\Users\<USER>\Downloads\tool.exe"
    );

    let mut acc = MemoryAccountingEngine::new(300);
    let mut tree = ProcessTreeEngine::new(4);
    let raw = make_sys_raw(10_000, 16, 8);
    let mut p = make_proc(100, 4, "editor.exe", 1000, 120, 150);
    p.has_visible_window = true;
    p.window_title = Some("SecretPasswordList.txt".into());
    p.image_path = Some(r"C:\Users\Alice\Apps\editor.exe".into());

    let breakdown = acc.ingest(&raw, &[p.clone()]);
    let (processes, groups) = tree.process_snapshot(&[p], 1_700_000_010_000, 10_000, false);
    let snap = MemorySnapshot {
        breakdown,
        processes,
        groups,
        findings: vec![],
        history: acc.history(),
        spike_history: None,
        browser_summary: None,
    };

    let json_out = export_json(&snap, Some(r"C:\Users\Alice")).unwrap();
    assert!(!json_out.contains("Alice"));
    assert!(!json_out.contains("SecretPasswordList"));
    assert!(json_out.contains("<USER_PROFILE>"));

    let csv_out = export_csv(&snap, Some(r"C:\Users\Alice"));
    assert!(!csv_out.contains("Alice"));
    assert!(!csv_out.contains("SecretPasswordList"));
}
