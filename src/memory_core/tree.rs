use crate::memory_core::{
    browser_procs::{
        build_browser_runtime_summary, classify_browser_process, SanitizedBrowserFlags,
        VerifiedBrowserCatalog,
    },
    cleanup::CloseContext,
    model::*,
    recommendations::{
        evaluate_process_recommendation, is_rustyscan_process_name, is_short_lived_build_tool_name,
    },
};
use std::collections::{HashMap, HashSet, VecDeque};

/// Windows FILETIME epoch offset (1601-01-01 to 1970-01-01) in 100-nanosecond ticks.
const FILETIME_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

#[derive(Clone, Debug)]
struct PrevProcState {
    first_seen_private_ws: Option<u64>,
    last_cpu_100ns: Option<u64>,
    last_io_read: Option<u64>,
    last_io_write: Option<u64>,
    last_io_other: Option<u64>,
    last_monotonic_ms: u64,
    cpu_window: VecDeque<f64>,
    pws_window: VecDeque<u64>,
    high_since_ms: Option<u64>,
    peak_cpu_pct: f64,
    peak_private_ws_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ExitedParentInfo {
    pub pid: u32,
    pub name: String,
    pub create_time_100ns: u64,
    pub exited_at_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessTreeEngine {
    prev_by_identity: HashMap<ProcessIdentity, PrevProcState>,
    prev_pid_map: HashMap<u32, (String, u64)>,
    known_exited_parents: HashMap<u32, ExitedParentInfo>,
    cpu_count: u32,
}

impl ProcessTreeEngine {
    pub fn new(cpu_count: u32) -> Self {
        Self {
            cpu_count: cpu_count.max(1),
            ..Default::default()
        }
    }

    pub fn known_exited_parents(&self) -> &HashMap<u32, ExitedParentInfo> {
        &self.known_exited_parents
    }

    /// Build validated parent/child flat process rows and deduplicated app-group rows.
    pub fn process_snapshot(
        &mut self,
        samples: &[RawProcessSample],
        now_unix_ms: u64,
        monotonic_ms: u64,
        discontinuity: bool,
    ) -> (Vec<FlatProcessRow>, Vec<AppGroupRow>) {
        // 1. Index current processes by PID (defensive deduplication if snapshot repeats a PID).
        let mut by_pid: HashMap<u32, &RawProcessSample> = HashMap::with_capacity(samples.len());
        for s in samples {
            by_pid.entry(s.pid).or_insert(s);
        }

        // 2. Record any previously alive PID that disappeared as a known exited parent.
        for (old_pid, (old_name, old_ct)) in &self.prev_pid_map {
            let still_same = by_pid
                .get(old_pid)
                .is_some_and(|p| p.create_time_100ns.unwrap_or(0) == *old_ct);
            if !still_same {
                self.known_exited_parents.insert(
                    *old_pid,
                    ExitedParentInfo {
                        pid: *old_pid,
                        name: old_name.clone(),
                        create_time_100ns: *old_ct,
                        exited_at_ms: monotonic_ms,
                    },
                );
            }
        }
        // Keep exited parent map bounded (retain most recent 4096).
        if self.known_exited_parents.len() > 4096 {
            let cutoff = monotonic_ms.saturating_sub(3_600_000);
            self.known_exited_parents
                .retain(|_, v| v.exited_at_ms >= cutoff);
        }

        // 3. Validate parent links with creation-time check and cycle guard.
        let mut parent_status_map: HashMap<u32, ParentLinkStatus> =
            HashMap::with_capacity(by_pid.len());
        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();

        for (&pid, proc_s) in &by_pid {
            let ppid = proc_s.parent_pid;
            if pid == 0 || pid == 4 || ppid == 0 || ppid == pid {
                parent_status_map.insert(pid, ParentLinkStatus::Root);
                continue;
            }
            if let Some(parent_s) = by_pid.get(&ppid) {
                match (parent_s.create_time_100ns, proc_s.create_time_100ns) {
                    (Some(p_ct), Some(c_ct)) if p_ct > c_ct => {
                        parent_status_map.insert(
                            pid,
                            ParentLinkStatus::PidReusedMismatch { parent_pid: ppid },
                        );
                    }
                    (Some(p_ct), Some(_)) => {
                        parent_status_map.insert(
                            pid,
                            ParentLinkStatus::Verified(ProcessIdentity {
                                pid: ppid,
                                create_time_100ns: p_ct,
                            }),
                        );
                    }
                    _ => {
                        parent_status_map
                            .insert(pid, ParentLinkStatus::UnknownMissing { parent_pid: ppid });
                    }
                }
            } else if let Some(exited) = self.known_exited_parents.get(&ppid) {
                let valid_order = proc_s
                    .create_time_100ns
                    .is_none_or(|c_ct| exited.create_time_100ns <= c_ct);
                if valid_order {
                    parent_status_map.insert(
                        pid,
                        ParentLinkStatus::ExitedParent {
                            parent_pid: ppid,
                            parent_name: exited.name.clone(),
                            exited_at_ms: exited.exited_at_ms,
                        },
                    );
                } else {
                    parent_status_map
                        .insert(pid, ParentLinkStatus::UnknownMissing { parent_pid: ppid });
                }
            } else {
                parent_status_map
                    .insert(pid, ParentLinkStatus::UnknownMissing { parent_pid: ppid });
            }
        }

        // Break any cycles in Verified parent links.
        let pids: Vec<u32> = by_pid.keys().copied().collect();
        for start_pid in pids {
            let mut visited = HashSet::new();
            let mut cur = start_pid;
            visited.insert(cur);
            while let Some(ParentLinkStatus::Verified(parent_id)) = parent_status_map.get(&cur) {
                let next = parent_id.pid;
                if !visited.insert(next) {
                    parent_status_map
                        .insert(cur, ParentLinkStatus::CycleBroken { parent_pid: next });
                    break;
                }
                cur = next;
            }
        }

        // Populate verified children map and compute tree depth.
        for (&pid, status) in &parent_status_map {
            if let ParentLinkStatus::Verified(parent_id) = status {
                children_map.entry(parent_id.pid).or_default().push(pid);
            }
        }
        for kids in children_map.values_mut() {
            kids.sort_unstable();
        }

        let mut depth_map: HashMap<u32, usize> = HashMap::with_capacity(by_pid.len());
        for &pid in by_pid.keys() {
            let mut depth = 0usize;
            let mut cur = pid;
            let mut guard = HashSet::new();
            while let Some(ParentLinkStatus::Verified(parent_id)) = parent_status_map.get(&cur) {
                if !guard.insert(cur) || depth >= 64 {
                    break;
                }
                depth += 1;
                cur = parent_id.pid;
            }
            depth_map.insert(pid, depth);
        }

        // 4. Compute normalized CPU %, I/O rates, sustained usage, peaks, age, and Private WS delta.
        let now_filetime_100ns = now_unix_ms
            .saturating_mul(10_000)
            .saturating_add(FILETIME_UNIX_EPOCH_100NS);

        let mut next_prev_identity: HashMap<ProcessIdentity, PrevProcState> =
            HashMap::with_capacity(by_pid.len());
        let mut next_pid_map: HashMap<u32, (String, u64)> = HashMap::with_capacity(by_pid.len());
        let mut flat_rows: Vec<FlatProcessRow> = Vec::with_capacity(by_pid.len());

        for (&pid, s) in &by_pid {
            let identity = s.create_time_100ns.map(|ct| ProcessIdentity {
                pid,
                create_time_100ns: ct,
            });
            if let Some(ct) = s.create_time_100ns {
                next_pid_map.insert(pid, (s.name.clone(), ct));
            }

            let age_secs = s.create_time_100ns.and_then(|ct| {
                if ct > 0 && now_filetime_100ns >= ct {
                    Some((now_filetime_100ns - ct) / 10_000_000)
                } else {
                    None
                }
            });

            let mut cpu_pct = None;
            let mut private_ws_delta = None;
            let mut io_read_bps = None;
            let mut io_write_bps = None;
            let mut io_total_bps = None;
            let mut sustained_cpu_pct = None;
            let mut sustained_private_ws = s.private_working_set_bytes;
            let mut sustained_high_secs = 0u64;
            let mut peak_cpu_pct = None;
            let mut peak_private_ws = s.private_working_set_bytes;

            if let Some(ref id) = identity {
                if let Some(prev) = self.prev_by_identity.get(id) {
                    let dt_ms = monotonic_ms.saturating_sub(prev.last_monotonic_ms);
                    let dt_secs = dt_ms as f64 / 1000.0;
                    if !discontinuity && dt_ms > 0 {
                        if let (Some(cur_cpu), Some(prev_cpu)) =
                            (s.cpu_time_100ns, prev.last_cpu_100ns)
                        {
                            if cur_cpu >= prev_cpu {
                                let d_cpu_100ns = (cur_cpu - prev_cpu) as f64;
                                let d_wall_100ns = (dt_ms as f64) * 10_000.0;
                                if d_wall_100ns > 0.0 {
                                    let raw_pct = (d_cpu_100ns
                                        / (d_wall_100ns * self.cpu_count as f64))
                                        * 100.0;
                                    cpu_pct = Some(raw_pct.clamp(0.0, 100.0));
                                }
                            }
                        }
                        if dt_secs > 0.0 {
                            if let (Some(cr), Some(pr)) = (s.io_read_bytes, prev.last_io_read) {
                                if cr >= pr {
                                    io_read_bps = Some((cr - pr) as f64 / dt_secs);
                                }
                            }
                            if let (Some(cw), Some(pw)) = (s.io_write_bytes, prev.last_io_write) {
                                if cw >= pw {
                                    io_write_bps = Some((cw - pw) as f64 / dt_secs);
                                }
                            }
                            let other_bps = match (s.io_other_bytes, prev.last_io_other) {
                                (Some(co), Some(po)) if co >= po => (co - po) as f64 / dt_secs,
                                _ => 0.0,
                            };
                            if io_read_bps.is_some() || io_write_bps.is_some() {
                                io_total_bps = Some(
                                    io_read_bps.unwrap_or(0.0)
                                        + io_write_bps.unwrap_or(0.0)
                                        + other_bps,
                                );
                            }
                        }
                    }
                    if let (Some(cur_pws), Some(first_pws)) =
                        (s.private_working_set_bytes, prev.first_seen_private_ws)
                    {
                        private_ws_delta = Some(cur_pws as i64 - first_pws as i64);
                    }

                    let mut cpu_win = if discontinuity {
                        VecDeque::with_capacity(20)
                    } else {
                        prev.cpu_window.clone()
                    };
                    if let Some(c) = cpu_pct {
                        cpu_win.push_back(c);
                        while cpu_win.len() > 20 {
                            cpu_win.pop_front();
                        }
                    }
                    if !cpu_win.is_empty() {
                        sustained_cpu_pct =
                            Some(cpu_win.iter().sum::<f64>() / cpu_win.len() as f64);
                    }

                    let mut pws_win = if discontinuity {
                        VecDeque::with_capacity(20)
                    } else {
                        prev.pws_window.clone()
                    };
                    if let Some(pws) = s.private_working_set_bytes {
                        pws_win.push_back(pws);
                        while pws_win.len() > 20 {
                            pws_win.pop_front();
                        }
                    }
                    if !pws_win.is_empty() {
                        let sum_u128: u128 = pws_win.iter().map(|&v| v as u128).sum();
                        sustained_private_ws = Some((sum_u128 / pws_win.len() as u128) as u64);
                    }

                    let is_high_now = cpu_pct.is_some_and(|c| c >= 15.0)
                        || s.private_working_set_bytes.is_some_and(|p| p >= 512 * MIB)
                        || io_total_bps.is_some_and(|b| b >= (10 * MIB) as f64)
                        || s.gpu_pct.is_some_and(|g| g >= 25.0);
                    let high_since_ms = if discontinuity || !is_high_now {
                        None
                    } else {
                        Some(prev.high_since_ms.unwrap_or(monotonic_ms))
                    };
                    if let Some(hs) = high_since_ms {
                        sustained_high_secs = monotonic_ms.saturating_sub(hs) / 1000;
                    }

                    let next_peak_cpu = prev.peak_cpu_pct.max(cpu_pct.unwrap_or(0.0));
                    let next_peak_pws = prev
                        .peak_private_ws_bytes
                        .max(s.private_working_set_bytes.unwrap_or(0));
                    peak_cpu_pct =
                        (next_peak_cpu > 0.0 || cpu_pct.is_some()).then_some(next_peak_cpu);
                    peak_private_ws = (next_peak_pws > 0).then_some(next_peak_pws);

                    next_prev_identity.insert(
                        id.clone(),
                        PrevProcState {
                            first_seen_private_ws: prev
                                .first_seen_private_ws
                                .or(s.private_working_set_bytes),
                            last_cpu_100ns: s.cpu_time_100ns,
                            last_io_read: s.io_read_bytes,
                            last_io_write: s.io_write_bytes,
                            last_io_other: s.io_other_bytes,
                            last_monotonic_ms: monotonic_ms,
                            cpu_window: cpu_win,
                            pws_window: pws_win,
                            high_since_ms,
                            peak_cpu_pct: next_peak_cpu,
                            peak_private_ws_bytes: next_peak_pws,
                        },
                    );
                } else {
                    let mut pws_win = VecDeque::with_capacity(20);
                    if let Some(pws) = s.private_working_set_bytes {
                        pws_win.push_back(pws);
                    }
                    let is_high_now = s.private_working_set_bytes.is_some_and(|p| p >= 512 * MIB)
                        || s.gpu_pct.is_some_and(|g| g >= 25.0);
                    next_prev_identity.insert(
                        id.clone(),
                        PrevProcState {
                            first_seen_private_ws: s.private_working_set_bytes,
                            last_cpu_100ns: s.cpu_time_100ns,
                            last_io_read: s.io_read_bytes,
                            last_io_write: s.io_write_bytes,
                            last_io_other: s.io_other_bytes,
                            last_monotonic_ms: monotonic_ms,
                            cpu_window: VecDeque::with_capacity(20),
                            pws_window: pws_win,
                            high_since_ms: is_high_now.then_some(monotonic_ms),
                            peak_cpu_pct: 0.0,
                            peak_private_ws_bytes: s.private_working_set_bytes.unwrap_or(0),
                        },
                    );
                }
            }

            let is_rustyscan = is_rustyscan_process_name(&s.name, pid);
            let is_build = is_short_lived_build_tool_name(&s.name);

            flat_rows.push(FlatProcessRow {
                identity,
                pid,
                parent_pid: s.parent_pid,
                name: s.name.clone(),
                parent_status: parent_status_map
                    .get(&pid)
                    .cloned()
                    .unwrap_or(ParentLinkStatus::Root),
                age_secs,
                private_ws_bytes: s.private_working_set_bytes,
                private_ws_is_estimate: s.private_ws_is_estimate,
                total_ws_bytes: s.total_working_set_bytes,
                private_commit_bytes: s.private_commit_bytes,
                cpu_pct,
                private_ws_delta_bytes: private_ws_delta,
                session_id: s.session_id,
                has_visible_window: s.has_visible_window,
                window_title: s.window_title.clone(),
                is_elevated: s.is_elevated,
                is_protected: s.is_protected,
                is_service: s.is_service,
                access_denied: s.access_denied,
                image_path: s.image_path.clone(),
                child_pids: children_map.get(&pid).cloned().unwrap_or_default(),
                tree_depth: *depth_map.get(&pid).unwrap_or(&0),
                publisher: s.publisher.clone(),
                publisher_verified: s.publisher_verified,
                io_read_bytes_per_sec: io_read_bps,
                io_write_bytes_per_sec: io_write_bps,
                io_bytes_per_sec: io_total_bps,
                gpu_pct: s.gpu_pct,
                gpu_dedicated_bytes: s.gpu_dedicated_bytes,
                sustained_cpu_pct,
                sustained_private_ws_bytes: sustained_private_ws,
                sustained_high_secs,
                peak_cpu_pct,
                peak_private_ws_bytes: peak_private_ws,
                is_current_user: s.is_current_user,
                owner_id: s.owner_id.clone(),
                is_rustyscan_worker: is_rustyscan,
                is_short_lived_build_tool: is_build,
                browser_attribution: None,
                recommendation: None,
            });
        }

        self.prev_by_identity = next_prev_identity;
        self.prev_pid_map = next_pid_map;

        // 5. Build App-Group view: count every descendant/process EXACTLY ONCE.
        let groups = aggregate_app_groups(&flat_rows);

        // Sort flat rows by Private WS desc, then PID asc for deterministic ordering.
        flat_rows.sort_by(|a, b| {
            b.private_ws_bytes
                .unwrap_or(0)
                .cmp(&a.private_ws_bytes.unwrap_or(0))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        (flat_rows, groups)
    }
}

/// Enrich process rows and recompute app groups with evidence-based browser attribution,
/// multi-factor `Keep / Review / Consider closing` recommendations, and a `BrowserRuntimeSummary`.
pub fn enrich_rows_and_groups(
    rows: &mut [FlatProcessRow],
    raw_samples: &[RawProcessSample],
    breakdown: &SystemMemoryBreakdown,
    findings: &[MemoryFinding],
    catalog: &VerifiedBrowserCatalog,
    tab_status: TabIntegrationStatus,
    close_ctx: &CloseContext,
) -> (Vec<AppGroupRow>, BrowserRuntimeSummary) {
    let flags_by_pid: HashMap<u32, &SanitizedBrowserFlags> = raw_samples
        .iter()
        .filter_map(|s| s.browser_flags.as_ref().map(|f| (s.pid, f)))
        .collect();

    for r in rows.iter_mut() {
        r.browser_attribution =
            classify_browser_process(r, flags_by_pid.get(&r.pid).copied(), catalog, &tab_status);
        r.recommendation = Some(evaluate_process_recommendation(
            r, breakdown, findings, close_ctx,
        ));
    }

    let browser_summary = build_browser_runtime_summary(rows, catalog, tab_status);
    let groups = aggregate_app_groups(rows);
    (groups, browser_summary)
}

/// Groups processes by normalized executable name while guaranteeing each PID is counted once.
pub fn aggregate_app_groups(rows: &[FlatProcessRow]) -> Vec<AppGroupRow> {
    let mut grouped: HashMap<String, Vec<&FlatProcessRow>> = HashMap::new();
    let mut seen_pids: HashSet<u32> = HashSet::with_capacity(rows.len());

    for r in rows {
        if !seen_pids.insert(r.pid) {
            continue; // Strict duplicate prevention
        }
        let key = r.name.to_ascii_lowercase();
        grouped.entry(key).or_default().push(r);
    }

    let mut out: Vec<AppGroupRow> = Vec::with_capacity(grouped.len());
    for (group_key, members) in grouped {
        let display_name = members
            .first()
            .map(|m| m.name.clone())
            .unwrap_or_else(|| group_key.clone());

        let mut sum_pws = 0u64;
        let mut has_estimates = false;
        let mut max_tws = 0u64;
        let mut sum_commit = 0u64;
        let mut sum_cpu = 0.0f64;
        let mut sum_sustained_cpu = 0.0f64;
        let mut sum_io = 0.0f64;
        let mut sum_gpu_pct: Option<f64> = None;
        let mut sum_gpu_mem: Option<u64> = None;
        let mut peak_pws = 0u64;
        let mut peak_cpu = 0.0f64;
        let mut net_delta = 0i64;
        let mut has_visible_window = false;
        let mut primary_title = None;
        let mut root_pid = None;
        let mut publisher: Option<String> = None;
        let mut publisher_verified = false;
        let mut browser_family: Option<String> = None;
        let mut browser_profiles: Vec<String> = Vec::new();
        let mut strongest_verdict: Option<RecommendationVerdict> = None;
        let mut member_pids = Vec::with_capacity(members.len());

        let mut best_depth = usize::MAX;

        for m in &members {
            member_pids.push(m.pid);
            if let Some(pws) = m.private_ws_bytes {
                sum_pws = sum_pws.saturating_add(pws);
            }
            if m.private_ws_is_estimate {
                has_estimates = true;
            }
            if let Some(tws) = m.total_ws_bytes {
                max_tws = max_tws.max(tws);
            }
            if let Some(c) = m.private_commit_bytes {
                sum_commit = sum_commit.saturating_add(c);
            }
            if let Some(cpu) = m.cpu_pct {
                sum_cpu += cpu;
            }
            if let Some(sc) = m.sustained_cpu_pct {
                sum_sustained_cpu += sc;
            }
            if let Some(io) = m.io_bytes_per_sec {
                sum_io += io;
            }
            if let Some(gp) = m.gpu_pct {
                sum_gpu_pct = Some(sum_gpu_pct.unwrap_or(0.0) + gp);
            }
            if let Some(gm) = m.gpu_dedicated_bytes {
                sum_gpu_mem = Some(sum_gpu_mem.unwrap_or(0).saturating_add(gm));
            }
            peak_pws = peak_pws.saturating_add(
                m.peak_private_ws_bytes
                    .unwrap_or(m.private_ws_bytes.unwrap_or(0)),
            );
            peak_cpu += m.peak_cpu_pct.unwrap_or(m.cpu_pct.unwrap_or(0.0));
            if let Some(d) = m.private_ws_delta_bytes {
                net_delta = net_delta.saturating_add(d);
            }
            if m.has_visible_window {
                has_visible_window = true;
                if primary_title.is_none() {
                    primary_title = m.window_title.clone();
                }
            }
            if publisher.is_none() && m.publisher.is_some() {
                publisher = m.publisher.clone();
                publisher_verified = m.publisher_verified;
            }
            if let Some(ref br) = m.browser_attribution {
                if browser_family.is_none() {
                    browser_family = Some(br.browser_family.clone());
                }
                if let Some(ref pn) = br.profile_display_name {
                    if !browser_profiles.contains(pn) {
                        browser_profiles.push(pn.clone());
                    }
                }
            }
            if let Some(ref rec) = m.recommendation {
                strongest_verdict = Some(match (strongest_verdict, rec.verdict) {
                    (Some(RecommendationVerdict::ConsiderClosing), _)
                    | (_, RecommendationVerdict::ConsiderClosing) => {
                        RecommendationVerdict::ConsiderClosing
                    }
                    (Some(RecommendationVerdict::Review), _)
                    | (_, RecommendationVerdict::Review) => RecommendationVerdict::Review,
                    _ => RecommendationVerdict::Keep,
                });
            }
            if m.tree_depth < best_depth || (m.tree_depth == best_depth && m.has_visible_window) {
                best_depth = m.tree_depth;
                root_pid = Some(m.pid);
            }
        }

        member_pids.sort_unstable();
        out.push(AppGroupRow {
            group_key,
            display_name,
            root_pid,
            process_count: members.len(),
            sum_private_ws_bytes: sum_pws,
            has_estimates,
            max_total_ws_bytes: max_tws,
            sum_private_commit_bytes: sum_commit,
            sum_cpu_pct: sum_cpu.min(100.0),
            net_private_ws_delta_bytes: net_delta,
            has_visible_window,
            primary_window_title: primary_title,
            member_pids,
            sum_io_bytes_per_sec: sum_io,
            sum_gpu_pct: sum_gpu_pct.map(|g| g.min(100.0)),
            sum_gpu_dedicated_bytes: sum_gpu_mem,
            sustained_cpu_pct: sum_sustained_cpu.min(100.0),
            peak_private_ws_bytes: peak_pws,
            peak_cpu_pct: peak_cpu.min(100.0),
            publisher,
            publisher_verified,
            browser_family,
            browser_profile_display_names: browser_profiles,
            recommendation_verdict: strongest_verdict,
        });
    }

    out.sort_by(|a, b| {
        b.sum_private_ws_bytes
            .cmp(&a.sum_private_ws_bytes)
            .then_with(|| a.group_key.cmp(&b.group_key))
    });
    out
}

/// Collects a process and all verified descendants, counting each PID exactly once.
pub fn collect_subtree_unique_pids(
    root_pid: u32,
    by_pid: &HashMap<u32, &FlatProcessRow>,
) -> Vec<u32> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();
    let mut stack = vec![root_pid];
    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        order.push(pid);
        if let Some(row) = by_pid.get(&pid) {
            for &child in row.child_pids.iter().rev() {
                if !visited.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }
    order
}
