use crate::memory_core::model::*;
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Clone, Debug)]
pub struct PolicyConfig {
    /// Grace period after parent exit before flagging a possible abandoned worker (default: 120s).
    pub abandoned_grace_secs: u64,
    /// Minimum retained private working set for abandoned-worker flagging (default: 64 MiB).
    pub abandoned_min_private_bytes: u64,
    /// Maximum average CPU % to consider a worker persistently idle (default: 0.5%).
    pub abandoned_max_idle_cpu_pct: f64,
    /// Minimum sustained observation window for growth detection (default: 180s).
    pub growth_min_duration_secs: u64,
    /// Minimum sample count required for growth detection (default: 6).
    pub growth_min_samples: usize,
    /// Minimum absolute net growth (default: 64 MiB).
    pub growth_min_delta_bytes: u64,
    /// Minimum relative growth percentage (default: 15.0%).
    pub growth_min_pct: f64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            abandoned_grace_secs: 120,
            abandoned_min_private_bytes: 64 * MIB,
            abandoned_max_idle_cpu_pct: 0.5,
            growth_min_duration_secs: 180,
            growth_min_samples: 6,
            growth_min_delta_bytes: 64 * MIB,
            growth_min_pct: 15.0,
        }
    }
}

#[derive(Clone, Debug)]
struct ProcObservation {
    monotonic_ms: u64,
    private_ws_bytes: u64,
}

#[derive(Clone, Debug)]
struct TrackedProcess {
    samples: VecDeque<ProcObservation>,
    parent_exited_since_ms: Option<u64>,
    parent_exited_name: Option<String>,
    parent_exited_pid: Option<u32>,
    idle_since_ms: Option<u64>,
}

/// Legitimate Windows detached infrastructure / service hosts that must never be flagged as abandoned.
fn is_legitimately_detached_system_host(row: &FlatProcessRow) -> bool {
    if row.pid <= 4 || row.is_service || row.is_protected || row.has_visible_window {
        return true;
    }
    let lower = row.name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "idle"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "searchindexer.exe"
            | "ctfmon.exe"
            | "conhost.exe"
            | "dllhost.exe"
            | "wmiprvse.exe"
            | "spoolsv.exe"
            | "audiodg.exe"
            | "msmpeng.exe"
            | "securityhealthservice.exe"
            | "securityhealthsystray.exe"
            | "rustyscan.exe"
    )
}

#[derive(Clone, Debug, Default)]
pub struct MemoryPolicyEngine {
    pub config: PolicyConfig,
    tracked: HashMap<ProcessIdentity, TrackedProcess>,
    pub dismissed_keys: HashSet<String>,
    pub ignored_names: HashSet<String>,
    undo_stack: Vec<FindingDecision>,
}

impl MemoryPolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub fn load_decisions(&mut self, dismissed: HashSet<String>, ignored: HashSet<String>) {
        self.dismissed_keys = dismissed;
        self.ignored_names = ignored;
    }

    pub fn dismiss(&mut self, key: String) {
        if self.dismissed_keys.insert(key.clone()) {
            self.undo_stack.push(FindingDecision::Dismissed { key });
        }
    }

    pub fn ignore_process_name(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        if self.ignored_names.insert(lower.clone()) {
            self.undo_stack.push(FindingDecision::IgnoredName {
                process_name_lower: lower,
            });
        }
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn undo(&mut self) -> Option<FindingDecision> {
        let last = self.undo_stack.pop()?;
        match &last {
            FindingDecision::Dismissed { key } => {
                self.dismissed_keys.remove(key);
            }
            FindingDecision::IgnoredName { process_name_lower } => {
                self.ignored_names.remove(process_name_lower);
            }
        }
        Some(last)
    }

    pub fn evaluate(
        &mut self,
        rows: &[FlatProcessRow],
        monotonic_ms: u64,
        discontinuity: bool,
    ) -> Vec<MemoryFinding> {
        let mut active_ids = HashSet::with_capacity(rows.len());
        let mut findings = Vec::new();

        for row in rows {
            let Some(ref id) = row.identity else {
                continue;
            };
            active_ids.insert(id.clone());

            let entry = self
                .tracked
                .entry(id.clone())
                .or_insert_with(|| TrackedProcess {
                    samples: VecDeque::with_capacity(64),
                    parent_exited_since_ms: None,
                    parent_exited_name: None,
                    parent_exited_pid: None,
                    idle_since_ms: None,
                });

            // On system sleep/resume discontinuity, reset grace timers so wake spikes never false-trigger.
            if discontinuity {
                entry.samples.clear();
                entry.idle_since_ms = None;
            }

            if let Some(pws) = row.private_ws_bytes {
                entry.samples.push_back(ProcObservation {
                    monotonic_ms,
                    private_ws_bytes: pws,
                });
                while entry.samples.len() > 120 {
                    entry.samples.pop_front();
                }
            }

            // Track observed parent exit ONLY when ParentLinkStatus::ExitedParent.
            // UnknownMissing / PidReusedMismatch / Root NEVER trigger abandoned-worker detection.
            match &row.parent_status {
                ParentLinkStatus::ExitedParent {
                    parent_pid,
                    parent_name,
                    exited_at_ms,
                } => {
                    if entry.parent_exited_since_ms.is_none() {
                        entry.parent_exited_since_ms = Some(*exited_at_ms);
                        entry.parent_exited_name = Some(parent_name.clone());
                        entry.parent_exited_pid = Some(*parent_pid);
                    }
                }
                _ => {
                    entry.parent_exited_since_ms = None;
                    entry.parent_exited_name = None;
                    entry.parent_exited_pid = None;
                }
            }

            // Track continuous idleness.
            if let Some(cpu) = row.cpu_pct {
                if cpu <= self.config.abandoned_max_idle_cpu_pct {
                    if entry.idle_since_ms.is_none() {
                        entry.idle_since_ms = Some(monotonic_ms);
                    }
                } else {
                    entry.idle_since_ms = None;
                }
            }

            let lower_name = row.name.to_ascii_lowercase();
            if self.ignored_names.contains(&lower_name) {
                continue;
            }

            // 1. Possible Abandoned Worker detection
            if !is_legitimately_detached_system_host(row) && row.is_elevated != Some(true) {
                if let (Some(exited_ms), Some(idle_ms), Some(pws)) = (
                    entry.parent_exited_since_ms,
                    entry.idle_since_ms,
                    row.private_ws_bytes,
                ) {
                    let after_exit_secs = monotonic_ms.saturating_sub(exited_ms) / 1000;
                    let idle_secs = monotonic_ms.saturating_sub(idle_ms) / 1000;
                    if after_exit_secs >= self.config.abandoned_grace_secs
                        && idle_secs >= self.config.abandoned_grace_secs
                        && pws >= self.config.abandoned_min_private_bytes
                    {
                        let key = format!("abandoned:{}:{}", id.pid, id.create_time_100ns);
                        if !self.dismissed_keys.contains(&key) {
                            let parent_desc =
                                match (&entry.parent_exited_name, entry.parent_exited_pid) {
                                    (Some(n), Some(ppid)) => format!("{n} (PID {ppid})"),
                                    _ => "its parent process".into(),
                                };
                            let confidence = if after_exit_secs
                                >= self.config.abandoned_grace_secs * 3
                                && pws >= 256 * MIB
                            {
                                Confidence::High
                            } else if after_exit_secs >= self.config.abandoned_grace_secs * 2 {
                                Confidence::Medium
                            } else {
                                Confidence::Low
                            };
                            findings.push(MemoryFinding {
                                key,
                                kind: FindingKind::PossibleAbandonedWorker,
                                pid: id.pid,
                                create_time_100ns: id.create_time_100ns,
                                process_name: row.name.clone(),
                                confidence,
                                observed_duration_secs: after_exit_secs,
                                private_ws_bytes: pws,
                                growth_bytes: row.private_ws_delta_bytes,
                                evidence: format!(
                                    "Observed parent {parent_desc} exited {after_exit_secs}s ago; worker remained idle (<= {:.1}% CPU for {idle_secs}s) while retaining {} private RAM.",
                                    self.config.abandoned_max_idle_cpu_pct,
                                    format_bytes_human(pws)
                                ),
                                recommendation: "Review whether this background helper is still needed. Close its parent app or leave it alone if it belongs to a background tool.".into(),
                            });
                        }
                    }
                }
            }

            // 2. Sustained Memory Growth detection
            if entry.samples.len() >= self.config.growth_min_samples {
                let first = entry.samples.front().unwrap();
                let last = entry.samples.back().unwrap();
                let span_secs = last.monotonic_ms.saturating_sub(first.monotonic_ms) / 1000;
                if span_secs >= self.config.growth_min_duration_secs
                    && last.private_ws_bytes > first.private_ws_bytes
                {
                    let delta = last.private_ws_bytes - first.private_ws_bytes;
                    let base = first.private_ws_bytes.max(1);
                    let pct = (delta as f64 / base as f64) * 100.0;

                    // Require consistent upward progression (at least 65% of intervals non-decreasing)
                    // so a single transient allocation spike is not flagged as sustained growth.
                    let mut steps = 0usize;
                    let mut non_decreasing = 0usize;
                    for pair in entry.samples.iter().collect::<Vec<_>>().windows(2) {
                        steps += 1;
                        if pair[1].private_ws_bytes >= pair[0].private_ws_bytes {
                            non_decreasing += 1;
                        }
                    }
                    let consistency = if steps > 0 {
                        non_decreasing as f64 / steps as f64
                    } else {
                        0.0
                    };

                    if delta >= self.config.growth_min_delta_bytes
                        && pct >= self.config.growth_min_pct
                        && consistency >= 0.65
                    {
                        let key = format!("growth:{}:{}", id.pid, id.create_time_100ns);
                        if !self.dismissed_keys.contains(&key) {
                            let confidence = if span_secs
                                >= self.config.growth_min_duration_secs * 2
                                && consistency >= 0.85
                                && delta >= 192 * MIB
                            {
                                Confidence::High
                            } else if consistency >= 0.75 {
                                Confidence::Medium
                            } else {
                                Confidence::Low
                            };
                            findings.push(MemoryFinding {
                                key,
                                kind: FindingKind::SustainedMemoryGrowth,
                                pid: id.pid,
                                create_time_100ns: id.create_time_100ns,
                                process_name: row.name.clone(),
                                confidence,
                                observed_duration_secs: span_secs,
                                private_ws_bytes: last.private_ws_bytes,
                                growth_bytes: Some(delta as i64),
                                evidence: format!(
                                    "Private RAM grew by +{} (+{:.1}%) over {}s across {} samples ({:.0}% steady upward steps), from {} to {}.",
                                    format_bytes_human(delta),
                                    pct,
                                    span_secs,
                                    entry.samples.len(),
                                    consistency * 100.0,
                                    format_bytes_human(first.private_ws_bytes),
                                    format_bytes_human(last.private_ws_bytes)
                                ),
                                recommendation: "Save open work in this application and restart it normally if growth continues unexpectedly.".into(),
                            });
                        }
                    }
                }
            }
        }

        // Prune exited processes from tracking table.
        self.tracked.retain(|id, _| active_ids.contains(id));

        findings.sort_by(|a, b| b.private_ws_bytes.cmp(&a.private_ws_bytes));
        findings
    }
}
