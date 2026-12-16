use crate::memory_core::model::*;
use std::collections::VecDeque;

const MAX_HISTORY_POINTS: usize = 1800;
/// Wall-clock vs monotonic divergence or gap > 30s indicates suspend/resume or clock jump.
const DISCONTINUITY_GAP_MS: u64 = 30_000;

#[derive(Clone, Debug)]
pub struct MemoryAccountingEngine {
    history: VecDeque<HistoryPoint>,
    last_unix_ms: Option<u64>,
    last_monotonic_ms: Option<u64>,
    last_cumulative_page_reads: Option<u64>,
    max_window_secs: u64,
}

impl Default for MemoryAccountingEngine {
    fn default() -> Self {
        Self::new(300)
    }
}

impl MemoryAccountingEngine {
    pub fn new(max_window_secs: u64) -> Self {
        Self {
            history: VecDeque::with_capacity(256),
            last_unix_ms: None,
            last_monotonic_ms: None,
            last_cumulative_page_reads: None,
            max_window_secs: max_window_secs.clamp(60, 3600),
        }
    }

    pub fn set_window_secs(&mut self, secs: u64) {
        self.max_window_secs = secs.clamp(60, 3600);
        self.prune_history();
    }

    pub fn history(&self) -> Vec<HistoryPoint> {
        self.history.iter().cloned().collect()
    }

    pub fn ingest(
        &mut self,
        raw: &SystemMemoryRaw,
        processes: &[RawProcessSample],
    ) -> SystemMemoryBreakdown {
        let mut notes = Vec::new();
        let mut discontinuity = false;
        let mut counter_reset = false;

        // Detect suspend/resume or clock jump between consecutive samples.
        if let (Some(prev_unix), Some(prev_mono)) = (self.last_unix_ms, self.last_monotonic_ms) {
            if raw.monotonic_ms < prev_mono {
                discontinuity = true;
                notes.push("Monotonic timer reset detected; rate calculations reset.".into());
            } else {
                let d_mono = raw.monotonic_ms.saturating_sub(prev_mono);
                let d_unix = raw.timestamp_unix_ms.abs_diff(prev_unix);
                if d_mono > DISCONTINUITY_GAP_MS || d_unix.abs_diff(d_mono) > DISCONTINUITY_GAP_MS {
                    discontinuity = true;
                    notes.push(
                        "System sleep/resume or clock jump detected; trend and rate deltas reset."
                            .into(),
                    );
                }
            }
        }

        // Detect cumulative counter reset if provided.
        let mut derived_page_reads = raw.perf.page_reads_per_sec;
        if let Some(cur_reads) = raw.perf.cumulative_page_reads {
            if let (Some(prev_reads), Some(prev_mono)) =
                (self.last_cumulative_page_reads, self.last_monotonic_ms)
            {
                if cur_reads < prev_reads {
                    counter_reset = true;
                    derived_page_reads = None;
                    notes.push(
                        "Paging counter reset detected; rate omitted for this sample.".into(),
                    );
                } else if !discontinuity && raw.monotonic_ms > prev_mono {
                    let dt_secs = (raw.monotonic_ms - prev_mono) as f64 / 1000.0;
                    if dt_secs > 0.0 && derived_page_reads.is_none() {
                        derived_page_reads = Some((cur_reads - prev_reads) as f64 / dt_secs);
                    }
                }
            } else {
                // First sample: cannot derive delta rate from cumulative counter alone.
                if derived_page_reads.is_none() {
                    notes.push(
                        "Initial sample collected; paging rates appear on the next tick.".into(),
                    );
                }
            }
            self.last_cumulative_page_reads = Some(cur_reads);
        }

        // Core physical RAM arithmetic:
        // In Use = Usable - Available. Standby lives INSIDE Available (never added to In Use).
        let usable = raw.usable_physical_bytes;
        let available = raw.available_physical_bytes.min(usable);
        let in_use = usable.saturating_sub(available);

        let hardware_reserved = raw
            .installed_physical_bytes
            .and_then(|installed| installed.checked_sub(usable));

        let available_pct = if usable > 0 {
            (available as f64 / usable as f64) * 100.0
        } else {
            0.0
        };
        let in_use_pct = if usable > 0 {
            (in_use as f64 / usable as f64) * 100.0
        } else {
            0.0
        };

        let commit_pct = match (raw.commit_current_bytes, raw.commit_limit_bytes) {
            (Some(cur), Some(lim)) if lim > 0 => Some((cur as f64 / lim as f64) * 100.0),
            _ => None,
        };

        // Sanity-check Standby vs Available: Standby is a subset of Available.
        let standby = raw.perf.standby_bytes.map(|s| s.min(available));
        let free_and_zeroed = raw.perf.free_and_zeroed_bytes.map(|f| f.min(available));

        if !raw.perf.pdh_available {
            if let Some(ref err) = raw.perf.pdh_error {
                notes.push(format!(
                    "Performance counters unavailable ({err}); missing fields shown as N/A."
                ));
            } else {
                notes.push("Extended Windows performance counters unavailable; missing fields shown as N/A.".into());
            }
        }

        // Process private working set aggregation (NEVER sum shared pages!).
        let mut measured_private_ws = 0u64;
        let mut private_ws_estimates = false;
        let mut accessible = 0usize;
        let mut inaccessible = 0usize;
        let mut skipped = 0usize;

        for p in processes {
            if p.access_denied {
                inaccessible += 1;
                continue;
            }
            if let Some(pws) = p.private_working_set_bytes {
                measured_private_ws = measured_private_ws.saturating_add(pws);
                accessible += 1;
                if p.private_ws_is_estimate {
                    private_ws_estimates = true;
                }
            } else {
                skipped += 1;
            }
        }

        if private_ws_estimates {
            notes.push(
                "Some processes used estimated private RAM because exact Private Working Set was unavailable."
                    .into(),
            );
        }
        if inaccessible > 0 {
            notes.push(format!(
                "{inaccessible} protected/system processes could not be inspected without elevated access; their RAM appears in the unattributed residual."
            ));
        }

        // Honest unattributed residual inside physical In Use:
        // Only subtract resident, non-overlapping components:
        //   measured process Private WS + resident paged pool (NOT total paged pool!) + nonpaged pool + compressed memory.
        // Do NOT subtract system_cache_bytes here because much of system cache is in Standby (Available)
        // or overlaps with mapped/shared pages.
        let known_resident_kernel = raw
            .perf
            .resident_paged_pool_bytes
            .unwrap_or(0)
            .saturating_add(raw.nonpaged_pool_bytes.unwrap_or(0))
            .saturating_add(raw.perf.compressed_memory_bytes.unwrap_or(0));

        let attributed = measured_private_ws.saturating_add(known_resident_kernel);
        let unattributed_residual = in_use.saturating_sub(attributed);

        // Push history point and prune to configured window.
        let point = HistoryPoint {
            timestamp_unix_ms: raw.timestamp_unix_ms,
            monotonic_ms: raw.monotonic_ms,
            usable_bytes: usable,
            in_use_bytes: in_use,
            available_bytes: available,
            commit_current_bytes: raw.commit_current_bytes,
            commit_limit_bytes: raw.commit_limit_bytes,
            pages_per_sec: if counter_reset || discontinuity {
                None
            } else {
                raw.perf.pages_per_sec
            },
            discontinuity,
        };
        self.history.push_back(point);
        self.prune_history();

        self.last_unix_ms = Some(raw.timestamp_unix_ms);
        self.last_monotonic_ms = Some(raw.monotonic_ms);

        let pressure = classify_pressure(available, available_pct, commit_pct);
        let trend = compute_trend(&self.history);

        SystemMemoryBreakdown {
            timestamp_unix_ms: raw.timestamp_unix_ms,
            monotonic_ms: raw.monotonic_ms,
            installed_physical_bytes: raw.installed_physical_bytes,
            usable_physical_bytes: usable,
            hardware_reserved_bytes: hardware_reserved,
            in_use_bytes: in_use,
            available_bytes: available,
            available_pct,
            in_use_pct,
            standby_bytes: standby,
            free_and_zeroed_bytes: free_and_zeroed,
            modified_bytes: raw.perf.modified_bytes,
            resident_paged_pool_bytes: raw.perf.resident_paged_pool_bytes,
            total_paged_pool_bytes: raw.total_paged_pool_bytes,
            nonpaged_pool_bytes: raw.nonpaged_pool_bytes,
            system_cache_bytes: raw.system_cache_bytes,
            commit_current_bytes: raw.commit_current_bytes,
            commit_limit_bytes: raw.commit_limit_bytes,
            commit_peak_bytes: raw.commit_peak_bytes,
            commit_pct,
            compressed_memory_bytes: raw.perf.compressed_memory_bytes,
            page_reads_per_sec: if counter_reset || discontinuity {
                None
            } else {
                derived_page_reads
            },
            page_writes_per_sec: if counter_reset || discontinuity {
                None
            } else {
                raw.perf.page_writes_per_sec
            },
            pages_per_sec: if counter_reset || discontinuity {
                None
            } else {
                raw.perf.pages_per_sec
            },
            measured_process_private_ws_bytes: measured_private_ws,
            private_ws_contains_estimates: private_ws_estimates,
            unattributed_residual_bytes: unattributed_residual,
            accessible_process_count: accessible,
            inaccessible_process_count: inaccessible,
            skipped_process_count: skipped,
            pressure,
            trend,
            discontinuity_detected: discontinuity,
            counter_reset_detected: counter_reset,
            notes,
        }
    }

    fn prune_history(&mut self) {
        while self.history.len() > MAX_HISTORY_POINTS {
            self.history.pop_front();
        }
        if let Some(latest) = self.history.back().map(|p| p.monotonic_ms) {
            let cutoff = latest.saturating_sub(self.max_window_secs * 1000);
            while self
                .history
                .front()
                .is_some_and(|p| p.monotonic_ms < cutoff && self.history.len() > 2)
            {
                self.history.pop_front();
            }
        }
    }
}

pub fn classify_pressure(
    available_bytes: u64,
    available_pct: f64,
    commit_pct: Option<f64>,
) -> PressureLevel {
    let commit_critical = commit_pct.is_some_and(|c| c >= 95.0);
    let commit_high = commit_pct.is_some_and(|c| c >= 88.0);

    if available_bytes <= 512 * MIB || available_pct <= 5.0 || commit_critical {
        PressureLevel::Critical
    } else if available_bytes <= 1024 * MIB || available_pct <= 12.0 || commit_high {
        PressureLevel::High
    } else if available_bytes <= 2048 * MIB || available_pct <= 22.0 {
        PressureLevel::Elevated
    } else {
        PressureLevel::Normal
    }
}

pub fn compute_trend(history: &VecDeque<HistoryPoint>) -> TrendDirection {
    // Only use contiguous samples since the most recent discontinuity.
    let mut contiguous = Vec::new();
    for pt in history.iter().rev() {
        contiguous.push(pt);
        if pt.discontinuity || contiguous.len() >= 12 {
            break;
        }
    }
    if contiguous.len() < 4 {
        return TrendDirection::InsufficientData;
    }
    contiguous.reverse();
    let first = contiguous.first().unwrap();
    let last = contiguous.last().unwrap();
    if first.usable_bytes == 0 {
        return TrendDirection::InsufficientData;
    }
    let delta = last.in_use_bytes as i64 - first.in_use_bytes as i64;
    let pct_shift = (delta as f64 / first.usable_bytes as f64) * 100.0;
    if pct_shift >= 1.5 && delta >= 64 * MIB as i64 {
        TrendDirection::Rising
    } else if pct_shift <= -1.5 && delta <= -(64 * MIB as i64) {
        TrendDirection::Falling
    } else {
        TrendDirection::Stable
    }
}
