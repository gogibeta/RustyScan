//! Bounded local ring buffer for process/system resource spikes and sampler overhead telemetry.
//!
//! Guarantees:
//! - Strictly bounded memory footprint (`MAX_RING_SAMPLES = 360`, `MAX_SPIKE_EVENTS = 48`).
//! - Zero raw command lines, zero browsing URLs, zero window/tab titles, zero secrets persisted.
//! - Concurrency-safe persistence: locked read-merge-write (`persist_merged`) with stable
//!   collision-free spike IDs and explicit error reporting (never silently drops concurrent writers).
//! - Per-metric bound peaks (`cpu_peak`, `memory_peak`, `io_peak`, `gpu_peak`) using strict `>`
//!   comparisons so equal RAM never shifts a CPU peak timestamp, IO/GPU peaks are captured
//!   independently, and contributors are exact point-in-time snapshots (never cross-time maxima).
//! - Preserves short-lived exited build processes and RustyScan workers with accurate `still_running`
//!   flags across both top-level and per-metric peak contributor lists.
//! - Never invents hardware temperature or fan RPM.

use crate::data_root::{acquire_file_lock, read_typed_in, write_typed_in};
use crate::memory_core::model::*;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const SPIKE_HISTORY_FILE: &str = "memory_spike_history.json";
pub const SPIKE_HISTORY_LOCK_NAME: &str = "memory_spikes";
pub const MAX_RING_SAMPLES: usize = 360;
pub const MAX_SPIKE_EVENTS: usize = 48;
pub const MAX_CONTRIBUTORS_PER_SPIKE: usize = 8;
pub const HARDWARE_SENSORS_NOTE: &str =
    "CPU/GPU temperature and fan RPM are intentionally omitted (never fabricated).";

static GLOBAL_SPIKE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Bounded in-memory ring buffer tracking system samples, automatic spike events,
/// and sampler wall-clock overhead.
#[derive(Clone, Debug)]
pub struct SpikeRingBuffer {
    pub capacity: usize,
    samples: VecDeque<SpikeSamplePoint>,
    spikes: VecDeque<SpikeEvent>,
    sample_durations_ms: VecDeque<f64>,
    active_spike_id: Option<String>,
    active_spike_last_ms: u64,
}

impl Default for SpikeRingBuffer {
    fn default() -> Self {
        Self::new(MAX_RING_SAMPLES)
    }
}

impl SpikeRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(16, MAX_RING_SAMPLES);
        Self {
            capacity: cap,
            samples: VecDeque::with_capacity(cap),
            spikes: VecDeque::with_capacity(MAX_SPIKE_EVENTS),
            sample_durations_ms: VecDeque::with_capacity(120),
            active_spike_id: None,
            active_spike_last_ms: 0,
        }
    }

    pub fn load_or_new(data_dir: &Path) -> Self {
        if let Some(persisted) = read_typed_in::<SpikeHistorySnapshot>(data_dir, SPIKE_HISTORY_FILE)
        {
            let mut buf = Self::new(persisted.ring_capacity.max(16));
            for pt in persisted.recent_samples.into_iter().take(buf.capacity) {
                buf.samples.push_back(pt);
            }
            for sp in persisted.spikes.into_iter().take(MAX_SPIKE_EVENTS) {
                buf.spikes.push_back(sp);
            }
            return buf;
        }
        Self::default()
    }

    /// Concurrency-safe locked read-merge-write persistence of spike history.
    ///
    /// Acquires `memory_spikes` file lock, reads any concurrent writer's latest on-disk state,
    /// merges samples and spikes without clobbering either writer, enforces bounded capacities
    /// (`MAX_RING_SAMPLES = 360`, `MAX_SPIKE_EVENTS = 48`), atomically writes back, and returns
    /// explicit errors if the lock or write fails.
    pub fn persist_merged(
        &self,
        data_dir: &Path,
        snap: &SpikeHistorySnapshot,
    ) -> Result<SpikeHistorySnapshot, String> {
        let _lock =
            acquire_file_lock(data_dir, SPIKE_HISTORY_LOCK_NAME, 2_000).ok_or_else(|| {
                "Timed out acquiring memory_spikes lock; refusing unlocked overwrite.".to_string()
            })?;

        let existing = read_typed_in::<SpikeHistorySnapshot>(data_dir, SPIKE_HISTORY_FILE);
        let merged = match existing {
            Some(disk) => merge_spike_history_snapshots(&disk, snap, self.capacity),
            None => bound_spike_history_snapshot(snap.clone(), self.capacity),
        };

        write_typed_in(data_dir, SPIKE_HISTORY_FILE, &merged)
            .map_err(|e| format!("Failed persisting spike history: {e}"))?;
        Ok(merged)
    }

    /// Backwards-compatible convenience wrapper delegating to locked read-merge-write `persist_merged`.
    pub fn persist(&self, data_dir: &Path, snap: &SpikeHistorySnapshot) {
        let _ = self.persist_merged(data_dir, snap);
    }

    /// Record a live sample with exact millisecond polling interval, detect spikes vs rolling
    /// baseline, bind each metric peak strictly (`>`) to its own timestamp and point-in-time
    /// contributors, and update `still_running` flags.
    pub fn record_sample_ms(
        &mut self,
        breakdown: &SystemMemoryBreakdown,
        rows: &[FlatProcessRow],
        sampler_duration_ms: f64,
        active_interval_ms: u64,
        paused: bool,
        visible_mode: bool,
    ) -> SpikeHistorySnapshot {
        self.sample_durations_ms
            .push_back(sampler_duration_ms.max(0.0));
        while self.sample_durations_ms.len() > 120 {
            self.sample_durations_ms.pop_front();
        }

        let total_cpu_pct: f64 = rows
            .iter()
            .filter_map(|r| r.cpu_pct)
            .sum::<f64>()
            .clamp(0.0, 100.0);
        let total_io_bps: f64 = rows
            .iter()
            .filter_map(|r| r.io_bytes_per_sec)
            .sum::<f64>()
            .max(0.0);
        let any_gpu = rows.iter().any(|r| r.gpu_pct.is_some());
        let total_gpu_pct = if any_gpu {
            Some(
                rows.iter()
                    .filter_map(|r| r.gpu_pct)
                    .sum::<f64>()
                    .clamp(0.0, 100.0),
            )
        } else {
            None
        };

        let top_contributors = select_top_contributors(rows, MAX_CONTRIBUTORS_PER_SPIKE);
        let top_cpu_contributors = select_contributors_by_cpu(rows, MAX_CONTRIBUTORS_PER_SPIKE);
        let top_mem_contributors = select_contributors_by_mem(rows, MAX_CONTRIBUTORS_PER_SPIKE);
        let top_io_contributors = select_contributors_by_io(rows, MAX_CONTRIBUTORS_PER_SPIKE);
        let top_gpu_contributors = select_contributors_by_gpu(rows, MAX_CONTRIBUTORS_PER_SPIKE);

        // Compute rolling baselines BEFORE pushing this sample.
        let (base_cpu, base_mem_pct, base_io) = self.rolling_baselines();
        let single_proc_cpu_max = rows.iter().filter_map(|r| r.cpu_pct).fold(0.0f64, f64::max);
        let single_proc_growth_max = rows
            .iter()
            .filter_map(|r| r.private_ws_delta_bytes)
            .max()
            .unwrap_or(0);

        let is_cpu_spike = total_cpu_pct >= 55.0
            || (self.samples.len() >= 3
                && total_cpu_pct >= base_cpu + 22.0
                && total_cpu_pct >= 25.0)
            || single_proc_cpu_max >= 35.0;
        let is_mem_spike = breakdown.in_use_pct >= 85.0
            || (self.samples.len() >= 3 && breakdown.in_use_pct >= base_mem_pct + 4.5)
            || single_proc_growth_max >= (128 * MIB) as i64;
        let is_io_spike = total_io_bps >= (40 * MIB) as f64
            || (self.samples.len() >= 3 && total_io_bps >= (base_io * 3.0).max((20 * MIB) as f64));
        let is_gpu_spike = total_gpu_pct.is_some_and(|g| g >= 60.0);

        let spike_flags = [is_cpu_spike, is_mem_spike, is_io_spike, is_gpu_spike]
            .into_iter()
            .filter(|&b| b)
            .count();

        if spike_flags > 0 {
            let kind = if spike_flags > 1 {
                SpikeKind::CombinedSpike
            } else if is_cpu_spike {
                SpikeKind::CpuSpike
            } else if is_mem_spike {
                SpikeKind::MemorySpike
            } else if is_io_spike {
                SpikeKind::IoSpike
            } else {
                SpikeKind::GpuSpike
            };

            let ts = breakdown.timestamp_unix_ms;
            let merge_window_ms = 12_000u64;
            let can_merge = self.active_spike_id.is_some()
                && breakdown
                    .monotonic_ms
                    .saturating_sub(self.active_spike_last_ms)
                    <= merge_window_ms;

            if can_merge {
                if let Some(last) = self.spikes.back_mut() {
                    last.ended_unix_ms = ts;
                    if last.kind != kind {
                        last.kind = SpikeKind::CombinedSpike;
                    }

                    // Strict `>` per-metric peak binding: equal RAM NEVER shifts a CPU peak timestamp,
                    // and each metric peak keeps its own exact timestamp and exact point-in-time contributors.
                    let cpu_new_peak = total_cpu_pct > last.peak_total_cpu_pct;
                    let mem_new_peak = breakdown.in_use_pct > last.peak_system_in_use_pct;
                    let io_new_peak = total_io_bps > last.peak_io_bytes_per_sec;
                    let gpu_new_peak = total_gpu_pct
                        .is_some_and(|g| last.peak_gpu_pct.map_or(true, |prev| g > prev));

                    if cpu_new_peak {
                        last.peak_total_cpu_pct = total_cpu_pct;
                        last.cpu_peak = Some(MetricPeakRecord {
                            value: total_cpu_pct,
                            timestamp_unix_ms: ts,
                            contributors: top_cpu_contributors.clone(),
                        });
                    }
                    if mem_new_peak {
                        last.peak_system_in_use_pct = breakdown.in_use_pct;
                        last.memory_peak = Some(MetricPeakRecord {
                            value: breakdown.in_use_pct,
                            timestamp_unix_ms: ts,
                            contributors: top_mem_contributors.clone(),
                        });
                    }
                    if io_new_peak {
                        last.peak_io_bytes_per_sec = total_io_bps;
                        last.io_peak = Some(MetricPeakRecord {
                            value: total_io_bps,
                            timestamp_unix_ms: ts,
                            contributors: top_io_contributors.clone(),
                        });
                    }
                    if gpu_new_peak {
                        let g = total_gpu_pct.unwrap();
                        last.peak_gpu_pct = Some(g);
                        last.gpu_peak = Some(MetricPeakRecord {
                            value: g,
                            timestamp_unix_ms: ts,
                            contributors: top_gpu_contributors.clone(),
                        });
                    }

                    // Only advance overall `peak_unix_ms` and point-in-time `contributors` if a
                    // triggered spiking metric actually achieved a strict new peak (no cross-time merging!).
                    let triggered_new_peak = (is_cpu_spike && cpu_new_peak)
                        || (is_mem_spike && mem_new_peak)
                        || (is_io_spike && io_new_peak)
                        || (is_gpu_spike && gpu_new_peak);
                    if triggered_new_peak {
                        last.peak_unix_ms = ts;
                        last.contributors = if is_cpu_spike && cpu_new_peak {
                            top_cpu_contributors.clone()
                        } else if is_mem_spike && mem_new_peak {
                            top_mem_contributors.clone()
                        } else if is_io_spike && io_new_peak {
                            top_io_contributors.clone()
                        } else if is_gpu_spike && gpu_new_peak {
                            top_gpu_contributors.clone()
                        } else {
                            top_contributors.clone()
                        };
                    }

                    last.summary = format_spike_summary(last);
                }
                self.active_spike_last_ms = breakdown.monotonic_ms;
            } else {
                let seq = GLOBAL_SPIKE_SEQ.fetch_add(1, Ordering::Relaxed);
                let spike_id = format!("spk-{ts}-{}-{seq}", std::process::id());
                let primary_contributors =
                    if is_cpu_spike && !is_mem_spike && !is_io_spike && !is_gpu_spike {
                        top_cpu_contributors.clone()
                    } else if is_mem_spike && !is_cpu_spike && !is_io_spike && !is_gpu_spike {
                        top_mem_contributors.clone()
                    } else if is_io_spike && !is_cpu_spike && !is_mem_spike && !is_gpu_spike {
                        top_io_contributors.clone()
                    } else if is_gpu_spike && !is_cpu_spike && !is_mem_spike && !is_io_spike {
                        top_gpu_contributors.clone()
                    } else {
                        top_contributors.clone()
                    };
                let mut ev = SpikeEvent {
                    spike_id: spike_id.clone(),
                    kind,
                    started_unix_ms: ts,
                    peak_unix_ms: ts,
                    ended_unix_ms: ts,
                    peak_system_in_use_pct: breakdown.in_use_pct,
                    peak_total_cpu_pct: total_cpu_pct,
                    peak_io_bytes_per_sec: total_io_bps,
                    peak_gpu_pct: total_gpu_pct,
                    cpu_peak: Some(MetricPeakRecord {
                        value: total_cpu_pct,
                        timestamp_unix_ms: ts,
                        contributors: top_cpu_contributors,
                    }),
                    memory_peak: Some(MetricPeakRecord {
                        value: breakdown.in_use_pct,
                        timestamp_unix_ms: ts,
                        contributors: top_mem_contributors,
                    }),
                    io_peak: Some(MetricPeakRecord {
                        value: total_io_bps,
                        timestamp_unix_ms: ts,
                        contributors: top_io_contributors,
                    }),
                    gpu_peak: total_gpu_pct.map(|g| MetricPeakRecord {
                        value: g,
                        timestamp_unix_ms: ts,
                        contributors: top_gpu_contributors,
                    }),
                    contributors: primary_contributors,
                    summary: String::new(),
                };
                ev.summary = format_spike_summary(&ev);
                self.spikes.push_back(ev);
                while self.spikes.len() > MAX_SPIKE_EVENTS {
                    self.spikes.pop_front();
                }
                self.active_spike_id = Some(spike_id);
                self.active_spike_last_ms = breakdown.monotonic_ms;
            }
        } else {
            self.active_spike_id = None;
        }

        // Update `still_running` on all retained spikes (both top-level AND per-metric peak contributors)
        // so exited short-lived builds & completed RustyScan workers are explicitly flagged as `[exited]`.
        let live_keys: HashSet<(u32, Option<u64>)> = rows
            .iter()
            .map(|r| (r.pid, r.identity.as_ref().map(|i| i.create_time_100ns)))
            .collect();
        let live_pids: HashSet<u32> = rows.iter().map(|r| r.pid).collect();
        let update_list = |list: &mut [SpikeContributor]| {
            for c in list {
                c.still_running = if c.create_time_100ns.is_some() {
                    live_keys.contains(&(c.pid, c.create_time_100ns))
                } else {
                    live_pids.contains(&c.pid)
                };
            }
        };
        for ev in &mut self.spikes {
            update_list(&mut ev.contributors);
            if let Some(ref mut p) = ev.cpu_peak {
                update_list(&mut p.contributors);
            }
            if let Some(ref mut p) = ev.memory_peak {
                update_list(&mut p.contributors);
            }
            if let Some(ref mut p) = ev.io_peak {
                update_list(&mut p.contributors);
            }
            if let Some(ref mut p) = ev.gpu_peak {
                update_list(&mut p.contributors);
            }
        }

        self.samples.push_back(SpikeSamplePoint {
            timestamp_unix_ms: breakdown.timestamp_unix_ms,
            monotonic_ms: breakdown.monotonic_ms,
            system_in_use_bytes: breakdown.in_use_bytes,
            system_in_use_pct: breakdown.in_use_pct,
            total_cpu_pct,
            total_io_bytes_per_sec: total_io_bps,
            total_gpu_pct,
            sampler_duration_ms,
            top_contributors,
        });
        while self.samples.len() > self.capacity {
            self.samples.pop_front();
        }

        self.snapshot_ms(rows, active_interval_ms, paused, visible_mode)
    }

    /// Backwards-compatible wrapper accepting whole seconds (converts to exact ms).
    pub fn record_sample(
        &mut self,
        breakdown: &SystemMemoryBreakdown,
        rows: &[FlatProcessRow],
        sampler_duration_ms: f64,
        active_interval_secs: u64,
        paused: bool,
        visible_mode: bool,
    ) -> SpikeHistorySnapshot {
        self.record_sample_ms(
            breakdown,
            rows,
            sampler_duration_ms,
            active_interval_secs.max(1).saturating_mul(1000),
            paused,
            visible_mode,
        )
    }

    pub fn snapshot_ms(
        &self,
        rows: &[FlatProcessRow],
        active_interval_ms: u64,
        paused: bool,
        visible_mode: bool,
    ) -> SpikeHistorySnapshot {
        let mut sorted_durs: Vec<f64> = self.sample_durations_ms.iter().copied().collect();
        sorted_durs.sort_by(f64::total_cmp);
        let last_ms = self.sample_durations_ms.back().copied().unwrap_or(0.0);
        let avg_ms = if sorted_durs.is_empty() {
            0.0
        } else {
            sorted_durs.iter().sum::<f64>() / sorted_durs.len() as f64
        };
        let p95_ms = if sorted_durs.is_empty() {
            0.0
        } else {
            let idx = ((sorted_durs.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(sorted_durs.len() - 1);
            sorted_durs[idx]
        };
        let max_ms = sorted_durs.last().copied().unwrap_or(0.0);

        let cur_pid = std::process::id();
        let self_row = rows.iter().find(|r| r.pid == cur_pid);
        let rustyscan_worker_bytes: u64 = rows
            .iter()
            .filter(|r| r.is_rustyscan_worker)
            .filter_map(|r| r.private_ws_bytes)
            .sum();

        let estimated_ring_bytes = (self.samples.len() * 512 + self.spikes.len() * 1024) as u64;
        let interval_ms =
            active_interval_ms.clamp(MemorySettings::MIN_POLL_MS, MemorySettings::MAX_POLL_MS);

        SpikeHistorySnapshot {
            ring_capacity: self.capacity,
            ring_entries: self.samples.len(),
            recent_samples: self.samples.iter().cloned().collect(),
            spikes: self.spikes.iter().cloned().collect(),
            overhead: SamplerOverheadStats {
                last_sample_ms: (last_ms * 100.0).round() / 100.0,
                avg_sample_ms: (avg_ms * 100.0).round() / 100.0,
                p95_sample_ms: (p95_ms * 100.0).round() / 100.0,
                max_sample_ms: (max_ms * 100.0).round() / 100.0,
                active_interval_secs: ((interval_ms + 500) / 1000).max(1),
                active_interval_ms: interval_ms,
                paused,
                visible_mode,
                ring_buffer_entries: self.samples.len(),
                ring_buffer_capacity: self.capacity,
                estimated_ring_bytes,
                self_private_ws_bytes: self_row.and_then(|r| r.private_ws_bytes),
                self_cpu_pct: self_row.and_then(|r| r.cpu_pct),
                rustyscan_total_private_ws_bytes: rustyscan_worker_bytes,
                hardware_sensors_note: HARDWARE_SENSORS_NOTE.to_string(),
            },
        }
    }

    pub fn snapshot(
        &self,
        rows: &[FlatProcessRow],
        active_interval_secs: u64,
        paused: bool,
        visible_mode: bool,
    ) -> SpikeHistorySnapshot {
        self.snapshot_ms(
            rows,
            active_interval_secs.max(1).saturating_mul(1000),
            paused,
            visible_mode,
        )
    }

    fn rolling_baselines(&self) -> (f64, f64, f64) {
        let window = self.samples.len().min(12);
        if window == 0 {
            return (0.0, 0.0, 0.0);
        }
        let slice = self.samples.iter().rev().take(window);
        let mut cpu = 0.0;
        let mut mem = 0.0;
        let mut io = 0.0;
        for pt in slice {
            cpu += pt.total_cpu_pct;
            mem += pt.system_in_use_pct;
            io += pt.total_io_bytes_per_sec;
        }
        let n = window as f64;
        (cpu / n, mem / n, io / n)
    }
}

fn bound_spike_history_snapshot(
    mut snap: SpikeHistorySnapshot,
    capacity: usize,
) -> SpikeHistorySnapshot {
    let cap = capacity.clamp(16, MAX_RING_SAMPLES);
    if snap.recent_samples.len() > cap {
        let drop_n = snap.recent_samples.len() - cap;
        snap.recent_samples.drain(0..drop_n);
    }
    if snap.spikes.len() > MAX_SPIKE_EVENTS {
        let drop_n = snap.spikes.len() - MAX_SPIKE_EVENTS;
        snap.spikes.drain(0..drop_n);
    }
    snap.ring_capacity = cap;
    snap.ring_entries = snap.recent_samples.len();
    snap.overhead.ring_buffer_entries = snap.recent_samples.len();
    snap.overhead.ring_buffer_capacity = cap;
    snap.overhead.estimated_ring_bytes =
        (snap.recent_samples.len() * 512 + snap.spikes.len() * 1024) as u64;
    snap
}

fn merge_spike_history_snapshots(
    disk: &SpikeHistorySnapshot,
    incoming: &SpikeHistorySnapshot,
    capacity: usize,
) -> SpikeHistorySnapshot {
    let cap = capacity
        .max(disk.ring_capacity)
        .max(incoming.ring_capacity)
        .clamp(16, MAX_RING_SAMPLES);

    // Merge samples deduplicated by (timestamp_unix_ms, monotonic_ms), preserving chronological order.
    let mut sample_map: BTreeMap<(u64, u64), SpikeSamplePoint> = BTreeMap::new();
    for pt in &disk.recent_samples {
        sample_map.insert((pt.timestamp_unix_ms, pt.monotonic_ms), pt.clone());
    }
    for pt in &incoming.recent_samples {
        sample_map.insert((pt.timestamp_unix_ms, pt.monotonic_ms), pt.clone());
    }
    let mut merged_samples: Vec<SpikeSamplePoint> = sample_map.into_values().collect();
    if merged_samples.len() > cap {
        let drop_n = merged_samples.len() - cap;
        merged_samples.drain(0..drop_n);
    }

    // Merge spikes keyed by stable collision-free `spike_id`.
    let mut spike_map: BTreeMap<String, SpikeEvent> = BTreeMap::new();
    for sp in &disk.spikes {
        spike_map.insert(sp.spike_id.clone(), sp.clone());
    }
    for sp in &incoming.spikes {
        spike_map
            .entry(sp.spike_id.clone())
            .and_modify(|cur| {
                if sp.ended_unix_ms >= cur.ended_unix_ms {
                    *cur = sp.clone();
                }
            })
            .or_insert_with(|| sp.clone());
    }
    let mut merged_spikes: Vec<SpikeEvent> = spike_map.into_values().collect();
    merged_spikes.sort_by(|a, b| {
        a.started_unix_ms
            .cmp(&b.started_unix_ms)
            .then_with(|| a.spike_id.cmp(&b.spike_id))
    });
    if merged_spikes.len() > MAX_SPIKE_EVENTS {
        let drop_n = merged_spikes.len() - MAX_SPIKE_EVENTS;
        merged_spikes.drain(0..drop_n);
    }

    let mut out = incoming.clone();
    out.ring_capacity = cap;
    out.ring_entries = merged_samples.len();
    out.recent_samples = merged_samples;
    out.spikes = merged_spikes;
    out.overhead.ring_buffer_entries = out.ring_entries;
    out.overhead.ring_buffer_capacity = cap;
    out.overhead.estimated_ring_bytes =
        (out.recent_samples.len() * 512 + out.spikes.len() * 1024) as u64;
    out
}

fn to_contributor(r: &FlatProcessRow) -> SpikeContributor {
    SpikeContributor {
        pid: r.pid,
        create_time_100ns: r.identity.as_ref().map(|i| i.create_time_100ns),
        name: r.name.clone(),
        app_group: r.name.to_ascii_lowercase(),
        browser_role: r
            .browser_attribution
            .as_ref()
            .map(|b| b.role.label().to_string()),
        profile_name: r
            .browser_attribution
            .as_ref()
            .and_then(|b| b.profile_display_name.clone()),
        private_ws_bytes: r.private_ws_bytes.unwrap_or(0),
        cpu_pct: r.cpu_pct.unwrap_or(0.0),
        io_bytes_per_sec: r.io_bytes_per_sec.unwrap_or(0.0),
        gpu_pct: r.gpu_pct,
        still_running: true,
        short_lived: r.is_short_lived_build_tool || r.age_secs.is_some_and(|a| a <= 45),
        is_rustyscan_worker: r.is_rustyscan_worker,
    }
}

fn select_top_contributors(rows: &[FlatProcessRow], limit: usize) -> Vec<SpikeContributor> {
    let mut scored: Vec<(f64, &FlatProcessRow)> = rows
        .iter()
        .filter(|r| r.pid > 0 && !r.access_denied)
        .map(|r| {
            let cpu_score = r.cpu_pct.unwrap_or(0.0) * 3.0;
            let mem_score = (r.private_ws_bytes.unwrap_or(0) as f64 / (64 * MIB) as f64).min(80.0);
            let io_score = (r.io_bytes_per_sec.unwrap_or(0.0) / (4 * MIB) as f64).min(60.0);
            let gpu_score = r.gpu_pct.unwrap_or(0.0) * 2.0;
            (cpu_score + mem_score + io_score + gpu_score, r)
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.pid.cmp(&b.1.pid)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, r)| to_contributor(r))
        .collect()
}

fn select_contributors_by_cpu(rows: &[FlatProcessRow], limit: usize) -> Vec<SpikeContributor> {
    let mut scored: Vec<(f64, &FlatProcessRow)> = rows
        .iter()
        .filter(|r| r.pid > 0 && !r.access_denied)
        .map(|r| (r.cpu_pct.unwrap_or(0.0), r))
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.pid.cmp(&b.1.pid)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, r)| to_contributor(r))
        .collect()
}

fn select_contributors_by_mem(rows: &[FlatProcessRow], limit: usize) -> Vec<SpikeContributor> {
    let mut scored: Vec<(u64, &FlatProcessRow)> = rows
        .iter()
        .filter(|r| r.pid > 0 && !r.access_denied)
        .map(|r| (r.private_ws_bytes.unwrap_or(0), r))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.pid.cmp(&b.1.pid)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, r)| to_contributor(r))
        .collect()
}

fn select_contributors_by_io(rows: &[FlatProcessRow], limit: usize) -> Vec<SpikeContributor> {
    let mut scored: Vec<(f64, &FlatProcessRow)> = rows
        .iter()
        .filter(|r| r.pid > 0 && !r.access_denied)
        .map(|r| (r.io_bytes_per_sec.unwrap_or(0.0), r))
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.pid.cmp(&b.1.pid)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, r)| to_contributor(r))
        .collect()
}

fn select_contributors_by_gpu(rows: &[FlatProcessRow], limit: usize) -> Vec<SpikeContributor> {
    let mut scored: Vec<(f64, &FlatProcessRow)> = rows
        .iter()
        .filter(|r| r.pid > 0 && !r.access_denied && r.gpu_pct.is_some())
        .map(|r| (r.gpu_pct.unwrap_or(0.0), r))
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.pid.cmp(&b.1.pid)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, r)| to_contributor(r))
        .collect()
}

fn format_spike_summary(ev: &SpikeEvent) -> String {
    let top_name = ev
        .contributors
        .first()
        .map(|c| {
            let tag = if c.is_rustyscan_worker {
                " [RustyScan]"
            } else if c.short_lived {
                " [short-lived/build]"
            } else {
                ""
            };
            format!("{}{tag}", c.name)
        })
        .unwrap_or_else(|| "unknown".into());
    format!(
        "{}: peak CPU {:.1}%, RAM {:.1}%, I/O {}/s — top contributor: {top_name}",
        ev.kind.label(),
        ev.peak_total_cpu_pct,
        ev.peak_system_in_use_pct,
        format_bytes_human(ev.peak_io_bytes_per_sec as u64),
    )
}
