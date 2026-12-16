//! Deterministic millisecond-resolution adaptive sampler scheduler with mockable monotonic clock.
//!
//! Guarantees:
//! - Preserves exact millisecond intervals (e.g., 500ms, 1500ms, 2000ms) with zero truncation to whole seconds.
//! - Zero busy-looping: when paused without a forced refresh, returns `ParkUntilWoken`; when not yet due,
//!   returns `SleepMs(remaining >= 1)` so Condvar waits sleep cleanly until the next exact boundary.

use crate::memory_core::model::MemorySettings;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Monotonic millisecond clock abstraction (real OS monotonic clock or deterministic test clock).
pub trait MonotonicClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Real OS monotonic clock anchored at construction time.
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

/// Deterministic fake monotonic clock for unit/integration tests (zero wall-clock sleeps).
pub struct FakeMonotonicClock {
    now: AtomicU64,
}

impl FakeMonotonicClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now: AtomicU64::new(start_ms),
        }
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.now.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }

    pub fn set_ms(&self, ms: u64) {
        self.now.store(ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for FakeMonotonicClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedulerDecision {
    /// Sample is due immediately (initial tick, forced refresh, or exact ms interval elapsed).
    SampleNow,
    /// Sampler is paused with no pending forced refresh — park on Condvar indefinitely (zero busy loop).
    ParkUntilWoken,
    /// Sleep for at least `wait_ms` (>= 1) milliseconds until next due tick.
    SleepMs(u64),
}

/// Shared millisecond-resolution scheduling state machine used by both `MemorySampler`
/// and `BackgroundMemoryMonitor`.
#[derive(Clone, Debug)]
pub struct AdaptiveSamplerScheduler {
    visible_poll_ms: u64,
    hidden_poll_ms: u64,
    visible: bool,
    paused: bool,
    force_refresh: bool,
    last_sample_ms: Option<u64>,
}

impl AdaptiveSamplerScheduler {
    pub fn from_settings(settings: &MemorySettings, visible: bool, paused: bool) -> Self {
        Self {
            visible_poll_ms: settings.effective_visible_poll_ms(),
            hidden_poll_ms: settings.effective_hidden_poll_ms(),
            visible,
            paused,
            force_refresh: true,
            last_sample_ms: None,
        }
    }

    pub fn update_from_settings(&mut self, settings: &MemorySettings) {
        self.visible_poll_ms = settings.effective_visible_poll_ms();
        self.hidden_poll_ms = settings.effective_hidden_poll_ms();
    }

    pub fn set_visible(&mut self, visible: bool) {
        self.visible = visible;
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn request_refresh_now(&mut self) {
        self.force_refresh = true;
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Exact active polling interval in milliseconds (never truncated to whole seconds).
    pub fn active_interval_ms(&self) -> u64 {
        if self.visible {
            self.visible_poll_ms
        } else {
            self.hidden_poll_ms
        }
        .clamp(MemorySettings::MIN_POLL_MS, MemorySettings::MAX_POLL_MS)
    }

    /// Decide whether to sample now, park indefinitely, or sleep an exact remaining millisecond duration.
    pub fn next_decision(&self, now_ms: u64) -> SchedulerDecision {
        if self.force_refresh {
            return SchedulerDecision::SampleNow;
        }
        if self.paused {
            return SchedulerDecision::ParkUntilWoken;
        }
        let interval = self.active_interval_ms();
        match self.last_sample_ms {
            None => SchedulerDecision::SampleNow,
            Some(last) => {
                let elapsed = now_ms.saturating_sub(last);
                if elapsed >= interval {
                    SchedulerDecision::SampleNow
                } else {
                    SchedulerDecision::SleepMs((interval - elapsed).max(1))
                }
            }
        }
    }

    /// Record that a sample was started at `now_ms`, clearing `force_refresh`.
    pub fn mark_sampled(&mut self, now_ms: u64) {
        self.force_refresh = false;
        self.last_sample_ms = Some(now_ms);
    }
}
