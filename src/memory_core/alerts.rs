use crate::memory_core::model::*;

#[derive(Clone, Debug, Default)]
pub struct LowMemoryAlertEngine {
    /// Monotonic timestamp when the low-memory condition first became continuously true.
    breach_started_ms: Option<u64>,
    /// Monotonic timestamp of the most recent emitted notification.
    last_alert_ms: Option<u64>,
    /// Whether the alert is currently latched until hysteresis recovery is reached.
    latched: bool,
    /// Suppress notifications until this monotonic timestamp (after sleep/resume).
    suppress_until_ms: Option<u64>,
}

impl LowMemoryAlertEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_latched(&self) -> bool {
        self.latched
    }

    pub fn reset(&mut self) {
        self.breach_started_ms = None;
        self.last_alert_ms = None;
        self.latched = false;
        self.suppress_until_ms = None;
    }

    /// Evaluate the current memory breakdown against `config` and emit a notification event
    /// only when threshold + sustain + optional corroboration + cooldown + hysteresis all pass.
    pub fn evaluate(
        &mut self,
        config: &AlertConfig,
        breakdown: &SystemMemoryBreakdown,
        top_groups: &[AppGroupRow],
    ) -> Option<MemoryAlertEvent> {
        if !config.enabled {
            self.breach_started_ms = None;
            return None;
        }

        let now = breakdown.monotonic_ms;

        // Suppress storms after suspend/resume discontinuity.
        if breakdown.discontinuity_detected {
            self.breach_started_ms = None;
            self.suppress_until_ms = Some(now.saturating_add(config.resume_grace_secs * 1000));
            return None;
        }
        if self.suppress_until_ms.is_some_and(|until| now < until) {
            self.breach_started_ms = None;
            return None;
        }

        let thresh_bytes = config.available_mib_threshold.saturating_mul(MIB);
        let recover_bytes =
            thresh_bytes.saturating_add(config.recovery_margin_mib.saturating_mul(MIB));
        let recover_pct = config.available_pct_threshold + config.recovery_margin_pct;

        // Check hysteresis recovery if currently latched.
        if self.latched {
            if breakdown.available_bytes >= recover_bytes && breakdown.available_pct >= recover_pct
            {
                self.latched = false;
                self.breach_started_ms = None;
            } else {
                return None;
            }
        }

        // Check primary low-memory trigger (either available MiB OR available %).
        let primary_low = breakdown.available_bytes <= thresh_bytes
            || breakdown.available_pct <= config.available_pct_threshold;

        // Check optional corroboration (commit pressure OR paging activity).
        let corroborated = if config.require_corroboration {
            let high_commit = breakdown
                .commit_pct
                .is_some_and(|c| c >= config.commit_pct_threshold);
            let high_paging = breakdown
                .pages_per_sec
                .is_some_and(|p| p >= config.pages_per_sec_threshold);
            high_commit || high_paging
        } else {
            true
        };

        if !(primary_low && corroborated) {
            self.breach_started_ms = None;
            return None;
        }

        let started = *self.breach_started_ms.get_or_insert(now);
        let sustained_ms = now.saturating_sub(started);
        if sustained_ms < config.sustain_secs * 1000 {
            return None;
        }

        // Cooldown guard.
        if let Some(last) = self.last_alert_ms {
            if now.saturating_sub(last) < config.cooldown_secs * 1000 {
                return None;
            }
        }

        // Emit notification and latch until hysteresis recovery.
        self.last_alert_ms = Some(now);
        self.latched = true;
        self.breach_started_ms = None;

        let top_contributors: Vec<(String, u64)> = top_groups
            .iter()
            .take(3)
            .map(|g| (g.display_name.clone(), g.sum_private_ws_bytes))
            .collect();

        let contrib_text = if top_contributors.is_empty() {
            "Open Memory Manager to inspect RAM usage.".into()
        } else {
            let list: Vec<String> = top_contributors
                .iter()
                .map(|(n, b)| format!("{n} ({})", format_bytes_human(*b)))
                .collect();
            format!(
                "Top contributors: {}. Click to open Memory Manager.",
                list.join(", ")
            )
        };

        let summary = format!(
            "Low available RAM: {} ({:.1}% free). {}",
            format_bytes_human(breakdown.available_bytes),
            breakdown.available_pct,
            contrib_text
        );

        Some(MemoryAlertEvent {
            timestamp_unix_ms: breakdown.timestamp_unix_ms,
            available_bytes: breakdown.available_bytes,
            available_pct: breakdown.available_pct,
            pressure: breakdown.pressure,
            top_contributors,
            summary,
        })
    }
}
