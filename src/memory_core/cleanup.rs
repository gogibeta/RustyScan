use crate::memory_core::model::*;

#[derive(Clone, Debug)]
pub struct CloseContext {
    pub current_pid: u32,
    pub current_session_id: u32,
    pub current_is_elevated: bool,
}

/// Evaluates whether a process is eligible for an opt-in, user-initiated normal Close (`WM_CLOSE`)
/// request, should be GuidanceOnly, or must be Excluded.
pub fn evaluate_close_eligibility(row: &FlatProcessRow, ctx: &CloseContext) -> CloseEligibility {
    if row.pid == ctx.current_pid || row.name.eq_ignore_ascii_case("rustyscan.exe") {
        return CloseEligibility::Excluded(ExcludeReason::SelfProcess);
    }
    if row.pid <= 4 {
        return CloseEligibility::Excluded(ExcludeReason::SystemProcess);
    }
    if row.access_denied || row.identity.is_none() {
        return CloseEligibility::Excluded(ExcludeReason::AccessDenied);
    }
    if row.is_protected {
        return CloseEligibility::Excluded(ExcludeReason::ProtectedProcess);
    }
    let lower = row.name.to_ascii_lowercase();
    if is_critical_system_name(&lower) {
        return CloseEligibility::Excluded(ExcludeReason::SystemProcess);
    }
    if is_security_or_av_name(&lower) {
        return CloseEligibility::Excluded(ExcludeReason::SecurityOrAntivirus);
    }
    if row.is_service || is_service_host_name(&lower) {
        return CloseEligibility::Excluded(ExcludeReason::ServiceHost);
    }
    match row.session_id {
        Some(sid) if sid != ctx.current_session_id => {
            return CloseEligibility::Excluded(ExcludeReason::OtherUserSession);
        }
        None => {
            return CloseEligibility::Excluded(ExcludeReason::AccessDenied);
        }
        _ => {}
    }
    if row.is_elevated == Some(true) && !ctx.current_is_elevated {
        return CloseEligibility::Excluded(ExcludeReason::ElevatedProcess);
    }

    // Only visible top-level user apps are eligible for a normal WM_CLOSE request.
    if !row.has_visible_window {
        return CloseEligibility::GuidanceOnly {
            explanation: format!(
                "{} has no visible top-level window (background helper or child worker). Close its parent application normally instead of terminating it directly.",
                row.name
            ),
        };
    }

    // Multi-process / shared host shells with uncertain ownership get guidance rather than WM_CLOSE.
    if is_uncertain_shared_host(&lower) {
        return CloseEligibility::GuidanceOnly {
            explanation: format!(
                "{} hosts shared OS or shell surfaces. Close individual windows or tabs directly.",
                row.name
            ),
        };
    }

    let title_hint = row
        .window_title
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|t| format!(" (window: \"{t}\")"))
        .unwrap_or_default();

    CloseEligibility::Eligible {
        explanation: format!(
            "Visible user application{title_hint}. Sends a normal Close request so the app can prompt you to save unsaved work or decline closing."
        ),
    }
}

pub(crate) fn is_critical_system_name(lower: &str) -> bool {
    matches!(
        lower,
        "system"
            | "idle"
            | "registry"
            | "memory compression"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "lsass.exe"
            | "lsaiso.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "sihost.exe"
            | "ctfmon.exe"
            | "taskmgr.exe"
            | "conhost.exe"
    )
}

pub(crate) fn is_security_or_av_name(lower: &str) -> bool {
    lower.contains("defender")
        || lower.contains("antivirus")
        || lower.contains("securityhealth")
        || matches!(
            lower,
            "msmpeng.exe"
                | "mpcmdrun.exe"
                | "nissrv.exe"
                | "smartscreen.exe"
                | "sgrmbroker.exe"
                | "msseces.exe"
                | "senseir.exe"
                | "mssense.exe"
                | "rustyscan.exe"
        )
}

pub(crate) fn is_service_host_name(lower: &str) -> bool {
    matches!(
        lower,
        "services.exe"
            | "svchost.exe"
            | "spoolsv.exe"
            | "wmiprvse.exe"
            | "searchindexer.exe"
            | "audiodg.exe"
            | "taskhostw.exe"
            | "dllhost.exe"
            | "runtimebroker.exe"
    )
}

pub(crate) fn is_uncertain_shared_host(lower: &str) -> bool {
    matches!(
        lower,
        "explorer.exe"
            | "applicationframehost.exe"
            | "shellexperiencehost.exe"
            | "startmenuexperiencehost.exe"
    )
}

/// Trait abstracting OS close execution so cleanup workflow can be tested deterministically with fakes.
pub trait ProcessCloseExecutor {
    fn now_unix_ms(&self) -> u64;
    fn read_available_bytes(&self) -> u64;
    /// Read current private working set for a specific validated identity (0 if exited or changed).
    fn read_target_private_bytes(&self, target: &CloseTarget) -> u64;
    /// Revalidate identity (PID + creation time + name + session + visible window) and send normal WM_CLOSE.
    fn revalidate_and_request_close(&mut self, target: &CloseTarget) -> CloseActionOutcome;
}

/// Executes a review-first, opt-in normal Close pass over user-selected targets and measures
/// actual before/after available physical RAM and target private RAM with timestamps.
pub fn execute_review_close<E: ProcessCloseExecutor>(
    executor: &mut E,
    selected_targets: &[CloseTarget],
) -> CloseVerificationReport {
    let started_unix_ms = executor.now_unix_ms();
    let available_before_bytes = executor.read_available_bytes();
    let target_private_before_bytes: u64 = selected_targets
        .iter()
        .map(|t| executor.read_target_private_bytes(t))
        .fold(0u64, u64::saturating_add);

    let mut items = Vec::with_capacity(selected_targets.len());
    for target in selected_targets {
        let outcome = executor.revalidate_and_request_close(target);
        items.push(CloseItemResult {
            target: target.clone(),
            outcome,
        });
    }

    let finished_unix_ms = executor.now_unix_ms();
    let available_after_bytes = executor.read_available_bytes();
    let target_private_after_bytes: u64 = selected_targets
        .iter()
        .map(|t| executor.read_target_private_bytes(t))
        .fold(0u64, u64::saturating_add);

    let available_delta_bytes = available_after_bytes as i64 - available_before_bytes as i64;
    let private_delta_bytes =
        target_private_before_bytes as i64 - target_private_after_bytes as i64;

    let closed_count = items
        .iter()
        .filter(|i| matches!(i.outcome, CloseActionOutcome::ClosedGracefully))
        .count();
    let refused_count = items
        .iter()
        .filter(|i| {
            matches!(
                i.outcome,
                CloseActionOutcome::StillRunningUserPromptOrRefused
            )
        })
        .count();
    let aborted_count = items
        .iter()
        .filter(|i| matches!(i.outcome, CloseActionOutcome::IdentityChangedAborted))
        .count();

    let delta_note = if available_delta_bytes > 0 {
        format!(
            "System available RAM changed by {} (selected app private RAM freed: {}).",
            format_signed_bytes_human(available_delta_bytes),
            format_signed_bytes_human(private_delta_bytes)
        )
    } else if available_delta_bytes < 0 {
        format!(
            "System available RAM changed by {} (other apps or Windows cache allocated memory concurrently; selected app private RAM delta: {}).",
            format_signed_bytes_human(available_delta_bytes),
            format_signed_bytes_human(private_delta_bytes)
        )
    } else {
        format!(
            "System available RAM change was inconclusive (0 B net change; selected app private RAM delta: {}).",
            format_signed_bytes_human(private_delta_bytes)
        )
    };

    let summary = format!(
        "Requested normal close for {} app(s): {} closed gracefully, {} still running/prompted, {} aborted due to identity change. {}",
        items.len(),
        closed_count,
        refused_count,
        aborted_count,
        delta_note
    );

    CloseVerificationReport {
        started_unix_ms,
        finished_unix_ms,
        available_before_bytes,
        available_after_bytes,
        target_private_before_bytes,
        target_private_after_bytes,
        available_delta_bytes,
        private_delta_bytes,
        items,
        summary,
    }
}

/// Separate executor trait for human-approved force-end (`TerminateProcess` / `SIGKILL`).
/// Must revalidate live PID + start time (`create_time_100ns`) + owner SID/UID + image name
/// immediately before termination and NEVER escalate privileges.
pub trait ProcessForceEndExecutor {
    fn now_unix_ms(&self) -> u64;
    fn read_available_bytes(&self) -> u64;
    fn read_target_private_bytes(&self, target: &ForceEndTarget) -> u64;
    fn revalidate_and_force_end(&mut self, target: &ForceEndTarget) -> ForceEndOutcome;
}

/// Execute a single human-approved force-end action with before/after RAM accounting.
pub fn execute_force_end_process<E: ProcessForceEndExecutor>(
    executor: &mut E,
    target: &ForceEndTarget,
) -> ForceEndReport {
    let started_unix_ms = executor.now_unix_ms();
    let available_before_bytes = executor.read_available_bytes();
    let target_private_before_bytes = executor.read_target_private_bytes(target);
    let outcome = executor.revalidate_and_force_end(target);
    let finished_unix_ms = executor.now_unix_ms();
    let available_after_bytes = executor.read_available_bytes();
    let available_delta_bytes = available_after_bytes as i64 - available_before_bytes as i64;
    let summary = format!(
        "Force-end '{}' (PID {}): {} (available RAM delta: {}).",
        target.name,
        target.pid,
        outcome.label(),
        format_signed_bytes_human(available_delta_bytes)
    );
    ForceEndReport {
        started_unix_ms,
        finished_unix_ms,
        available_before_bytes,
        available_after_bytes,
        target_private_before_bytes,
        available_delta_bytes,
        target: target.clone(),
        outcome,
        summary,
    }
}
