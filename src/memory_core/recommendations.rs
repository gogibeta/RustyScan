//! Multi-factor process recommendations (`Keep` / `Review` / `Consider closing`)
//! and separate strict force-end eligibility guard.
//!
//! Safety Invariants:
//! - NEVER automatic killing.
//! - NEVER "high RAM alone" verdicts — an active user app or active build using large RAM
//!   is recommended `Keep` (or at most `Review` under sustained system pressure with context).
//! - Force-end is strictly separate from graceful `WM_CLOSE`, refuses system/security/critical/
//!   protected/elevated/other-user/shared-browser/self/stale targets, never escalates privileges,
//!   and always requires explicit human confirmation + live PID/start-time/owner recheck.

use crate::memory_core::cleanup::{
    evaluate_close_eligibility, is_critical_system_name, is_security_or_av_name,
    is_service_host_name, is_uncertain_shared_host, CloseContext,
};
use crate::memory_core::model::*;

/// Returns true if the process name is a known compiler / build / bundler worker.
pub fn is_short_lived_build_tool_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let base = low.strip_suffix(".exe").unwrap_or(&low);
    matches!(
        base,
        "cargo"
            | "rustc"
            | "rustdoc"
            | "cl"
            | "link"
            | "lld"
            | "lld-link"
            | "msbuild"
            | "clang"
            | "clang++"
            | "gcc"
            | "g++"
            | "cc1"
            | "cc1plus"
            | "ld"
            | "ninja"
            | "cmake"
            | "make"
            | "tsc"
            | "esbuild"
            | "webpack"
            | "vite"
            | "javac"
            | "gradle"
            | "mvn"
            | "go"
            | "dotnet"
    )
}

/// Returns true if this process belongs to RustyScan itself (desktop app, CLI, monitor, scan worker).
pub fn is_rustyscan_process_name(name: &str, pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let low = name.to_ascii_lowercase();
    let base = low.strip_suffix(".exe").unwrap_or(&low);
    matches!(base, "rustyscan" | "rustyscanctl")
}

/// Evaluate a transparent, multi-factor `Keep` / `Review` / `ConsiderClosing` recommendation
/// combining safety class, user activity, sustained resource pressure, findings, and work-loss risk.
/// High RAM alone NEVER produces `ConsiderClosing`!
pub fn evaluate_process_recommendation(
    row: &FlatProcessRow,
    breakdown: &SystemMemoryBreakdown,
    findings: &[MemoryFinding],
    ctx: &CloseContext,
) -> ProcessRecommendation {
    let lower = row.name.to_ascii_lowercase();
    let pws = row.private_ws_bytes.unwrap_or(0);
    let cpu = row.cpu_pct.unwrap_or(0.0);
    let sustained_cpu = row.sustained_cpu_pct.unwrap_or(cpu);
    let io_bps = row.io_bytes_per_sec.unwrap_or(0.0);
    let mut factors: Vec<String> = Vec::new();

    // 1. Unconditional safety exclusions -> ALWAYS Keep
    if row.pid <= 4
        || row.is_rustyscan_worker
        || row.pid == ctx.current_pid
        || row.is_protected
        || row.is_service
        || is_critical_system_name(&lower)
        || is_security_or_av_name(&lower)
        || is_service_host_name(&lower)
        || is_uncertain_shared_host(&lower)
    {
        let why = if row.is_rustyscan_worker || row.pid == ctx.current_pid {
            "RustyScan's own process or worker (reported honestly in usage/spikes; excluded from closing)."
        } else if is_security_or_av_name(&lower) {
            "Security or antivirus component (protected)."
        } else if row.is_protected || row.pid <= 4 || is_critical_system_name(&lower) {
            "Critical OS or Protected Process (required for Windows stability)."
        } else if row.is_service || is_service_host_name(&lower) {
            "Windows service host (manage through Services, not process termination)."
        } else {
            "Shared Windows shell host (close individual windows instead)."
        };
        factors.push(why.to_string());
        return ProcessRecommendation {
            verdict: RecommendationVerdict::Keep,
            risk_level: WorkLossRisk::Critical,
            summary: why.to_string(),
            factors,
            suggested_action: SuggestedAction::None,
        };
    }

    if row.access_denied || row.is_elevated == Some(true) || row.is_current_user == Some(false) {
        factors.push("Elevated, other-user, or access-denied process (cannot be safely managed without user action inside that app).".into());
        return ProcessRecommendation {
            verdict: RecommendationVerdict::Keep,
            risk_level: WorkLossRisk::High,
            summary: "Keep — elevated or inaccessible process outside current standard user scope."
                .into(),
            factors,
            suggested_action: SuggestedAction::None,
        };
    }

    // 2. Shared / unknown browser subprocesses -> NEVER recommend blind termination; guide to browser Task Manager
    if let Some(ref br) = row.browser_attribution {
        if matches!(
            br.role,
            BrowserProcessRole::Gpu
                | BrowserProcessRole::Utility
                | BrowserProcessRole::Crashpad
                | BrowserProcessRole::SharedOrUnknown
        ) {
            factors.push(format!(
                "{} {} process is shared across open tabs/profiles.",
                br.browser_family,
                br.role.label()
            ));
            let high_pressure = row.sustained_high_secs >= 60
                && (sustained_cpu >= 25.0 || pws >= 768 * MIB)
                && matches!(
                    breakdown.pressure,
                    PressureLevel::High | PressureLevel::Critical
                );
            if high_pressure {
                factors.push(format!(
                    "Sustained pressure ({}s, Priv WS {}, sustained CPU {:.1}%) while system RAM pressure is {}.",
                    row.sustained_high_secs,
                    format_bytes_human(pws),
                    sustained_cpu,
                    breakdown.pressure.label()
                ));
                return ProcessRecommendation {
                    verdict: RecommendationVerdict::Review,
                    risk_level: WorkLossRisk::High,
                    summary: format!(
                        "Review inside {} Task Manager (Shift+Esc) — shared {} process under sustained pressure.",
                        br.browser_family,
                        br.role.label()
                    ),
                    factors,
                    suggested_action: SuggestedAction::BrowserTaskManager,
                };
            }
            return ProcessRecommendation {
                verdict: RecommendationVerdict::Keep,
                risk_level: WorkLossRisk::High,
                summary: format!(
                    "Keep — shared {} {} process (inspect tabs via Shift+Esc if needed).",
                    br.browser_family,
                    br.role.label()
                ),
                factors,
                suggested_action: SuggestedAction::None,
            };
        }
    }

    // 3. Active short-lived build / compiler worker -> Keep (never penalize active compilation!)
    if row.is_short_lived_build_tool && (cpu >= 2.0 || io_bps >= (512 * 1024) as f64) {
        factors
            .push("Active build/compiler worker performing foreground compilation or I/O.".into());
        factors.push("High RAM or CPU during an active build is expected and transient.".into());
        return ProcessRecommendation {
            verdict: RecommendationVerdict::Keep,
            risk_level: WorkLossRisk::High,
            summary: "Keep — active build/compiler process (stopping it would abort an in-progress build)."
                .into(),
            factors,
            suggested_action: SuggestedAction::None,
        };
    }

    // 4. Inspect findings, parent exit, sustained pressure, and user activity
    let matching_finding = findings.iter().find(|f| {
        f.pid == row.pid
            && row
                .identity
                .as_ref()
                .is_some_and(|id| id.create_time_100ns == f.create_time_100ns)
    });
    let abandoned_finding =
        matching_finding.is_some_and(|f| matches!(f.kind, FindingKind::PossibleAbandonedWorker));
    let growth_finding =
        matching_finding.is_some_and(|f| matches!(f.kind, FindingKind::SustainedMemoryGrowth));

    let parent_exited = matches!(row.parent_status, ParentLinkStatus::ExitedParent { .. });
    let active_work = cpu >= 3.0 || io_bps >= (2 * MIB) as f64;
    let system_under_pressure = matches!(
        breakdown.pressure,
        PressureLevel::High | PressureLevel::Critical
    );
    let sustained_pressure = row.sustained_high_secs >= 60
        && (sustained_cpu >= 20.0 || (pws >= 512 * MIB && system_under_pressure));

    // Case A: Confirmed abandoned worker (parent exited + persistently idle + significant retained RAM)
    if abandoned_finding && !row.has_visible_window && !active_work {
        factors.push("Observed parent process exited and worker stayed persistently idle.".into());
        factors.push(format!(
            "Retaining {} private RAM with {:.1}% CPU and no visible window.",
            format_bytes_human(pws),
            cpu
        ));
        if system_under_pressure {
            factors.push(format!(
                "System RAM pressure is {}.",
                breakdown.pressure.label()
            ));
        }
        return ProcessRecommendation {
            verdict: RecommendationVerdict::ConsiderClosing,
            risk_level: WorkLossRisk::Low,
            summary: "Consider closing — background helper stayed idle after its parent exited."
                .into(),
            factors,
            suggested_action: if matches!(
                evaluate_force_end_eligibility(row, ctx),
                ForceEndEligibility::Eligible { .. }
            ) {
                SuggestedAction::ForceEndWithApproval
            } else {
                SuggestedAction::InspectOrRestart
            },
        };
    }

    // Case B: Visible user app with active work or high RAM alone -> NEVER ConsiderClosing from RAM alone!
    if row.has_visible_window {
        factors
            .push("Has a visible window (may hold unsaved documents, forms, or open tabs).".into());
        if active_work {
            factors.push(format!(
                "Currently active (CPU {:.1}%, I/O {}/s).",
                cpu,
                format_bytes_human(io_bps as u64)
            ));
        }
        if growth_finding {
            factors.push("Sustained upward memory growth observed across multiple samples.".into());
            if system_under_pressure && !active_work {
                factors.push(format!(
                    "System RAM pressure is {} while app is currently idle.",
                    breakdown.pressure.label()
                ));
                return ProcessRecommendation {
                    verdict: RecommendationVerdict::ConsiderClosing,
                    risk_level: WorkLossRisk::Medium,
                    summary: "Consider closing gracefully (WM_CLOSE) — idle app with sustained memory growth under system RAM pressure. Save work first."
                        .into(),
                    factors,
                    suggested_action: if matches!(
                        evaluate_close_eligibility(row, ctx),
                        CloseEligibility::Eligible { .. }
                    ) {
                        SuggestedAction::GracefulClose
                    } else {
                        SuggestedAction::InspectOrRestart
                    },
                };
            }
            return ProcessRecommendation {
                verdict: RecommendationVerdict::Review,
                risk_level: WorkLossRisk::Medium,
                summary: "Review — sustained memory growth observed; save work and restart normally if unexpected."
                    .into(),
                factors,
                suggested_action: SuggestedAction::GracefulClose,
            };
        }
        if sustained_pressure && !active_work {
            factors.push(format!(
                "Sustained resource footprint ({} for {}s) during {} system memory pressure, currently idle.",
                format_bytes_human(pws),
                row.sustained_high_secs,
                breakdown.pressure.label()
            ));
            return ProcessRecommendation {
                verdict: RecommendationVerdict::Review,
                risk_level: WorkLossRisk::Medium,
                summary: "Review — idle visible app holding substantial RAM while system memory is tight; close normally if no longer needed."
                    .into(),
                factors,
                suggested_action: SuggestedAction::GracefulClose,
            };
        }
        // High RAM alone on an active/normal visible app => KEEP!
        if pws >= 512 * MIB {
            factors.push(format!(
                "Using {} private RAM, but high RAM alone is not a problem without sustained pressure or leak evidence.",
                format_bytes_human(pws)
            ));
        }
        return ProcessRecommendation {
            verdict: RecommendationVerdict::Keep,
            risk_level: WorkLossRisk::Medium,
            summary:
                "Keep — visible user application with no sustained leak or abandoned-idle evidence."
                    .into(),
            factors,
            suggested_action: SuggestedAction::None,
        };
    }

    // Case C: Non-visible user background worker with sustained growth or runaway sustained CPU
    if growth_finding || (sustained_cpu >= 30.0 && row.sustained_high_secs >= 60) {
        if growth_finding {
            factors.push("Sustained memory growth detected across multiple intervals.".into());
        }
        if sustained_cpu >= 30.0 && row.sustained_high_secs >= 60 {
            factors.push(format!(
                "Sustained CPU usage ({:.1}% average over {}s) without a visible window.",
                sustained_cpu, row.sustained_high_secs
            ));
        }
        if parent_exited {
            factors.push("Parent process has already exited.".into());
            return ProcessRecommendation {
                verdict: RecommendationVerdict::ConsiderClosing,
                risk_level: WorkLossRisk::Low,
                summary: "Consider closing — background worker whose parent exited is showing sustained resource pressure."
                    .into(),
                factors,
                suggested_action: SuggestedAction::ForceEndWithApproval,
            };
        }
        let is_browser = row.browser_attribution.is_some();
        return ProcessRecommendation {
            verdict: RecommendationVerdict::Review,
            risk_level: WorkLossRisk::Medium,
            summary: if is_browser {
                "Review in browser Task Manager (Shift+Esc) — browser subprocess under sustained pressure."
                    .into()
            } else {
                "Review — background worker showing sustained resource pressure; check parent app before ending."
                    .into()
            },
            factors,
            suggested_action: if is_browser {
                SuggestedAction::BrowserTaskManager
            } else {
                SuggestedAction::InspectOrRestart
            },
        };
    }

    // Default: Keep!
    if pws >= 512 * MIB {
        factors.push(format!(
            "Using {} private RAM without sustained growth, parent exit, or system pressure — high RAM alone does not trigger closing.",
            format_bytes_human(pws)
        ));
    } else {
        factors.push(
            "Normal resource footprint with no sustained pressure or abandonment signals.".into(),
        );
    }
    ProcessRecommendation {
        verdict: RecommendationVerdict::Keep,
        risk_level: WorkLossRisk::Low,
        summary: "Keep — normal activity and resource behavior.".into(),
        factors,
        suggested_action: SuggestedAction::None,
    }
}

/// Strict eligibility check for **separate approval-gated force-end** (`TerminateProcess` / `SIGKILL`).
///
/// Unconditionally refuses:
/// - System / critical OS processes (`pid <= 4`, `csrss`, `lsass`, `dwm`, `wininit`, etc.)
/// - Security / AV processes (`MsMpEng`, `Defender`, `SecurityHealth*`, `RustyScan`, etc.)
/// - Service hosts (`svchost`, `is_service`)
/// - Protected processes (`is_protected` / PPL / PP)
/// - Elevated processes (`is_elevated == Some(true)`) — ZERO privilege escalation
/// - Other user sessions or non-current-user owners (`is_current_user != Some(true)`)
/// - RustyScan self or workers
/// - Shared or unknown browser targets (MainBrowser, GPU, Utility, Crashpad, or unattributed Renderer/Extension)
/// - Missing identity (`create_time_100ns` absent) or `access_denied`
pub fn evaluate_force_end_eligibility(
    row: &FlatProcessRow,
    ctx: &CloseContext,
) -> ForceEndEligibility {
    if row.pid == ctx.current_pid || row.is_rustyscan_worker {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SelfProcess,
            explanation: "Refused: RustyScan cannot force-end its own process or workers.".into(),
        };
    }
    if row.pid <= 4 {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SystemOrCritical,
            explanation: "Refused: critical OS kernel/system process.".into(),
        };
    }
    if row.access_denied || row.identity.is_none() {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::MissingOrUnverifiedIdentity,
            explanation: "Refused: process creation time or identity cannot be verified (access denied or stale).".into(),
        };
    }
    if row.is_protected {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ProtectedProcess,
            explanation: "Refused: Windows Protected Process (PPL/PP).".into(),
        };
    }
    let lower = row.name.to_ascii_lowercase();
    if is_critical_system_name(&lower) || is_uncertain_shared_host(&lower) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SystemOrCritical,
            explanation: format!(
                "Refused: critical OS or shell host '{}' cannot be force-ended.",
                row.name
            ),
        };
    }
    if is_security_or_av_name(&lower) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::SecurityOrAntivirus,
            explanation: format!(
                "Refused: security/antivirus process '{}' is protected.",
                row.name
            ),
        };
    }
    if row.is_service || is_service_host_name(&lower) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ServiceHost,
            explanation: format!(
                "Refused: service host '{}' must be managed via Services.",
                row.name
            ),
        };
    }
    if row.is_elevated == Some(true) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::ElevatedNoEscalation,
            explanation: "Refused: elevated administrator process (RustyScan never escalates privileges for force-end).".into(),
        };
    }
    if row.session_id != Some(ctx.current_session_id) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::OtherUserOrSession,
            explanation:
                "Refused: process does not belong to the current interactive user session.".into(),
        };
    }
    if row.is_current_user != Some(true) {
        return ForceEndEligibility::Refused {
            reason: ForceEndRefusalReason::OtherUserOrSession,
            explanation:
                "Refused: could not verify that this process is owned by the current user.".into(),
        };
    }
    if let Some(ref br) = row.browser_attribution {
        if br.is_shared_or_unknown || br.role == BrowserProcessRole::MainBrowser {
            return ForceEndEligibility::Refused {
                reason: ForceEndRefusalReason::SharedOrUnknownBrowser,
                explanation: format!(
                    "Refused: {} {} is shared across profiles/tabs or lacks single-owner verification. Use graceful close or browser Task Manager (Shift+Esc) instead.",
                    br.browser_family,
                    br.role.label()
                ),
            };
        }
    }

    let warning = if row.has_visible_window {
        let wt = row.window_title.as_deref().unwrap_or(&row.name);
        format!(
            "WARNING: Force-ending '{}' (PID {}) bypasses save prompts and will immediately discard any unsaved work in \"{}\". Prefer graceful Close (WM_CLOSE) first.",
            row.name, row.pid, wt
        )
    } else if row.is_short_lived_build_tool {
        format!(
            "WARNING: Force-ending build tool '{}' (PID {}) will immediately abort any active compilation and may leave partial build outputs.",
            row.name, row.pid
        )
    } else {
        format!(
            "WARNING: Force-ending '{}' (PID {}) terminates the process immediately without allowing it to flush buffers or save state.",
            row.name, row.pid
        )
    };

    ForceEndEligibility::Eligible {
        affected_work_warning: warning,
    }
}
