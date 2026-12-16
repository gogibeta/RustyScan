# RustyScan v3.3.5 — Capability & MCP Matrix (Live-Generated)

Generated directly from `rustyscanctl` v3.3.5 (`72` capabilities, `7` MCP resources, `4` human-only approval/control boundaries).

## Advertised Capabilities (1-to-1 Parity Across CLI, MCP `tools/list`, and Core)

| # | Command | MCP Tool Name | Scope | Description |
|---:|---|---|---|---|
| 1 | `capabilities` | `capabilities` | `public_discovery` | List RustyScan CLI/MCP capabilities, scopes, schema versions, and approval boundaries. |
| 2 | `health` | `health` | `public_discovery` | Return product version, rule digest, live monitor status, desktop status, and agent access state. |
| 3 | `doctor` | `doctor` | `public_discovery` | Run a single per-module diagnostic health report with statuses, causes, and fixes. |
| 4 | `settings.schema` | `settings_schema` | `read` | Return the full typed settings schema, defaults, value ranges, mutability boundaries, and GUI control mapping. |
| 5 | `settings.get` | `settings_get` | `read` | Read full typed AppSettings, current revision, and backward-compatible preference summary. |
| 6 | `settings.defaults` | `settings_defaults` | `read` | Return default AppSettings values across all product modules. |
| 7 | `settings.validate` | `settings_validate` | `read` | Validate a settings patch without writing; rejects unknown keys, invalid enums, out-of-range values, and forbidden policy keys. |
| 8 | `settings.diff` | `settings_diff` | `read` | Compute field-level diff between current persisted settings and a proposed patch. |
| 9 | `settings.apply` | `settings_apply` | `scoped_write` | Atomically apply validated safe application preferences with optional revision check and {old, requested, persisted, effective} receipt. |
| 10 | `settings.plan_update` | `settings_plan_update` | `plan_requires_human_approval` | Validate and propose a state-bound human-approval plan for system/protection settings updates. |
| 11 | `settings.reset` | `settings_reset` | `scoped_write` | Reset settings to typed defaults with optional revision check and rollback history entry. |
| 12 | `settings.export` | `settings_export` | `read` | Export versioned AppSettings JSON bundle for backup or migration. |
| 13 | `settings.import_preview` | `settings_import_preview` | `read` | Validate and preview an imported settings bundle without applying changes. |
| 14 | `settings.rollback` | `settings_rollback` | `scoped_write` | Roll back settings to the previous or specified target revision. |
| 15 | `scan.start` | `scan_start` | `scoped_write` | Start a local file or folder scan bound to the active rule snapshot digest (supports sync or async: true returning job_id immediately). |
| 16 | `scan.results` | `scan_results` | `read` | Read latest saved scan report findings and coverage counts. |
| 17 | `scan.cancel` | `scan_cancel` | `scoped_write` | Request real cooperative cancellation of a queued or running scan job by job_id. |
| 18 | `jobs.list` | `jobs_list` | `read` | List tracked local automation jobs with terminal-safe status. |
| 19 | `jobs.status` | `jobs_status` | `read` | Fetch status, progress, rule digest, and output of a job by job_id. |
| 20 | `jobs.wait` | `jobs_wait` | `read` | Wait for a job to reach a terminal state (completed, cancelled, failed, interrupted) up to timeout_ms. |
| 21 | `jobs.cancel` | `jobs_cancel` | `scoped_write` | Request cooperative cancellation of a tracked job by job_id. |
| 22 | `monitor.status` | `monitor_status` | `read` | Inspect real-time monitor worker desired_state vs actual_state, PID, heartbeat age, watched roots, and event/alert counters. |
| 23 | `monitor.start` | `monitor_start` | `scoped_write` | Start the native per-user headless monitor worker and verify live running heartbeat. |
| 24 | `monitor.stop` | `monitor_stop` | `scoped_write` | Stop the native per-user headless monitor worker and verify clean exit. |
| 25 | `monitor.restart` | `monitor_restart` | `scoped_write` | Restart the native per-user headless monitor worker cleanly. |
| 26 | `monitor.set` | `monitor_set` | `scoped_write` | Enable (start) or disable (stop) the real per-user headless monitor worker. |
| 27 | `alerts.list` | `alerts_list` | `read` | List open, historical (persistent across unrelated scans), and optionally dismissed security and monitor alerts. |
| 28 | `alerts.dismiss` | `alerts_dismiss` | `scoped_write` | Dismiss an alert by key with an optional label. |
| 29 | `alerts.restore` | `alerts_restore` | `scoped_write` | Restore a previously dismissed alert by key. |
| 30 | `alerts.mark_false_positive` | `alerts_mark_false_positive` | `scoped_write` | Record a strictly scoped false-positive exception bound to exact verified SHA-256 content hash, exact path, and finding scope (filename_review, heuristic_review, or signature_match); explicitly reports ERR_UNSUPPORTED if digest/scope is unavailable. |
| 31 | `alerts.undo_false_positive` | `alerts_undo_false_positive` | `scoped_write` | Undo/remove a previously recorded scoped false-positive exception by fp_id or matching sha256 + path (+ optional finding_scope). |
| 32 | `alerts.list_false_positives` | `alerts_list_false_positives` | `read` | List active scoped false-positive exceptions (each bound to SHA-256 + path). |
| 33 | `signatures.status` | `signatures_status` | `read` | Show built-in and imported signature counts and the active SHA-256 rule_digest. |
| 34 | `signatures.plan_import` | `signatures_plan_import` | `plan_requires_human_approval` | Validate a signature list file and create a human-approval plan to import it. |
| 35 | `signatures.plan_clear` | `signatures_plan_clear` | `plan_requires_human_approval` | Create a human-approval plan to clear imported signatures. |
| 36 | `cache.status` | `cache_status` | `read` | Inspect clean-file cache schema version and entry count. |
| 37 | `cache.reset` | `cache_reset` | `scoped_write` | Clear clean-file cache entries safely. |
| 38 | `quarantine.list` | `quarantine_list` | `read` | List items currently stored in the encrypted Quarantine Vault. |
| 39 | `quarantine.plan_add` | `quarantine_plan_add` | `plan_requires_human_approval` | Create an expiring state-bound plan to quarantine a specific file. |
| 40 | `quarantine.plan_restore` | `quarantine_plan_restore` | `plan_requires_human_approval` | Create an expiring plan to restore a vault item with conflict policy (refuse or rename). |
| 41 | `quarantine.plan_delete` | `quarantine_plan_delete` | `plan_requires_human_approval` | Create an expiring plan to permanently delete a vault item. |
| 42 | `startup.list` | `startup_list` | `read` | Collect live per-user/system startup entries with freshness/coverage metadata and protected allowlist. |
| 43 | `startup.plan_toggle` | `startup_plan_toggle` | `plan_requires_human_approval` | Create an expiring plan to disable or re-enable a user-level startup entry. |
| 44 | `network.snapshot` | `network_snapshot` | `read` | Collect live TCP process connections with freshness and coverage metadata. |
| 45 | `browsers.list` | `browsers_list` | `read` | Collect read-only browser profiles, localized extensions, separated permissions, and cache-class inventory (optional root override for isolated fixtures). |
| 46 | `canary.status` | `canary_status` | `read` | Inspect Honeypot Canary armed status, decoy paths, and file integrity verification. |
| 47 | `canary.arm` | `canary_arm` | `scoped_write` | Arm harmless decoy canary files inside the RustyScan Canaries directory. |
| 48 | `canary.disarm` | `canary_disarm` | `scoped_write` | Safely disarm and remove ONLY validated RustyScan-managed decoy files (never deletes user files). |
| 49 | `cleanup.preview` | `cleanup_preview` | `read` | Preview cleanable locations under the unified safety policy (honoring categories, exclusions, mixed-content purity, and explicit scope states). |
| 50 | `cleanup.catalog` | `cleanup_catalog` | `read` | Inspect the full 289-entry cleanup catalog support matrix with policy tiers and Brave action breakdown. |
| 51 | `cleanup.plan_apply` | `cleanup_plan_apply` | `plan_requires_human_approval` | Create an expiring state-bound cleanup plan for selected preview candidate IDs. |
| 52 | `memory.snapshot` | `memory_snapshot` | `read` | Collect or refresh a real live local memory breakdown snapshot with explicit freshness/coverage metadata. |
| 53 | `memory.groups` | `memory_groups` | `read` | Return grouped per-application private working set contributors from live OS process accounting. |
| 54 | `memory.tree` | `memory_tree` | `read` | Return flat/parent-child process memory rows with freshness and protected-process coverage. |
| 55 | `memory.history` | `memory_history` | `read` | Return sampled memory time-series history points (supports bounded multi-sample collection via samples & interval_ms). |
| 56 | `memory.findings` | `memory_findings` | `read` | Return conservative observed memory findings (sustained growth or abandoned helpers) with collector freshness. |
| 57 | `memory.alerts` | `memory_alerts` | `read` | Inspect low-memory alert thresholds and hysteresis configuration. |
| 58 | `memory.processes` | `memory_processes` | `read` | List Task Manager-style processes with PID/parent, verified publisher, private WS, commit, normalized/sustained CPU, I/O, optional GPU, browser role/profile attribution, and multi-factor Keep/Review/Consider closing guidance. |
| 59 | `memory.spikes` | `memory_spikes` | `read` | Inspect the bounded local spike ring buffer, top contributors at each recorded spike (including exited short-lived builds and RustyScan workers), and measured sampler overhead. |
| 60 | `memory.browser_attribution` | `memory_browser_attribution` | `read` | Inspect evidence-based browser process roles (Main/GPU/Utility/Renderer/Extension/SharedOrUnknown), installed vs running profiles, and optional local consent-based tab integration capabilities. |
| 61 | `memory.plan_close` | `memory_plan_close` | `plan_requires_human_approval` | Create an expiring plan to send a normal WM_CLOSE request to selected eligible user app PIDs. |
| 62 | `memory.plan_force_end` | `memory_plan_force_end` | `plan_requires_human_approval` | Create a separate, explicitly confirmed human-approval plan to force-end a single verified eligible current-user process (refuses system, security, critical, protected, elevated, other-user, self, shared/unknown browser, and stale targets). |
| 63 | `memory.plan_tab_action` | `memory_plan_tab_action` | `plan_requires_human_approval` | Create a human-approval plan to safely discard or close a single browser tab ONLY when an opted-in local companion bridge has verified its mapping; otherwise returns Shift+Esc guidance. |
| 64 | `activity.list` | `activity_list` | `read` | Read recent monitor events, alerts, and report activity rows. |
| 65 | `report.export` | `report_export` | `scoped_write` | Export a sanitized local memory or scan report (JSON or CSV). |
| 66 | `ui.state` | `ui_state` | `read` | Inspect desktop running state, saved canonical route/subtab vs live active_page, theme, and pending plans. |
| 67 | `ui.navigate` | `ui_navigate` | `scoped_write` | Save canonical route/subtab navigation (accepting legacy aliases like honeypot->canaries) without implicitly launching the desktop GUI. |
| 68 | `ui.layout_audit` | `ui_layout_audit` | `read` | Run offscreen headless egui layout and geometry verification across viewports, DPI scales, and themes (zero windows, zero screenshots). |
| 69 | `plans.list` | `plans_list` | `read` | List pending, approved, executed, rejected, and expired human-approval plans. |
| 70 | `plans.status` | `plans_status` | `read` | Get details and execution results for a specific ActionPlan by plan_id. |
| 71 | `agent.status` | `agent_status` | `read` | Inspect agent access policy status and active sessions. |
| 72 | `agent.audit` | `agent_audit` | `read` | Read recent redacted agent audit log entries. |

## MCP Read-Only Resources

| # | URI | Name | Description |
|---:|---|---|---|
| 1 | `rustyscan://health` | RustyScan Health |  |
| 2 | `rustyscan://doctor` | RustyScan Doctor Diagnostics |  |
| 3 | `rustyscan://memory/snapshot` | Memory Snapshot |  |
| 4 | `rustyscan://memory/spikes` | Memory & Process Spike History |  |
| 5 | `rustyscan://plans` | Pending Action Plans |  |
| 6 | `rustyscan://settings` | Typed AppSettings |  |
| 7 | `rustyscan://capabilities` | Capability Registry |  |

## Human-Only Security Boundaries (Never Executable by Agents)

- `agent.enable` / `agent.disable`: Local desktop UI or interactive human TTY only.
- `plans.approve` / `plans.reject`: Explicitly blocked with `ERR_HUMAN_APPROVAL_REQUIRED` for agents (including `cleanup.apply`, `memory.close_processes`, `memory.force_end_process`, `memory.tab_action`, `quarantine.*`, `startup.*`, `settings.plan_update`).
