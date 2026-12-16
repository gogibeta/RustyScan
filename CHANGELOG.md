# Changelog

## [3.3.5] — 2026-12-16 (Stabilization Release)

Stabilization release built directly on the complete verified v3.3.4 source tree. Preserves all prior features, data compatibility, alert migration/undo, fingerprint controls, isolated browser guard, 4,000-file cancellation, monitor race fixes, all 72 CLI/MCP capabilities, 7 MCP resources, and safe human-approval gates. No unrelated new features.

### Stabilization Fixes (Shared Across Desktop, Watch Worker, CLI, MCP, Persisted State & Restart)
1. **Verified Opt-In Local Browser Tab Companion Protocol (`src/memory_core/model.rs`, `src/memory_core/browser_procs.rs`, `src/native_collectors.rs`, `src/agent_core.rs`, `src/ui/memory_view.rs`)**:
   - Replaced the v3.3.4 queue-only `executed: true` stub with a real file-backed opt-in local companion consumer protocol (`tab_bridge_actions.json` -> `tab_bridge_receipts.json` -> post-action `tab_bridge_snapshot.json`), explicit `TabActionState` (`Queued`, `Acknowledged`, `Completed`, `Failed`, `Expired`, `Disconnected`, `Unavailable`), `process_pending_tab_actions_with_handler()`, and **independent post-action snapshot verification** (`discarded == true` or tab removed) before reporting `executed: true`.
   - `memory.plan_tab_action` and desktop UI now check `consumer_connected && actions_supported`, returning `ERR_TAB_COMPANION_UNAVAILABLE` / disabling "Discard Tab" with `Shift+Esc` guidance when absent or unsupported.
2. **Strict Browser & Tab Identity Binding (`src/memory_core/browser_procs.rs`, `src/agent_core.rs`, `src/ui/memory_view.rs`)**:
   - Added `TabActionIdentity` (`bridge_epoch`, `browser_family`, `browser_instance_id`, `tab_id`, `os_pid`, `pid_create_time_100ns`), removed desktop UI's `""` empty epoch bypass, rejected future-dated bridge snapshots (>5,000 ms clock skew via `TAB_BRIDGE_MAX_FUTURE_SKEW_MS`), rejected duplicate `tab_id` rows (`ERR_TAB_IDENTITY_AMBIGUOUS`), rejected browser restart (`browser_instance_id` / `bridge_epoch` change), and required matching `browser_family` + `os_pid` + non-zero `pid_create_time_100ns == row.identity.create_time_100ns` in `classify_browser_process` (never PID alone).
3. **Settings Sync Preservation & Upgrade Consent Safety (`src/settings_core.rs`, `src/memory/mod.rs`, `src/ui/memory_view.rs`)**:
   - Added `AppSettings::to_memory_settings_preserving()` and `save_memory_settings_synced()` so changing unrelated settings (e.g., theme) or rolling back/restarting preserves `dismissed_keys`, `ignored_process_names`, `tab_attribution_consent`, and `hidden_poll_ms`, and upgrades from legacy files never silently grant `tab_attribution_consent`.
4. **Transient Window & Browser Tab Title Privacy (`src/memory_core/model.rs`, `src/native_collectors.rs`, `src/memory/mod.rs`, `src/agent_core.rs`)**:
   - Added `MemorySnapshot::sanitize_transient_titles_in_place()` and `redacted_for_persistence()` so `window_title`, `primary_window_title`, `browser_attribution.tab_titles`, and `tab_integration.tabs[].title` stay strictly transient in desktop UI RAM and are stripped from persisted snapshots, cached/legacy reads, exports, plan params, and default CLI/MCP outputs.
5. **Exact Verified Tab Counts (`src/memory_core/model.rs`, `src/memory_core/browser_procs.rs`)**:
   - Fixed `inspect_tab_integration()` to report exact `verified_tab_count` (verified unique mappings only) separately from `total_tab_count`.
6. **Concurrency-Safe Spike History Merge & Collision-Free IDs (`src/memory_core/spikes.rs`, `src/native_collectors.rs`, `src/memory/mod.rs`)**:
   - Implemented locked read-merge-write `persist_merged() -> Result<SpikeHistorySnapshot, String>` under `memory_spikes` file lock, bounded to `MAX_RING_SAMPLES=360` / `MAX_SPIKE_EVENTS=48`, with collision-free `spk-{ts}-{pid}-{GLOBAL_SPIKE_SEQ}` IDs and explicit lock/IO error propagation.
7. **Stricter Cache Purity — Reject Broad `.bin` and `.cache` (`src/cleanup_core.rs`)**:
   - Removed broad `.bin` and `.cache` suffixes from `is_positive_cache_filename()` across all 6 cache families so user `.bin`/`.cache` files inside browser cache directories are always flagged mixed/blocked and never preselected or swept, while preserving genuine Chromium/Dawn/DX cache patterns.
8. **Lightweight Cached Browser Metadata Discovery — Zero Cache Walks During Sampling (`src/browser_core.rs`, `src/memory_core/browser_procs.rs`, `src/memory/mod.rs`)**:
   - Added `inspect_chromium_metadata_lightweight()` (reads `Local State`, shallow root listing, `Preferences` fallback only when unnamed, and bounded shallow `Extensions/<id>/<ver>/manifest.json` — zero cache/storage tree walks) and `VerifiedBrowserCatalogCache` (60 s TTL + `Local State` mtime invalidation), plus walk instrumentation (`GLOBAL_CACHE_DIRS_WALKED`). Full `inspect_chromium_user_data_root()` stays strictly on-demand for `browsers.list`.
   - Measured on 42 synthetic profiles / 3,360 cache files: cold load dropped from ~10–11 ms (70,560 cache bytes walked) to **0.625 ms** (`0` cache dirs walked); 9 warm ticks completed in **0.256 ms total (~28.4 µs/tick)** with **9/9 cache hits** and `0` filesystem reads.
9. **Exact Millisecond Polling Intervals & Deterministic Scheduler (`src/memory_core/scheduler.rs`, `src/memory_core/model.rs`, `src/settings_core.rs`, `src/memory/mod.rs`, `src/ui/memory_view.rs`)**:
   - Added `visible_poll_ms` / `hidden_poll_ms` (`effective_visible_poll_ms()`), `active_interval_ms`, and `AdaptiveSamplerScheduler` with `MonotonicClock` / `FakeMonotonicClock`, preserving exact `500 ms` / `1500 ms` intervals across settings, restart, overhead stats, and event-driven waits with `ParkUntilWoken` when paused (zero busy looping).
10. **Per-Metric Bound Spike Peaks (`src/memory_core/model.rs`, `src/memory_core/spikes.rs`)**:
    - Added `MetricPeakRecord` (`cpu_peak`, `memory_peak`, `io_peak`, `gpu_peak`) using strict `>` comparisons binding each metric peak strictly to its own exact sample timestamp and point-in-time contributors; removed cross-time `merge_spike_contributors` while preserving exited short-lived build workers.
11. **Crash-Safe Transactional `save_envelope` (`src/settings_core.rs`)**:
    - Added `SETTINGS_TX_FILE` (`settings_tx.json`) transaction journal, strict `settings_io` lock requirement, live-error rollback across all 7 files, automatic deterministic roll-forward/roll-back recovery in `load_envelope()`, and `SaveFailPoint` testing across all 8 crash points.

### CI Workflow Included (Unrun / Unverified on Windows)
- Added `.github/workflows/windows-ci.yml` for `windows-latest` (`x86_64-pc-windows-msvc`): `cargo fmt --check`, `cargo build --release --locked --bins`, `cargo test --locked --no-fail-fast`, independent headless CLI/MCP verification, and SHA-256 checksums. **Status: not yet run on a Windows runner.**

### Verification (Linux x86_64 + Windows x64 Cross-Check)
- `cargo fmt --all -- --check`: **PASS** (exit 0).
- `cargo check --target x86_64-pc-windows-gnu --all-targets --offline --locked`: **PASS** (0 errors, 0 warnings).
- `cargo test --offline --locked --no-fail-fast`: **97/97 PASS** (40 unit + 1 capability coverage + 18 CLI/MCP integration + 8 v3.3.1 + 4 v3.3.2 + 8 v3.3.3 + 6 v3.3.4 + 12 v3.3.5 regressions).
- Release `rustyscanctl self-test --isolated --all --json` (no preset env flags, 3 sentinel Brave profiles under redirected `LOCALAPPDATA`): **PASS 14/14** in **1,595.88 ms** (`personal_browsers_read: false`, `personal_browser_root_probes: 0`, `host_cleanup_catalog_probes: 0`, `isolated_guards_triggered: 4`, `ru_maxrss: 11,932 KiB`).
- Release `rustyscanctl memory processes --refresh --json` (5 runs): **avg 4.36 ms** (`ru_maxrss: 6,528 KiB`); release `rustyscanctl mcp --stdio` (4 JSON-RPC calls): **2.95 ms** (`72` tools, `7` resources, `ru_maxrss: 6,656 KiB`).

## [3.3.4] — 2026-12-16

### Data-Safety Fixes (Shared Across Cleanup Core, CLI, MCP, and Desktop Cleaner)
1. **Positive Cache-Specific Purity Recognition (`src/cleanup_core.rs`, `src/cleaner.rs`)**:
   - Replaced the finite extension blacklist in `inspect_directory_purity()` with positive, cache-family-specific recognizers (`CacheFamily`: `ChromiumDiskCache`, `ChromiumCodeCache`, `ShaderCache`, `GenericTempCache`) covering verified Chromium simple/blockfile structures (`index`, `data_0..3`, `f_xxxxxx`, 16+ hex `_0` V8 bytecode entries, `index-dir/the-real-index`, Dawn/DX/GPU shader blobs).
   - Unknown or mixed files (`.ods`, `.json`, `.avif`, `.eml`, `.ps1`, `.parquet`, `.tex`, extensionless `notes`, etc.) inside `GPUCache`, `Cache/Cache_Data`, `Code Cache/js`, `DawnGraphiteCache`, or `DawnWebGPUCache` are never preselected and never swept by a parent plan (`mixed_content: true`, `blocked: true`, `preselected: false`).
   - Re-checks purity and LevelDB protection live on `apply` (`revalidate_candidate_for_apply_cached`), catching late-dropped sentinels and stale pre-fix plans across CLI, MCP, and desktop `cleaner.rs` while preserving genuine pure caches.
2. **Order-Independent Uncapped LevelDB Marker Detection (`src/cleanup_core.rs`)**:
   - Removed the 128-entry scan cap in `has_leveldb_markers()` and added per-directory caching (`LevelDbDirCache`) so LevelDB directories containing >128 preceding files (e.g., 180 `!misc0000` files sorting before `CURRENT`, `MANIFEST-000002`, `LOCK`, `000003.log`, `backup.tmp`) remain fully protected independent of filesystem directory entry order.
   - Handles incomplete/erroring directory reads conservatively (treats unreadable entries as potentially protected rather than safe) and refuses nested roots and stale plans at preview, plan, and apply stages.

### Memory Manager — Task Manager-Style Processes Page & Headless Capabilities
3. **Dense Task Manager-Style Processes Page (`src/ui/memory_view.rs`, `src/memory_core/tree.rs`, `src/memory_core/spikes.rs`, `src/native_collectors.rs`, `src/memory/mod.rs`)**:
   - Upgraded Memory Manager -> Processes into a dense, sortable, searchable, expandable process tree supporting both light and dark themes, `Compact`/`Comfy` row densities, and keyboard navigation (`Up`/`Down`/`Left`/`Right`/`Esc`) with no oversized cards.
   - Displays PID/parent, verified Authenticode publisher (cached `WinVerifyTrust` + `CryptQueryObject` + `CertGetNameStringW` on Windows; never fabricated), private working set, commit, normalized CPU %, process I/O (`GetProcessIoCounters` / `/proc/<pid>/io`), GPU engine % & dedicated memory when OS PDH counters provide them (empty/unavailable otherwise — never invented), running time, sustained usage, spike history, and app group totals.
   - Added bounded local spike ring buffer (`MAX_RING_SAMPLES=360`, `MAX_SPIKE_EVENTS=48`, persisted to `memory_spike_history.json`) recording biggest contributors at each past spike — preserving exited short-lived builds (`rustc.exe`, `cargo.exe`, etc.) and RustyScan's own workers (`is_rustyscan_worker: true`) with zero raw command lines or browsing data retained, measured sampler overhead, event-driven `Mutex + Condvar` adaptive sleep/pause (zero busy polling), and zero fabricated temperature or fan RPM.
4. **Evidence-Based Browser Roles, Profiles & Consent-Based Tab Attribution (`src/memory_core/browser_procs.rs`, `src/native_collectors.rs`)**:
   - Classifies browser processes (`MainBrowser`, `Gpu`, `Utility`, `Renderer`, `Extension`, `Crashpad`, `PluginOrPpapi`, `SharedOrUnknown`) from transiently parsed structural flags (`NtQueryInformationProcess(60)` on Windows / `/proc/<pid>/cmdline` on Linux — raw command strings immediately discarded).
   - Resolves real profile display names (`Local State`) and extension names only with verified evidence; one `--profile-directory` launch flag never stamps shared GPU/Utility/Crashpad or multi-profile child processes (explicit `SharedOrUnknown`). Clearly separates installed vs running browser families.
   - Added optional opt-in local companion tab bridge (`tab_attribution_consent`) with explicit feature-detection of stable Brave/Chromium limitations (`chrome.processes` unavailable on stable builds), zero remote debugging, zero URL/cookie/secret collection, verified safe tab `discard`/`close` planning when mapped, and clear `Shift+Esc` browser Task Manager fallback guidance otherwise.
5. **Multi-Factor Recommendations & Separate Human-Gated Force-End (`src/memory_core/recommendations.rs`, `src/memory_core/cleanup.rs`, `src/agent_core.rs`, `src/bin/rustyscanctl.rs`)**:
   - Adds `Keep` / `Review` / `Consider closing` multi-factor explanations combining safety class, user activity, sustained resource pressure, findings, and work-loss risk (no automatic killing; high RAM alone never yields `Consider closing`).
   - Preserves approved `memory.plan_close` graceful `WM_CLOSE` and adds strictly separate `memory.plan_force_end` (`memory.force_end_process`) with explicit human confirmation, affected-work warning, and live PID + `create_time_100ns` + session + owner SID/UID + image-name recheck. Refuses system, security/AV, service hosts, protected, elevated, other-user/session, self/RustyScan, shared/unknown browser, and stale targets with zero privilege escalation and zero agent bypass (`ERR_HUMAN_APPROVAL_REQUIRED`).
   - Added 5 new headless CLI/MCP capabilities (`memory.processes`, `memory.spikes`, `memory.browser_attribution`, `memory.plan_force_end`, `memory.plan_tab_action` -> **72 total capabilities**, preserving all 67 prior tools) and 1 new MCP resource (`rustyscan://memory/spikes` -> **7 total resources**).

### Verification (Linux x86_64 + Windows x64 Cross-Check)
- `cargo fmt --check`: **PASS** (exit 0).
- `cargo check --target x86_64-pc-windows-gnu --all-targets --offline --locked`: **PASS** (0 errors, 0 warnings).
- `cargo test --offline --locked --no-fail-fast`: **85/85 PASS** (40 unit + 1 capability coverage across 72 tools & 7 resources + 18 CLI/MCP integration + 8 v3.3.1 + 4 v3.3.2 + 8 v3.3.3 + 6 v3.3.4 regressions).
- Release `rustyscanctl self-test --isolated --all --json` with NO `RUSTYSCAN_TEST_MODE`/`RUSTYSCAN_DATA_DIR` and redirected 3-profile Brave `LOCALAPPDATA`: **PASS 14/14** in `1778.84 ms` (`personal_browsers_read: false`, `live_state_modified: false`, `personal_browser_root_probes: 0`, `host_cleanup_catalog_probes: 0`, `isolated_guards_triggered: 4`, `advertised_capabilities: 72`).
## [3.3.3] — 2026-12-16

### Privacy, Data-Loss & Concurrency Fixes (Shared Across CLI, MCP, and Desktop Core)
1. **Internal Isolation Enforcement & Evidence-Derived Privacy Reporting (`src/data_root.rs`, `src/agent_core.rs`, `src/native_collectors.rs`, `src/cleanup_core.rs`, `src/monitor_core.rs`)**:
   - Added explicit `CommandContext.isolated` + thread-safe per-context `IsolationAuditCounters` (no global `std::env::set_var` races).
   - Wired isolation directly into `collect_browser_inventory_ex`, `preview_default_scope_with_policy_ex`, `run_doctor_ex`, `start_monitor_worker_ex`, `restart_monitor_worker_ex`, and `spawn_async_scan_worker` (propagating `RUSTYSCAN_TEST_MODE=1` strictly via child `extra_env` without mutating parent process env).
   - `rustyscanctl self-test --isolated --all --json` and direct library `run_isolated_self_test()` now enforce isolation internally even when `RUSTYSCAN_TEST_MODE` and `RUSTYSCAN_DATA_DIR` are unset, proving zero probes against redirected `LOCALAPPDATA`/`USERPROFILE`/`HOME` browser profiles and default host cleanup catalogs.
   - Removed hardcoded `"personal_browsers_read": false` / `"live_state_modified": false` in `run_isolated_self_test()`; both booleans and the new `isolation_evidence` block are now derived strictly from real collector/guard evidence, and any leak fails the self-test.
2. **LevelDB, Extension Settings, Sync, IndexedDB & SQLite Sidecar Protection (`src/cleanup_core.rs`, `src/cleaner.rs`, `src/agent_core.rs`)**:
   - Upgraded `is_protected_user_store` **before** generic `.log`/`.tmp` classification to protect `Local Extension Settings`, `Sync Extension Settings`, `Managed Extension Settings`, `Extension State/Rules/Scripts`, `IndexedDB`, `Local Storage`, `Session Storage`, `Service Worker`, `Sync Data`, `Shared Proto DB`, `Databases`, `LevelDB`, Chromium `Network`/`Storage` stores, SQLite databases & sidecars (`-wal`, `-shm`, `-journal`), and Chromium extensionless profile databases.
   - Added `has_leveldb_markers(dir)` sibling detection (`CURRENT`, `LOCK`, `MANIFEST-<digits>`, `*.ldb`, `*.sst`, numeric WAL `*.log`) so LevelDB journals such as `000003.log` are protected even when `--root` is nested directly inside `<32-char-id>` or a standalone LevelDB directory with no `User Data` ancestry.
   - Enforced across all three stages (`preview`, `plan`, AND `execution` — including stale pre-fix plans persisted in `agent_plans.json` and Windows desktop `cleaner::apply`) while preserving genuine disposable caches (`Cache`/`Cache_Data`, pure `Code Cache`, pure `GPUCache`, and ordinary non-DB `.log` files outside protected stores).
3. **Monitor Teardown State Machine & Multi-Process Concurrency Fixes (`src/monitor_core.rs`, `src/data_root.rs`, `src/agent_core.rs`, `src/scan_core.rs`, `src/settings_core.rs`)**:
   - Fixed the exact `monitor_status` / `stop_monitor_worker` teardown race where persisting `actual_state: "stopped"` while `monitor_worker.lock` / worker PID was still alive caused `monitor_status` to return `(running: false, actual_state: "starting")` and `stop_monitor_worker` to exit early with `"starting"`. `monitor_status` now reports `(running: true, actual_state: "stopping")` during teardown, `run_monitor_worker` drops `_lock` atomically after writing `"stopped"` with `pid: None`, and `stop_monitor_worker` waits until `!running && actual_state == "stopped" && pid.is_none()`.
   - Serialized `AgentPolicy` read-check-touch-save in `execute_command` under `agent_policy` file lock; added token-verified ownership checks on `DataFileLock::drop` so displaced holders never unlink active locks; added transient sharing-violation / Windows NTFS `STATUS_DELETE_PENDING` retry backoff in `read_bounded`, `write_bytes_atomic_in`, `acquire_file_lock`, and `append_jsonl_in`; serialized `Reports/folder.json`, `settings_io`, `monitor_desired`, `monitor_alerts`, and `monitor_lifecycle` writes.

### Verification (Linux x86_64 + Windows x64 Cross-Check)
- `cargo fmt --check`: **PASS** (exit 0).
- `cargo check --target x86_64-pc-windows-gnu --all-targets --offline --locked`: **PASS** (0 errors, 0 warnings).
- `cargo test --offline --locked --no-fail-fast`: **79/79 PASS** across 2 consecutive runs (40 unit + 1 capability coverage + 18 CLI/MCP integration + 8 v3.3.1 regressions + 4 v3.3.2 regressions + 8 v3.3.3 regressions).
- Overlapping concurrent stress run (2 simultaneous `integration_cli_mcp` + `v333_regressions` test processes): **PASS 0 failures** (`18/18` + `8/8` in both concurrent runs).
- Release `rustyscanctl self-test --isolated --all --json` with NO `RUSTYSCAN_TEST_MODE`/`RUSTYSCAN_DATA_DIR` and redirected sentinel 3-profile Brave `LOCALAPPDATA`: **PASS 14/14** in `1595.35 ms` (`personal_browsers_read: false`, `live_state_modified: false`, `personal_browser_root_probes: 0`, `host_cleanup_catalog_probes: 0`, `isolated_guards_triggered: 3`).

## [3.3.2] — 2026-12-16

### Independent Windows CLI Bug Fixes (Shared Across CLI, MCP, and Desktop Dashboard)
1. **Canonical Alert Occurrence Identity & Deduplication Before Dismissal Filtering (`src/scan_core.rs`, `src/agent_core.rs`, `src/report.rs`, `src/ui/mod.rs`)**:
   - Persists one canonical `alrt-*` occurrence ID per finding across `Reports/{mode}.json` (`structured_findings`), `alert_history.json`, `alerts.list`, `alerts.dismiss`, `alerts.restore`, and the desktop dashboard (`src/ui/mod.rs`).
   - Replaced separate CLI/dashboard alert assembly with one shared `scan_core::list_unified_alerts` engine that deduplicates occurrences **before** dismissal filtering so dismissing a `latest` alert (e.g., `lecture.pdf.exe` `Filename` review) never leaks its `alert_history.json` entry under a second `alrt-*` ID (`1 -> 0 -> 1` visible; `include_dismissed: true` returns exactly 1 dismissed row).
   - Automatically reconciles legacy v3.3.1 64-hex row-hash dismissal keys in `dismissed.json` into canonical occurrence IDs while keeping history intact, preserving clean-scan transitions to `historical`, and opening fresh canonical IDs for genuine separate recurrences.
   - Unified open/dismissed badge counts across CLI, MCP, and desktop dashboard (`dashboard_alert_badge_counts`), and fixed `latest` report `verdict_kind` classification (`filename_review` vs `heuristic_review` vs `signature_match` vs `task_review`).
2. **Scoped False-Positive Suppression for Filename & Heuristic Reviews (`src/scan_core.rs`, `src/agent_core.rs`, `src/scan.rs`, `src/monitor_core.rs`, `src/bin/rustyscanctl.rs`)**:
   - Backfills verified file content SHA-256 onto `Filename` review findings once the file is hashed in `scan_single_file_with_token` and desktop `src/scan.rs` (leaving unreadable/locked files with `sha256: None`).
   - Extends `ScopedFalsePositive` with explicit `finding_scope` (`filename_review` | `heuristic_review` | `signature_match`) so review suppressions stay strictly separate from confirmed `signature_match` threats (no blanket exclusions), with full undo support (`--fp-id` or `--sha256` + `--path` + optional `--scope`).
   - Explicitly returns `ERR_UNSUPPORTED` (never false success) whenever a verified SHA-256 digest or supported file finding scope is unavailable (empty/missing digest, directory target, unsupported scope like `task_review`, or digest-less `alert_id`).
   - Binds active `false_positives.json` rules into `RuleSnapshot` (`compute_rule_digest_with_fps`) so adding or undoing a scoped false positive invalidates `CleanCacheV2` automatically with clean cache ON or OFF.
   - Preserves the imported benign SHA-256 `1 -> 0 -> 1` flow and all v3.3.1 cleaner, browser inventory, monitor/scan pipe, cancellation, and settings safeguards.

### Verification (Linux x86_64 + Windows x64 Cross-Check)
- `cargo fmt --check`: **PASS** (exit 0).
- `cargo check --target x86_64-pc-windows-gnu --all-targets --offline --locked`: **PASS** (0 errors, 0 warnings).
- `cargo test --offline --locked --no-fail-fast`: **71/71 PASS** across 2 consecutive runs (40 unit + 1 exhaustive 67-capability coverage + 18 CLI/MCP integration + 8 v3.3.1 regressions + 4 v3.3.2 regressions).
- Release `rustyscanctl self-test --isolated --all --json`: **PASS 14/14** (`windows_created: 0`, `screenshots_taken: 0`).
- Independent headless release CLI E2E check verified `lecture.pdf.exe` dismiss/restore (`1 -> 0 -> 1`, `include_dismissed == 1`), Filename scoped FP (`1 -> 0 -> 1`), and missing-digest `ERR_UNSUPPORTED`.

## [3.3.1] — 2026-12-15

### P0 Fixes (Windows x64 Independent Feedback)
1. **Unified Safe Cleanup Engine & Policy (`src/cleanup_core.rs`, `src/cleaner.rs`)**:
   - Eliminated policy drift between desktop (`cleaner.rs`) and headless CLI/MCP (`cleanup_core.rs`) by delegating both to one shared candidate engine and safety policy.
   - Never auto-selects backups (`*.bak`), crash dumps (`*.dmp`, `Crashpad`), active/locked/ambiguous temp files, logs, user content, unknown paths, offline stores, or mixed-content folders (such as a `GPUCache` containing user notes).
   - Enforces categories, saved exclusions, and ancestor-of-exclusion protection across discovery, preview, planning, and revalidation at apply time; defaults to reversible staging/Recycle Bin.
   - Replaces silent empty `CleanupFixtures` fallback on no-root/missing-root `cleanup.preview` with explicit `scope_state` (`ok`, `absent`, `unreadable`, `busy`, `partial`, `unsupported`, `isolated_test_mode`) and `status_reason`.
   - Adds `cleanup.catalog` exposing all 289 catalog entries (`22` safe-eligible, `28` opt-in, `105` sensitive-excluded, `134` unsupported with `paths: []`) and all 12 `brave.*` entries.
2. **Windows Scheduled-Task XML Classifier v2 (`src/task_core.rs`, `src/windows.rs`)**:
   - Stops running command heuristics on raw task XML containing `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"` or registration metadata.
   - Continues hashing full XML for change tracking while parsing `<Actions>` (`<Exec>`, `<ComHandler>`, etc.) separately, distinguishing `Running` / `Enabled` / `Disabled` / `Unavailable` and observed capability vs signature match.
   - Tags legacy v1 task findings in `alerts.list` (`legacy_v1_superseded_candidate: true`) without erasing historical reports.
3. **Zero Windows Piped CLI Stalls (`src/data_root.rs`, `src/agent_core.rs`, `src/monitor_core.rs`)**:
   - Implemented `spawn_detached_no_inherit` using `CreateProcessW` with `bInheritHandles = FALSE` and `CREATE_NO_WINDOW` (plus explicit stdout/stderr flushes in `rustyscanctl`) so detached workers spawned by `scan start --async`, `monitor start`, and `monitor restart` never keep caller stdout/stderr pipes open.
4. **Explained Non-Elevated Self-Test Memory Coverage (`src/agent_core.rs`)**:
   - Added `evaluate_memory_self_test` accepting explained non-elevated Windows `partial` coverage (`last_error == None`, `groups > 0`, `accessible > 0`, `inaccessible > 0`, valid RAM arithmetic) with a structured warning, while still failing empty, stale, error, unexplained-partial, or inconsistent-RAM states.

### P1 Fixes
5. **Unified Brave/Chromium Browser Profile, Extension & Cache-Class Parser (`src/browser_core.rs`, `src/browser.rs`, `src/native_collectors.rs`)**:
   - Returns separate `profiles` and `extensions` arrays; preserves profiles without `Extensions/`; resolves display names (`Local State` -> `Preferences` -> directory ID); resolves `_locales/<lang>/messages.json` for `__MSG_*__`; reads active extension versions and `enabled`/`disabled`/`unknown` state from `Preferences` (listing all disk versions as `unknown` when authoritative state is absent); separates required, optional, host, optional-host, and granted permissions; computes read-only cache classes separating `total_inventory_bytes`, `total_reclaimable_bytes`, and `total_protected_bytes` (protecting Service Worker, IndexedDB, Local Storage, Session Storage, Crashpad); supports `--root` override.
6. **All 52 Settings Wired to Real Runtime Consumers (`src/settings_core.rs`, `src/scan_core.rs`, `src/ui/mod.rs`, `src/layout_audit.rs`)**:
   - Wired `max_depth`, `archives_enabled`, `heuristics_enabled`, `max_file_mb`, `max_archive_entries`, `max_archive_expanded_mb`, `clean_cache_enabled`, `clean_cache_max_entries`, `auto_retire_obsolete_cache`, `worker_threads`, `exclusions`, `reports_privacy.*`, `appearance.*`, and `navigation.*` to real runtime code paths.
   - Fixed CLI `scan start` so omitted `--archives`/`--heuristics` flags pass `null` and honor saved `AppSettings`.
   - Bound all verdict-affecting settings into the `RuleSnapshot` content digest.
   - Enriched `settings.apply` with `stored`, `pending_restart`, and `runtime_effects`; generated `SETTINGS_MATRIX.md` from live schema with zero null/blank cells.
7. **Persistent Alert History, Verdict Kinds & Scoped False Positives (`src/scan_core.rs`, `src/agent_core.rs`)**:
   - Added bounded `alert_history.json` so unrelated empty scans never wipe prior alerts (`latest_alerts` vs `historical_alerts`).
   - Tagged findings with `verdict_kind` (`signature_match` vs `heuristic_review` vs `filename_review`) and `why_flagged`.
   - Added `alerts.mark_false_positive`, `alerts.undo_false_positive`, and `alerts.list_false_positives` scoped strictly to `(sha256 + full path)`, rejecting bare filenames.
8. **Shared-Component Offscreen Egui Layout Audit (`src/layout_audit.rs`, `src/ui/mod.rs`)**:
   - Shared production helpers (`apply_app_appearance_to_egui`, `density_row_height`, `table_page_limit`, `table_visible_columns`, `sidebar_layout_budget`) power both desktop UI and the 816-case offscreen audit checking real settings effects, 200-row scroll reachability, human-approval dialog containment, focus order, accessible labels, and explicit `tested_invariants` / `headless_limitations`.

### Verification (Linux x86_64 + Windows x64 Cross-Check)
- `cargo fmt --check`: **PASS** (exit 0).
- `cargo check --target x86_64-pc-windows-gnu --all-targets --offline --locked`: **PASS** (0 errors, 0 warnings).
- `cargo test --offline --locked --no-fail-fast`: **67/67 PASS** (40 unit + 1 exhaustive 67-capability coverage + 18 CLI/MCP integration + 8 v3.3.1 P0/P1 regression tests).
- Release `./target/release/rustyscanctl self-test --isolated --all --json`: **PASS 13/13** (`windows_created: 0`, `screenshots_taken: 0`, `816/816` layout cases, `0` violations).

## [3.3.0] — 2026-12-15

### Headless-First Native Control (Breaking Architectural Upgrade)
- **Zero-Window Programmatic Control**: Every supported RustyScan feature (63 CLI/MCP capabilities, 6 MCP resources) runs natively via `rustyscanctl` with the desktop GUI closed — zero visible windows, zero screenshots, zero UI automation.
- **One-Command Isolated Self-Test & Diagnostics**: Added `rustyscanctl doctor --json` and `rustyscanctl self-test --isolated --all --json` reporting per-check latency, RSS memory footprint, `windows_created: 0`, and `screenshots_taken: 0`.

### Fixes for Windows v3.2 Feedback Failures
1. **Live Headless Native Collectors (`src/native_collectors.rs`)**: Replaced empty Windows stubs with real shared Win32/Linux collectors for Memory Manager, Startup, Network, Browsers, and Safe-Close.
2. **Real Cooperative Cross-Client Cancellation & Cross-Process Locking**: Added `CancelToken` polling atomic + `cancel_<job_id>.flag`, `scan start --async`, `jobs wait`, terminal-safe job states, responsive single-connection MCP stdio cancellation, and cross-process `DataFileLock`.
3. **Full Typed Settings Control (52 Keys)**: Exposed all 52 typed settings with atomic validation, `expected_rev`, receipts, rollback, and human-only `agent_policy` enforcement.
4. **Real Headless Monitor Worker & Safe Canaries**: Implemented detached `rustyscanctl worker --monitor` and unified `canary_core::disarm_in`.
5. **Canonical Routes, Truthful Desktop State & Real Action Execution**: Added shared `src/routes.rs`, `DesktopHeartbeat`, real `startup.toggle` and `memory.close_apps`, and TTY-guarded `plans approve-interactive`.
6. **Screenshot Deadlock Fix, Responsive UI Fixes & Offscreen Egui Layout QA**: Resolved screenshot deadlock, fixed 960x640 @ 1.5x layout, added offscreen egui layout auditor.
7. **Multi-Binary Installer & Formatting**: Atomic staging/verification/rollback/uninstall of both `RustyScan.exe` and `rustyscanctl.exe`.

## [3.2.0] — Prior Release
- Rule-snapshot content-digest `CleanCacheV2` (fixed equal-sized signature swap cache bug), transactional installer core, initial 48-tool local CLI/MCP automation interface, Memory Manager integration.

## [3.1.0] — Prior Release
- Added dedicated Windows Memory Manager dashboard, physical RAM accounting, process-tree grouping, policy engine, low-memory alert hysteresis, and safe-close workflow.

## [3.0.0] — Prior Release
- Redesigned `eframe 0.31.1` desktop UI, typography, dark/light themes, modular architecture.
