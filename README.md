# RustyScan v3.3.5

**RustyScan** is a local-first Windows 10/11 x64 security scanner, real-time file monitor, encrypted quarantine vault, Memory Manager, safe cleanup planner, and headless-first automation suite written in Rust (`eframe 0.31.1` / `egui`).

- **Zero Telemetry, 100% Offline & Local**: No cloud accounts, no remote HTTP servers, no admin requirement for normal operation, and no external Python/PowerShell sampling dependencies.
- **Headless-First Native Control**: Codex, OpenCode, Claude Code, and plain terminals can discover, operate, configure, diagnose, and regression-test every supported feature via `rustyscanctl` (CLI & MCP stdio) with the **desktop app closed** — creating **zero visible windows** and requiring **zero screenshots or UI automation**.
- **Human-in-the-Loop Safety**: Local agent access is disabled by default. Consequential mutations require expiring, state-bound Action Plans approved explicitly by the user in RustyScan Desktop or via interactive human TTY (`rustyscanctl plans approve-interactive <plan_id>`).

## What's New in v3.3.5 (Stabilization Release)

Built directly on the complete v3.3.4 tree with **no unrelated new features**, hardening 11 verified reliability, data-safety, privacy, and performance issues across desktop, watch worker, CLI, MCP, persisted state, and restart:

1. **Verified Local Browser Tab Companion Protocol & Strict Identity Binding (`src/memory_core/browser_procs.rs`, `src/native_collectors.rs`, `src/agent_core.rs`, `src/ui/memory_view.rs`)**: Requires a live opt-in local companion consumer (`consumer_connected && actions_supported`), receipt acknowledgment, and **independent post-action snapshot verification** before reporting `executed: true`; binds `TabActionIdentity` (`bridge_epoch`, `browser_family`, `browser_instance_id`, `tab_id`, `os_pid`, `pid_create_time_100ns`), rejects empty epochs, future-dated timestamps (>5 s skew), duplicate `tab_id`, browser restarts, and PID reuse; reports exact `verified_tab_count` separately from `total_tab_count`.
2. **Transient Title Privacy (`src/memory_core/model.rs`, `src/native_collectors.rs`, `src/memory/mod.rs`, `src/agent_core.rs`)**: Keeps window and browser tab titles strictly in transient desktop UI RAM — stripped from persisted snapshots, cached/legacy reads, exports, plan params, and default CLI/MCP outputs.
3. **Crash-Safe Settings Transactions & Memory Decision Preservation (`src/settings_core.rs`, `src/memory/mod.rs`)**: Preserves `dismissed_keys`, `ignored_process_names`, `tab_attribution_consent`, and `hidden_poll_ms` across unrelated setting changes, upgrades, and rollbacks; wraps all 7 settings/mirror files in a `settings_tx.json` journal with rollback and deterministic startup crash recovery.
4. **Stricter Cache Purity (`src/cleanup_core.rs`)**: Removes broad `.bin` and `.cache` suffixes from positive cache recognition so user `.bin`/`.cache` files in browser cache folders are always blocked/unselected while genuine Chromium/Dawn/DX caches remain cleanable.
5. **Lightweight Cached Browser Metadata & Exact Millisecond Scheduling (`src/browser_core.rs`, `src/memory_core/scheduler.rs`, `src/memory_core/spikes.rs`)**: Eliminates recursive browser cache walks during memory sampling via 60 s TTL + `Local State` mtime caching (0.625 ms cold / 28.4 µs warm on 42 profiles & 3,360 cache files); preserves exact millisecond poll intervals (`500 ms` / `1500 ms`) with event-driven `AdaptiveSamplerScheduler`; adds locked read-merge-write spike history (`persist_merged`) with collision-free IDs and per-metric bound `MetricPeakRecord` snapshots (`cpu_peak`, `memory_peak`, `io_peak`, `gpu_peak`).
6. **Windows CI Workflow (`.github/workflows/windows-ci.yml`)**: Included for `windows-latest` locked release builds, `cargo fmt --check`, full test suites, headless CLI/MCP checks, and SHA-256 checksums (**unrun / unverified** until executed on a Windows runner).

## Preserved from v3.3.4 (Data-Safety Hardening & Task Manager-Style Processes Page)

1. **Positive Cache-Specific Purity Recognition (`src/cleanup_core.rs`, `src/cleaner.rs`)**:
   - Replaces the finite extension blacklist in `inspect_directory_purity()` with positive cache-family recognizers (`ChromiumDiskCache`, `ChromiumCodeCache`, `ShaderCache`, `GenericTempCache`) so unknown/mixed files (`.ods`, `.json`, `.avif`, `.eml`, `.ps1`, `.parquet`, `.tex`, extensionless `notes`) inside Brave/Chromium caches (`GPUCache`, `Cache/Cache_Data`, `Code Cache/js`, `DawnGraphiteCache`, `DawnWebGPUCache`) are always marked `mixed_content: true`, `blocked: true`, `preselected: false` and never swept by parent or stale plans (rechecked live on apply).
2. **Order-Independent Uncapped LevelDB Marker Detection (`src/cleanup_core.rs`)**:
   - Removes the 128-entry scan cap in `has_leveldb_markers()` with per-directory caching and conservative handling of incomplete reads so large LevelDB folders (e.g., 180+ preceding files before `CURRENT`, `LOCK`, `MANIFEST-*`, `000003.log`, `backup.tmp`) stay fully protected across preview, planning, nested roots, and execution.
3. **Task Manager-Style Processes Page in Memory Manager (`src/ui/memory_view.rs`, `src/memory_core/`, `src/native_collectors.rs`)**:
   - Dense, sortable, searchable, keyboard-accessible (`Up`/`Down`/`Left`/`Right`/`Esc`), expandable process tree in light and dark themes showing PID/parent, verified Authenticode publisher (when available), private working set, commit, normalized CPU %, process I/O, optional PDH GPU utilization/memory, running time, sustained usage, app group totals, and clickable past-spike contributors (including exited short-lived builds and RustyScan's own workers) backed by a bounded local ring buffer with measured sampler overhead, event-driven pause/adaptive sleep, zero raw command lines/URLs retained, and zero fabricated temperature or fan RPM.
4. **Evidence-Based Browser Roles, Profiles & Consent-Based Tab Attribution (`src/memory_core/browser_procs.rs`)**:
   - Distinguishes `MainBrowser`, `Gpu`, `Utility`, `Renderer`, `Extension`, `Crashpad`, `PluginOrPpapi`, and explicit `SharedOrUnknown` without letting one launch flag stamp shared or multi-profile children; separates installed vs running browsers; supports optional opt-in local tab bridge with honest detection of stable Brave's missing `chrome.processes` API, zero remote debugging, zero URL/secret collection, and `Shift+Esc` fallback guidance.
5. **Multi-Factor Recommendations & Separate Human-Gated Force-End (`src/memory_core/recommendations.rs`, `src/agent_core.rs`, `src/bin/rustyscanctl.rs`)**:
   - Transparent `Keep` / `Review` / `Consider closing` verdicts (never automatic killing, never high-RAM-only); preserves graceful `WM_CLOSE` (`memory.plan_close`) and adds separate explicit-confirmation `memory.plan_force_end` with live PID + start-time + session + owner recheck, full safety refusal matrix, zero privilege escalation, and zero agent bypass (`72` total CLI/MCP capabilities, `7` MCP resources).

## Preserved from v3.3.3 (Isolation Enforcement, LevelDB Protection & Concurrency Release)

1. **Internal Isolation Enforcement & Evidence-Derived Privacy Reporting (`src/agent_core.rs`, `src/native_collectors.rs`, `src/cleanup_core.rs`, `src/monitor_core.rs`, `src/data_root.rs`)**:
   - `rustyscanctl self-test --isolated --all --json` and direct library `run_isolated_self_test()` now enforce isolation internally via explicit `CommandContext.isolated` and child-worker env propagation (no global `std::env::set_var` races), proving zero probes against host browser profiles (`LOCALAPPDATA`) and host cleanup catalogs even when `RUSTYSCAN_TEST_MODE` is unset.
   - Top-level `personal_browsers_read`, `live_state_modified`, and `isolation_evidence` are derived strictly from real per-context collector probe counters — never hardcoded.
2. **LevelDB, Extension Settings, Sync, IndexedDB & SQLite Sidecar Protection (`src/cleanup_core.rs`, `src/cleaner.rs`, `src/agent_core.rs`)**:
   - Protects `Local Extension Settings`, `Sync Extension Settings`, `Managed Extension Settings`, `IndexedDB`, `Local Storage`, `Session Storage`, `Service Worker`, `LevelDB` directories/WAL journals (`000003.log`, `CURRENT`, `LOCK`, `MANIFEST-*`, `*.ldb`, `*.sst`), and SQLite databases & sidecars (`-wal`, `-shm`, `-journal`) **before** generic `.log`/`.tmp` classification — including nested `--root` paths and stale pre-fix plans across `preview`, `plan`, and `execution` while keeping genuine disposable caches (`Cache`/`Cache_Data`, pure `Code Cache`, pure `GPUCache`) cleanable.
3. **Monitor Shutdown State Machine & Multi-Process Concurrency Fixes (`src/monitor_core.rs`, `src/data_root.rs`, `src/agent_core.rs`, `src/scan_core.rs`, `src/settings_core.rs`)**:
   - Eliminated the monitor stop teardown race that could return `actual_state: "starting"` instead of `"stopped"`, and hardened shared-file locking (`agent_policy`, token-verified `DataFileLock`, Windows NTFS transient sharing/delete-pending retries, `monitor_lifecycle`, `scan_reports`, `settings_io`) for overlapping concurrent scans and monitor lifecycles.

## Preserved from v3.3.2 (Alert Identity & Scoped False-Positive Release)

1. **Canonical Alert Identity & Deduplication Before Dismissal Filtering (`src/scan_core.rs`, `src/agent_core.rs`, `src/report.rs`, `src/ui/mod.rs`)**:
   - Every finding occurrence now carries one canonical `alrt-*` ID persisted across `Reports/{mode}.json`, `alert_history.json`, CLI, MCP, and the desktop dashboard.
   - Shared `scan_core::list_unified_alerts` deduplicates occurrences **before** dismissal filtering so dismissing a `latest` alert (such as `lecture.pdf.exe`) never leaks its `alert_history.json` copy under a second ID (`1 -> 0 -> 1`, `include_dismissed` shows exactly 1 dismissed row), reconciles legacy saved dismissal IDs, preserves clean-scan history transitions and genuine separate recurrences, and keeps CLI/MCP/dashboard badge counts identical.
2. **Scoped False-Positive Suppression for Filename & Heuristic Reviews (`src/scan_core.rs`, `src/scan.rs`, `src/monitor_core.rs`, `src/agent_core.rs`, `src/bin/rustyscanctl.rs`)**:
   - Verified file content SHA-256 is backfilled onto readable `Filename` findings; `ScopedFalsePositive` requires exact `(path, sha256, finding_scope)` with undo and no blanket exclusions, keeping `filename_review`/`heuristic_review` strictly separate from confirmed `signature_match` threats.
   - Active `false_positives.json` rules are bound into `RuleSnapshot`'s `rule_digest` so clean-file cache ON and OFF behave identically; missing/unreadable digests and unsupported scopes explicitly return `ERR_UNSUPPORTED` rather than false success.

## Preserved from v3.3.1

### P0 Fixes
1. **Unified Safe Cleanup Engine & Policy (`src/cleanup_core.rs` + `src/cleaner.rs`)**: Desktop GUI, CLI, and MCP now share one candidate engine and safety policy. Backups (`*.bak`), crash dumps (`*.dmp`, `Crashpad`), active/locked/ambiguous temp files, logs, user content, unknown paths, offline stores, and mixed-content folders (such as a `GPUCache` containing user notes) are **never** auto-selected. Categories, exclusions, and ancestor guards are enforced across discovery, preview, planning, and revalidated at execution with reversible staging by default. Missing/no-root previews return explicit `scope_state` values (never silent empty `CleanupFixtures`). Added `cleanup.catalog` exposing the full 289-entry support matrix (`22` safe-eligible, `28` opt-in, `105` sensitive-excluded, `134` no-path unsupported) and all `12` Brave entries.
2. **Windows Scheduled-Task XML Classifier v2 (`src/task_core.rs` + `src/windows.rs`)**: Stops matching `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"` or registration metadata as suspicious commands. Full XML is still hashed for change tracking, while `<Actions>` are parsed structurally, distinguishing `Running` / `Enabled` / `Disabled` / `Unavailable` and observed capability vs signature match. Legacy v1 task findings are tagged without erasing history.
3. **Zero Piped CLI Hangs on Windows (`src/data_root.rs`, `src/agent_core.rs`, `src/monitor_core.rs`)**: Detached workers for `scan start --async`, `monitor start`, and `monitor restart` spawn on Windows via `CreateProcessW` with `bInheritHandles = FALSE` and `CREATE_NO_WINDOW`, preventing child workers from holding caller stdout/stderr pipes open.
4. **Truthful Non-Elevated Self-Test Memory Verdict (`src/agent_core.rs`)**: `run_isolated_self_test` accepts explained non-elevated Windows `partial` memory coverage (`last_error == None`, `groups > 0`, `accessible > 0`, `inaccessible > 0`, valid RAM arithmetic) with a structured warning while still failing empty, stale, error, unexplained-partial, or inconsistent-RAM results.

### P1 Fixes
5. **Unified Brave/Chromium Browser Inventory (`src/browser_core.rs` + `src/browser.rs` + `src/native_collectors.rs`)**: Returns separate `profiles` and `extensions` arrays, preserves profiles without `Extensions/`, resolves display names (`Local State` -> `Preferences` -> directory ID), resolves `_locales/<lang>/messages.json` for `__MSG_*__`, determines active extension versions and `enabled`/`disabled`/`unknown` states from `Preferences`, separates required/optional/host/optional-host/granted permissions, reports shared + per-profile cache classes separating `total_inventory_bytes`, `total_reclaimable_bytes`, and `total_protected_bytes` (protecting Service Worker, IndexedDB, Local Storage, Session Storage, Crashpad), and supports isolated `--root` inspection.
6. **All 52 Settings Wired to Real Runtime Consumers (`src/settings_core.rs`, `src/scan_core.rs`, `src/ui/mod.rs`, `src/layout_audit.rs`)**: Omitted CLI flags (`--archives`, `--heuristics`) no longer override saved settings; verdict-affecting settings are bound into the `RuleSnapshot` digest; `settings.apply` reports `stored`/`requested`/`persisted`/`effective`/`pending_restart`/`runtime_effects`; `SETTINGS_MATRIX.md` is generated directly from live schema with zero blank/null columns.
7. **Persistent Alert History, Verdict Kinds & Scoped False Positives (`src/scan_core.rs`, `src/agent_core.rs`)**: Bounded `alert_history.json` ensures unrelated empty scans never wipe prior findings; `alerts.list` separates `latest_alerts` and `historical_alerts`; findings carry `verdict_kind` and `why_flagged`; `alerts.mark_false_positive` / `alerts.undo_false_positive` require exact `(sha256 + full path)` and reject bare filenames.
8. **Shared-Component Offscreen Egui Layout Audit (`src/layout_audit.rs` + `src/ui/mod.rs`)**: 816-case matrix testing real `AppSettings` effects (`density`, `table_page_size`, `show_advanced_columns`, `ui_scale_pct`, dark/light themes, 200-row table scroll reachability, human-approval dialog, focus order, accessible labels) with explicit `tested_invariants` and `headless_limitations`.

## Quick Start (Build & Test)

```powershell
# Verify formatting & build both binaries offline using Cargo.lock
cargo fmt --check
cargo build --release --locked --bins

# Run full unit + capability coverage + integration + v3.3.1 regression test suite (97 tests on Linux; 108+ on Windows x64)
cargo test --locked

# Run one-command isolated headless acceptance test (0 windows, 0 screenshots)
.\target\release\rustyscanctl.exe self-test --isolated --all --json
```

## Documentation Index

| Document | Contents |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Headless-first shared core architecture, module map, concurrency & security model |
| [`CAPABILITY_MATRIX.md`](CAPABILITY_MATRIX.md) | All 72 CLI/MCP capabilities, scopes, and 7 MCP resources (live-generated) |
| [`SETTINGS_MATRIX.md`](SETTINGS_MATRIX.md) | All 52 typed settings with runtime consumers and effective timing (live-generated, zero blanks) |
| [`CLEANUP_CATALOG_MATRIX.md`](CLEANUP_CATALOG_MATRIX.md) | Full 289-entry cleanup catalog support matrix and 12 Brave entries (live-generated) |
| [`MCP_AND_CLI_SETUP.md`](MCP_AND_CLI_SETUP.md) | Setup for Codex, OpenCode, Claude Code, CLI commands, and TTY approval |
| [`REFERENCE_MATRIX.md`](REFERENCE_MATRIX.md) | Baseline + all 11 external project references (12 total, commits, licenses, adopted ideas) |
| [`AUDIT_AND_KNOWN_ISSUES.md`](AUDIT_AND_KNOWN_ISSUES.md) | Honest Linux vs Windows cross-compile verification matrix, benchmarks, and remaining Windows checks |
| [`WINDOWS_VALIDATION_CHECKLIST.md`](WINDOWS_VALIDATION_CHECKLIST.md) | Bounded Windows 10/11 x64 runtime validation script and checklist |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history from v3.0.0 through v3.3.5 |
| [`MIGRATION.md`](MIGRATION.md) | Zero-breaking upgrade guide from v3.0–v3.3.0 to v3.3.5 |
| [`EXAMPLE_SELF_TEST_REPORT.json`](EXAMPLE_SELF_TEST_REPORT.json) | Captured release `rustyscanctl self-test --isolated --all --json` report (Linux x86_64) |
| [`COPYING`](COPYING) | GPL-3.0 license notice for bundled BleachBit cleaner definitions |
