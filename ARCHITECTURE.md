# RustyScan v3.3.5 — Architecture

## Design Principle: Headless-First Shared Native Core

RustyScan v3.3.5 ships two coordinated native Rust binaries built from the same library crate (`RustyScan`):

1. **`RustyScan.exe`** — Native Windows desktop application (`eframe 0.31.1` / `egui`), system tray, installer, and GUI views (Overview, Scanner, Real-Time Monitor, Canaries, Quarantine Vault, Memory Manager, Cleanup, Startup, Network, Browsers, Reports, Settings).
2. **`rustyscanctl.exe`** — Headless-first local CLI, MCP stdio server (`mcp --stdio`), detached worker host (`worker --monitor`, `worker --scan-job <id>`), diagnostic tool (`doctor`), interactive TTY approver (`plans approve-interactive <id>`), and isolated acceptance runner (`self-test --isolated --all --json`).

Every supported feature runs natively in shared Rust core modules (`src/*_core.rs` and `src/native_collectors.rs`) with **zero GUI dependency**, **zero visible windows**, and **zero screenshots or UI automation**. Desktop and headless surfaces share one cleanup engine, one browser parser, one scheduled-task XML classifier, one scan/cache engine, one typed settings store, and shared egui appearance/layout helpers.

## Module Layout

| Module | Role |
|---|---|
| `src/version.rs` | Single source of truth (`APP_VERSION = "3.3.3"`, CLI schema `1.1`, MCP `2024-11-05`, scan engine version). |
| `src/data_root.rs` | Cross-platform data root (`RUSTYSCAN_DATA_DIR`, fail-closed `RUSTYSCAN_TEST_MODE=1`), atomic temp+rename persistence, cross-process `DataFileLock`, path redaction, and `spawn_detached_no_inherit` (`CreateProcessW` with `bInheritHandles = FALSE` on Windows). |
| `src/cleanup_core.rs` & `src/cleaner.rs` | Single unified cleanup engine and safety policy shared by GUI, CLI, and MCP: pure-cache inspection (mixed-content guard), verified app-owner checks, category filtering, saved exclusions + ancestor guard, execution revalidation, reversible staging/Recycle Bin, explicit `scope_state`, and 289-entry catalog support matrix (`cleanup.catalog`). |
| `src/task_core.rs` & `src/windows.rs` | Scheduled-task XML classifier v2: hashes full XML for change tracking while parsing `<Actions>` structurally (isolating `xmlns` and metadata), distinguishing `Running`/`Enabled`/`Disabled`/`Unavailable` and observed capability vs signature match, and tagging legacy v1 task findings. |
| `src/browser_core.rs` & `src/browser.rs` | Unified Brave/Chromium/Firefox profile, extension, and read-only cache-class parser shared by GUI and headless: separate `profiles` & `extensions`, `_locales` resolution, `Preferences` active version & enabled/disabled/unknown state, separated permissions, and `inventory_bytes` vs `reclaimable_bytes` vs `protected_bytes`. |
| `src/native_collectors.rs` | Shared Win32/Linux live OS collectors (memory physical/process/tree/history with multi-sample capture and `CollectorMeta`, startup inventory & toggle, TCP network snapshot, browser inventory with `--root` override, safe-close executor). |
| `src/memory_core/` | Physical RAM accounting, process-tree builder (PID-reuse & cycle safe), policy engine, low-memory alert hysteresis/cooldown, safe-close eligibility, redacted CSV/JSON export. |
| `src/scan_core.rs` | SHA-256/SHA-1/MD5 + archive/heuristic scanner wired to all scan/cache `AppSettings` (`max_depth`, `max_file_mb`, `max_archive_entries`, `max_archive_expanded_mb`, `worker_threads`, `clean_cache_enabled`, `clean_cache_max_entries`, `auto_retire_obsolete_cache`, `exclusions`), content-hashed `RuleSnapshot`, `CleanCacheV2`, cooperative `CancelToken`, bounded `alert_history.json`, verdict kinds (`signature_match` / `heuristic_review` / `filename_review`), and scoped `(sha256 + full path)` false positives. |
| `src/settings_core.rs` | Full typed `52`-key `AppSettings` with `runtime_consumer` and `effective_timing` metadata on every key, atomic validation, `expected_rev` concurrency control, `{"old","stored","requested","persisted","effective","pending_restart","runtime_effects"}` receipts, rollback history, export/import preview, and human-only `agent_policy` boundary. |
| `src/monitor_core.rs` | Native per-user detached real-time monitor worker (`rustyscanctl worker --monitor`) spawned with `bInheritHandles = FALSE`, PID lockfile + duplicate prevention, `notify` watcher + bounded sweep, `desired_state` vs `actual_state`, heartbeat, alert persistence. |
| `src/canary_core.rs` | Shared Honeypot Canary arm/verify/disarm engine; validates managed decoy markers/paths and never calls `fs::remove_dir_all`. |
| `src/vault_core.rs` | Encrypted ChaCha20-Poly1305 Quarantine Vault with collision-safe restore (`refuse` / `rename`). |
| `src/routes.rs` | Canonical UI routes, legacy aliases (`honeypot` -> `canaries`, `quarantine` -> `vault`), and subtabs. |
| `src/layout_audit.rs` | Shared production egui appearance/table helpers (`apply_app_appearance_to_egui`, `density_row_height`, `table_page_limit`, `table_visible_columns`, `sidebar_layout_budget`) and 816-case offscreen headless layout & settings-effect auditor with explicit `tested_invariants` and `headless_limitations`. |
| `src/install_core.rs` & `src/install.rs` | Transactional multi-binary bundle staging, version verification, atomic swap, rollback, and uninstall for **both** `RustyScan.exe` and `rustyscanctl.exe`. |
| `src/agent_core.rs` | Typed command engine (67 capabilities, 6 MCP resources), opt-in `AgentPolicy` (disabled by default), expiring state-bound `ActionPlan` workflow, cross-process job state machine, `doctor`, `evaluate_memory_self_test`, and 13-check `run_isolated_self_test`. |
| `src/ui/` | Native `eframe 0.31.1` desktop UI consuming shared `layout_audit` helpers, `AppSettings` density/scale/pagination/columns, responsive scrollable sidebar, LTR memory time-window controls, non-clipping legend chips, and `DesktopHeartbeat`. |

## Concurrency & Security Guarantees

- **Zero Inherited-Pipe Hangs**: Detached workers (`scan start --async`, `monitor start`, `monitor restart`) use `CreateProcessW(..., bInheritHandles = FALSE, CREATE_NO_WINDOW)` on Windows and closed/null stdio on Linux so piped callers always observe immediate EOF.
- **Cross-Process Consistency**: `DataFileLock` (`create_new` atomic lockfiles with dead-PID stale recovery) guards read-modify-write transitions on `agent_jobs.json`, `agent_plans.json`, `clean_cache_v2.json`, and `alert_history.json`.
- **Terminal-State Monotonicity**: Once a scan job reaches `cancelled`, late worker updates cannot overwrite it with `completed`, and incomplete/cancelled/unreadable/locked files are never committed to `CleanCacheV2`.
- **Fail-Closed Isolation**: Setting `RUSTYSCAN_TEST_MODE=1` without `RUSTYSCAN_DATA_DIR` refuses to touch live `%LOCALAPPDATA%\RustyScan` in both `data_root::resolve_data_dir()` and `desktop::data()`.
- **Human-in-the-Loop Policy**: Agent access is disabled by default; consequential mutations (cleanup apply, quarantine add/restore/delete, protection settings, signature import/clear, startup toggle, memory close) require expiring, state-bound `ActionPlan`s approved by a human.


## v3.3.5 Stabilization & Hardening Modules

- `src/memory_core/scheduler.rs`: Deterministic millisecond `AdaptiveSamplerScheduler` (`MonotonicClock` / `FakeMonotonicClock`, `ParkUntilWoken`, zero busy polling).
- `src/settings_core.rs`: Transactional `settings_tx.json` journal across all 7 settings/mirror files with rollback, startup crash recovery, and `to_memory_settings_preserving()`.
- `src/browser_core.rs` + `src/memory_core/browser_procs.rs`: Lightweight `inspect_chromium_metadata_lightweight()` + `VerifiedBrowserCatalogCache` (60 s TTL + `Local State` mtime, zero cache walks during sampling), strict `TabActionIdentity` binding, and verified opt-in local companion receipt protocol.
- `src/memory_core/spikes.rs`: Locked read-merge-write `persist_merged()`, collision-free `spk-{ts}-{pid}-{seq}` IDs, and per-metric bound `MetricPeakRecord` snapshots.
- `.github/workflows/windows-ci.yml`: Automated Windows x64 MSVC locked build, formatting, full test suite, headless CLI/MCP contract check, and SHA-256 checksums (unrun on Linux).

## v3.3.4 Memory Manager Processes & Data-Safety Modules
- `src/cleanup_core.rs`: Positive `CacheFamily` purity recognizers (`ChromiumDiskCache`, `ChromiumCodeCache`, `ShaderCache`, `GenericTempCache`), per-directory cached uncapped `has_leveldb_markers_cached()`, and apply-time revalidation (`revalidate_candidate_for_apply_cached()`).
- `src/memory_core/spikes.rs`: Bounded local spike ring buffer (`MAX_RING_SAMPLES=360`, `MAX_SPIKE_EVENTS=48`, `memory_spike_history.json`), exited short-lived build & RustyScan worker contributor attribution, and measured sampler overhead statistics (zero raw cmdlines/URLs, zero fabricated temperature/RPM).
- `src/memory_core/browser_procs.rs`: Transient structural browser flag parser, evidence-based `BrowserProcessRole` & `ProfileAttributionScope` classification, installed-vs-running summary, and optional opt-in local companion tab bridge (`tab_attribution_consent`) with stable Brave `chrome.processes` feature detection.
- `src/memory_core/recommendations.rs`: Multi-factor `Keep`/`Review`/`ConsiderClosing` recommendation engine and separate `evaluate_force_end_eligibility()` safety guard.
- `src/ui/memory_view.rs`: Task Manager-style Processes table/tree with keyboard navigation, light/dark themes, spike contributor drawer, browser attribution & consent drawer, and separate explicit-confirmation Force-End modal.
