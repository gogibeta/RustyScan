# Upgrading from RustyScan v3.0 / v3.1 / v3.2 / v3.3.x to v3.3.5

## Zero-Breaking Local Data Compatibility

RustyScan v3.3.5 preserves full backward compatibility with all local user data stored under `%LOCALAPPDATA%\RustyScan` (or `RUSTYSCAN_DATA_DIR`):

- **Quarantine Vault (`Vault/`)**: Existing encrypted items and metadata remain readable and restorable without migration.
- **Reports, Exceptions & Imported Signatures**: Preserved in place; `CleanCacheV2` automatically binds cache entries to the active SHA-256 rule snapshot digest and safely retires any legacy v1 entries.
- **Agent Access Policy (`agent_policy.json`)**: Existing opt-in preferences and session revocations are preserved; defaults remain `enabled: false`.
- **Settings (`settings_v2.json` & legacy `settings.json`)**: Existing v3.2 preferences upgrade transparently into the 52-key typed `SettingsEnvelope` (starting at `rev: 1` with automatic rollback history).
- **UI Route Aliases**: Existing scripts calling `ui navigate --page honeypot` or `--page quarantine` continue to work and normalize cleanly to canonical `canaries` and `vault`.

## Multi-Binary Upgrade (Windows x64)

In v3.3.5, the installer transaction manages **both** `RustyScan.exe` and `rustyscanctl.exe` atomically in the same install directory:

1. Build both release binaries on Windows:
   ```powershell
   cargo build --release --locked --bins
   ```
2. Run the bundled installer or copy both `target\release\RustyScan.exe` and `target\release\rustyscanctl.exe` together.
3. Verify schema & health without opening any window:
   ```powershell
   rustyscanctl.exe doctor --json
   rustyscanctl.exe self-test --isolated --all --json
   ```

## CLI / MCP Schema Notes (`1.0` -> `1.1`)

- CLI schema version bumped to `1.1` (backward-compatible additions: `collector` freshness metadata on memory/startup/network/browsers responses, `async: true` on `scan.start`, `jobs.wait`, full `settings.*` lifecycle, `monitor.start/stop/restart`, `ui.layout_audit`, `doctor`, and `self-test`).
- `jobs.cancel` / `scan.cancel` on an already-finished job now returns `{ "ok": true, "data": { "cancelled": false, "already_terminal": true, "job": ... } }` without mutating terminal status.
- `ui.state` and `ui.navigate` now report truthful `desktop_running: false` and `active_page: null` (alongside `saved_route` / `saved_subtab`) whenever the desktop app is closed.

## v3.3.0 -> v3.3.5 Additions

- **Unified Safe Cleanup Policy & `cleanup.catalog`**: Default cleanup selection is strictly restricted to verified regenerable application-owned caches (`shader_cache`, `thumbnail_cache`, `app_cache`). Existing saved `cleanup.excluded_paths` and categories are enforced at discovery, preview, planning, and apply time.
- **Scheduled-Task Classifier v2**: Existing v1 task findings remain readable in `alerts.list` tagged with `legacy_v1_superseded_candidate: true` instead of being silently erased.
- **Persistent Alert History & Scoped False Positives**: `alert_history.json` preserves prior findings across unrelated clean scans, and `false_positives.json` stores exact `(sha256 + full path)` suppressions.
- **Browser Inventory (`browsers.list`)**: Separates `profiles` and `extensions` arrays and reports `total_inventory_bytes`, `total_reclaimable_bytes`, and `total_protected_bytes` (legacy `risk_notes` alias retained on extension rows).


## Upgrading from v3.3.4 to v3.3.5

- **Settings & Memory Preferences**: Existing `memory_settings.json` fields (`dismissed_keys`, `ignored_process_names`, `tab_attribution_consent`, `hidden_poll_ms`) are preserved automatically across all settings writes and rollbacks; legacy files missing `tab_attribution_consent` safely default to `false`.
- **Legacy Cached Memory Snapshots**: Pre-v3.3.5 `memory_snapshot.json` / `memory_snapshot_v2.json` files containing historical window or tab titles are automatically sanitized in place on read.
- **Settings Transaction Recovery**: Any interrupted write leaving `settings_tx.json` is deterministically recovered (rolled back or rolled forward) on next startup or `load_envelope()`.
- **Tab Companion Actions**: Without an active opt-in local companion consumer (`consumer_connected && actions_supported`), `memory.plan_tab_action` and the UI discard button are disabled and guide users to `Shift+Esc`.
- **Stricter Cache Purity**: Directories containing `.bin` or `.cache` files are now marked mixed/blocked rather than preselected.

## Upgrading from v3.3.3 to v3.3.4
- **Zero Breaking Changes**: Existing `settings.json`, `memory_settings.json`, `agent_policy.json`, `agent_plans.json`, `dismissed.json`, `false_positives.json`, `alert_history.json`, `CleanCacheV2`, and encrypted quarantine vault entries load seamlessly (`#[serde(default)]` on all new fields such as `tab_attribution_consent: false`, `spike_history`, and `browser_summary`).
- **Stale Cleanup Plans**: Any pending pre-v3.3.4 cleanup plan targeting a mixed cache folder or a >128-entry LevelDB directory is automatically refused on apply via live positive purity & uncapped LevelDB revalidation.
- **Capabilities**: All 67 prior CLI/MCP tools and 6 MCP resources are preserved intact alongside 5 new Memory Manager capabilities (72 total) and `rustyscan://memory/spikes` (7 resources total).
