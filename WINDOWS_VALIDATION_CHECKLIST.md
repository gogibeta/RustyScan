# RustyScan v3.3.5 — Windows 10/11 x64 Independent Validation Checklist

Run all steps on Windows 10/11 x64 with Rust stable (`cargo --locked`). No admin rights, external accounts, credentials, live cleanup deletions, or forced browser terminations are required.

## 0. One-Command Bounded Windows Validation Script (Headless, Zero Windows)

Runs formatting check, locked release build of both binaries, all automated tests (85 on Linux; 102+ on Windows x64), release `self-test --isolated --all --json`, and a bounded piped-EOF verification of `scan start --async`, `monitor start`, `monitor restart`, and `monitor stop` inside a disposable `$env:TEMP` directory (never touches `%LOCALAPPDATA%\RustyScan`):

```powershell
$ErrorActionPreference = 'Stop'
cargo fmt --check
cargo build --release --locked --bins
cargo test --locked --no-fail-fast

$ctl = (Resolve-Path '.\target\release\rustyscanctl.exe').Path
& $ctl self-test --isolated --all --json | Tee-Object -Variable stOut | Out-Null
$st = $stOut | ConvertFrom-Json
if (-not $st.passed -or $st.windows_created -ne 0 -or $st.screenshots_taken -ne 0) {
    throw "self-test failed: $stOut"
}
Write-Host "self-test PASS ($($st.summary.checks_passed)/$($st.summary.checks_total), elapsed=$($st.total_elapsed_ms)ms)"

# Bounded piped-EOF check (P0-3) in isolated temp data dir
$iso = Join-Path $env:TEMP ("rs_win_val_" + [guid]::NewGuid().ToString('N').Substring(0,8))
$data = Join-Path $iso 'data'; $scan = Join-Path $iso 'scan'
New-Item -ItemType Directory -Force -Path $data, $scan | Out-Null
Set-Content -Path (Join-Path $scan 'sample.txt') -Value 'harmless-piped-eof-check'
@{ enabled=$true; allow_read=$true; allow_scoped_write=$true; approval_ttl_secs=600; sessions=@() } |
    ConvertTo-Json | Set-Content -Path (Join-Path $data 'agent_policy.json')

function Invoke-BoundedCtl([string[]]$ArgList, [int]$TimeoutSec = 10) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($ctl)
    foreach ($a in $ArgList) { [void]$psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.Environment['RUSTYSCAN_TEST_MODE'] = '1'; $psi.Environment['RUSTYSCAN_DATA_DIR'] = $data
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000) -or -not $outTask.Wait($TimeoutSec * 1000)) {
        try { $p.Kill($true) } catch {}
        throw "PIPED EOF HANG on: rustyscanctl $($ArgList -join ' ')"
    }
    if ($p.ExitCode -ne 0) { throw "Exit $($p.ExitCode): $($errTask.Result) $($outTask.Result)" }
    return ($outTask.Result | ConvertFrom-Json)
}

try {
    $s = Invoke-BoundedCtl @('scan','start','--path',$scan,'--async','--json')
    [void](Invoke-BoundedCtl @('jobs','wait','--job-id',$s.data.job_id,'--timeout-ms','8000','--json'))
    [void](Invoke-BoundedCtl @('monitor','start','--json'))
    [void](Invoke-BoundedCtl @('monitor','restart','--json'))
    [void](Invoke-BoundedCtl @('monitor','stop','--json'))
    Write-Host "P0-3 piped-EOF checks PASS (scan --async, monitor start/restart/stop)"
} finally {
    try { Invoke-BoundedCtl @('monitor','stop','--json') | Out-Null } catch {}
    Remove-Item -Recurse -Force $iso -ErrorAction SilentlyContinue
}
```

## 1. Offline Locked Build & Full Automated Suite (Zero Windows Created)
- [ ] Both `target\release\RustyScan.exe` and `target\release\rustyscanctl.exe` link cleanly with 0 errors and 0 warnings.
- [ ] All automated tests pass (`40+` library unit tests, `1` exhaustive 72-capability parity test, `18` CLI/MCP integration tests, `8` v3.3.1, `4` v3.3.2, `8` v3.3.3, `6` v3.3.4, and `12` v3.3.5 regression tests, plus Windows-only desktop tests).

## 2. P0-4 Non-Elevated Self-Test Memory Verdict (Desktop CLOSED)
- [ ] Run `.\target\release\rustyscanctl.exe self-test --isolated --all --json` from a standard non-elevated PowerShell console.
- [ ] Verify `"passed": true`, `"windows_created": 0`, `"screenshots_taken": 0`, and check `headless_memory_live_collection_cold` reports either `"fresh"` or `"partial"` with an explicit structured warning (never empty or failed solely due to non-elevated protected processes).

## 3. P0-1 Cleanup Safety Policy & Catalog Transparency (Read-Only)
- [ ] Run `cleanup preview --root <disposable-user-tree> --json` containing `draft.bak`, `active.tmp`, `diagnostic.dmp`, `Crashpad\`, `GPUCache\personal_notes.txt`, `app.log`: confirm `preselected_count == 0`, `GPUCache` marked `blocked: true` + `mixed_content: true`, and `--categories logs` returns only `app.log`.
- [ ] Run `cleanup catalog --json`: confirm `total_entries == 289`, `unsupported_no_paths == 134`, and `brave_entries.len() == 12`.

## 4. P0-2 Windows Scheduled Tasks Classifier v2 (Read-Only)
- [ ] Run a Windows quick scan and confirm standard Microsoft tasks with `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"` produce **zero** suspicious URL false positives.

## 5. P1-1 Brave / Chromium Profile, Extension & Cache-Class Accuracy (Read-Only)
- [ ] Run `browsers list --json` (or `--root <test-brave-user-data> --browser Brave --json`): confirm separate `profiles` and `extensions` arrays, profiles without `Extensions\` retained, localized `__MSG_*__` names resolved, deterministic active versions from `Preferences`, separated permission arrays, and `total_protected_bytes` keeping Service Worker / IndexedDB / Local Storage / Crashpad non-reclaimable.
- [ ] While Brave is open, verify any sharing-violation locked file surfaces `coverage_status: "partial"` with an opt-in retry hint (no forced browser termination).

## 6. P1-2 Settings Runtime Effects & P1-3 Alert History / Scoped False Positives
- [ ] Verify `settings schema --json` returns all 52 keys with non-empty `runtime_consumer` and `effective_timing`.
- [ ] Verify omitting `--archives` on `rustyscanctl scan start` respects saved `scan.archives_enabled = false`.
- [ ] Verify scanning an unrelated empty folder preserves prior matches in `alerts list --json` (`historical_alerts`), and `alerts mark-false-positive` rejects bare filenames while suppressing only exact `(sha256 + full path)`.

## 7. P1-4 Desktop Visual Sanity Check (Manual, Optional)
- [ ] Open `RustyScan.exe` on Windows at 100% and 150% DPI to confirm ClearType text legibility, DWM titlebar scaling, compact vs comfortable density, and sidebar/Memory Manager alignment.


## v3.3.2 Independent Windows CLI & Dashboard Alert Verification

Run against an isolated temporary data directory and harmless plain-text `lecture.pdf.exe` fixture:

1. `rustyscanctl.exe scan start --path <fixture_dir> --json` -> verify `reviews == 1`, `verdict_kind == "filename_review"`, and non-null verified `sha256`.
2. `rustyscanctl.exe alerts list --json` -> 1 `latest` alert with canonical `alrt-*` key; dismiss with `alerts dismiss --key <id>` -> `alerts list --json` immediately returns `count == 0`, `alerts list --include-dismissed --json` returns `count == 1` (`dismissed == true`); restore with `alerts restore --key <id>` -> `count == 1`.
3. `rustyscanctl.exe alerts mark-false-positive --path <lecture.pdf.exe> --sha256 <sha256> --json` -> `finding_scope == "filename_review"`; rescan unchanged file -> `reviews == 0` (both clean cache ON and OFF); modify file bytes or copy to another path -> `reviews == 1`; import same SHA-256 as signature -> `matches == 1` while `reviews == 0`; undo FP -> `reviews == 1`; omit `--sha256` -> `ERR_UNSUPPORTED`.
4. Launch `RustyScan.exe` pointing at the same isolated `RUSTYSCAN_DATA_DIR` and confirm Alerts tab rows and sidebar open/dismissed badge counts match `rustyscanctl.exe alerts list`.

## v3.3.3 Independent Windows Verification (Privacy Isolation, LevelDB Protection & Overlapping Runs)

### 8. Privacy Isolation Without Preset Env Flags
- [ ] Redirect `LOCALAPPDATA` and `USERPROFILE` in a child PowerShell process to a disposable temp folder containing 3 synthetic Brave profiles (`Default`, `Profile 1`, `Profile 2`), ensure `RUSTYSCAN_TEST_MODE` and `RUSTYSCAN_DATA_DIR` are **unset**, and run `.\target\release\rustyscanctl.exe self-test --isolated --all --json`.
- [ ] Verify exit code `0`, `passed: true`, `personal_browsers_read: false`, `live_state_modified: false`, `isolation_evidence.personal_browser_root_probes == 0`, `isolation_evidence.personal_browser_profiles_read == 0`, `isolation_evidence.host_cleanup_catalog_probes == 0`, `isolation_evidence.isolated_guards_triggered >= 2`, and zero files created under the redirected `LOCALAPPDATA\RustyScan`.

### 9. Brave LevelDB / Extension Settings / SQLite Sidecar Protection
- [ ] Under disposable `BraveSoftware\Brave-Browser\User Data\Default\Local Extension Settings\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\`, create `CURRENT`, `LOCK`, `MANIFEST-000001`, and `000003.log`.
- [ ] Run `cleanup preview --root` at `User Data`, `Default`, `Local Extension Settings`, and `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`: verify `000003.log` and all LevelDB / SQLite sidecar (`-wal`, `-shm`, `-journal`) files are **never** offered in preview, while genuine `Cache\Cache_Data`, `Code Cache`, and `GPUCache` remain cleanable and all sentinel SHA-256 hashes stay unchanged after approved cleanup.

### 10. Overlapping Concurrent Test Runs (NTFS Locking & Monitor Teardown)
- [ ] Launch two simultaneous `cargo test --locked --no-fail-fast` processes in parallel against independent temporary directories and verify zero failures in `concurrent_cli_scans_and_job_cancel_are_safe`, `v33_real_headless_monitor_worker_lifecycle_alert_and_dedup`, `native_monitor_worker_lifecycle`, and `v333_overlapping_monitor_start_status_stop_never_returns_starting_on_stop`.


## v3.3.5 Windows Runtime Validation (Stabilization Checks & GitHub Actions CI)

- [ ] Run `.github/workflows/windows-ci.yml` on `windows-latest` (or run the commands locally in PowerShell) and verify `cargo fmt --all -- --check`, `cargo build --release --locked --bins`, `cargo test --locked --no-fail-fast`, isolated self-test (`14/14`, `personal_browsers_read=false`), MCP contract (`72` tools / `7` resources), and `SHA256SUMS.txt`.
- [ ] Confirm `memory.plan_tab_action` returns `ERR_TAB_COMPANION_UNAVAILABLE` and desktop UI disables "Discard Tab" with `Shift+Esc` guidance when no local companion consumer is connected.
- [ ] Confirm changing theme in desktop Settings or CLI `settings apply` preserves `dismissed_keys`, `ignored_process_names`, `tab_attribution_consent`, and exact `500 ms`/`1500 ms` polling intervals across restart.
- [ ] Confirm `memory_snapshot.json` / `memory_snapshot_v2.json` and default CLI/MCP memory outputs contain zero live window or browser tab titles while live desktop UI still displays active window titles transiently.
- [ ] Confirm `.bin` and `.cache` user files inside synthetic Brave cache folders stay `preselected=false` / `mixed_content=true` across CLI, MCP, and desktop Cleaner.
- [ ] Confirm Memory Manager live sampling on a multi-profile Windows machine does not re-walk browser cache directories (warm ticks hit `VerifiedBrowserCatalogCache`).

## v3.3.4 Windows Runtime Validation (Cache Purity, LevelDB >128, Processes Page & Force-End)

- [ ] Run `cargo test --test v334_regressions --locked` on Windows 10/11 x64 and confirm all 6 tests pass (including live disposable `cmd` child force-end and stale-identity abort).
- [ ] Verify `rustyscanctl.exe memory processes --json`, `memory spikes --json`, and `memory browsers --json` on a standard non-elevated Windows session (confirm truthful Authenticode publishers where signed, GPU metrics populated or `null` when unavailable, zero fabricated temperature/RPM, and zero raw command lines or URLs in `memory_spike_history.json`).
- [ ] Open `RustyScan.exe` -> Memory Manager -> **Processes** in both Light and Dark themes (100% and 150% DPI): verify dense sortable/searchable expandable process tree, keyboard navigation (`Up`/`Down`/`Left`/`Right`/`Esc`), clickable past-spike contributor drawer, installed-vs-running browser summary + `Shift+Esc` fallback note, Pause/Resume adaptive sampling, and separate Graceful Close vs explicit-confirmation Force-End modal.
