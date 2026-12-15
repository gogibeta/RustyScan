# RustyScan project references

The original brief linked 11 distinct projects. Five informed detection and monitoring, one supplied cleanup definitions and five informed the desktop design. The two Rune links appear separately because the application example and toolkit informed different decisions. The signature-base dataset and Rust dependencies are additional sources.

## Reading guide

- [BleachBit and Windows cleanup](CLEANUP.md) follows a candidate from template matching through confirmation and recycling, with Brave, Firefox, VS Code and temporary-file examples.
- [All 289 cleaner options](CATALOG.md) lists 65 groups, 50 preview categories, 106 inspection-only options and 133 descriptions without a local action.
- [Build PC and measurements](BUILD-PC.md) separates measurements from the earlier prototype and tests of the renamed source.
- [Build, install and use RustyScan](../README.md) covers the current Windows application.

## Where each reference appears in the code

| Project from the brief | RustyScan implementation | Boundary or verification |
| --- | --- | --- |
| [BleachBit](https://github.com/bleachbit/bleachbit) | [Catalog](../cleaners.json), [policy and preview](../src/cleaner.rs) | Adapted metadata. Preview and recycling run in Rust. [Coverage by option](CATALOG.md) |
| [Amaru](https://github.com/CripterHack/Amaru) | [Event listener and pending paths](../src/watch.rs) | Bounded work queue. Check dropped events under load. |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | [Archive reader and hash parser](../src/scan.rs) | Tests cover nested streams and exact sizes. No full ClamAV database support. |
| [PRX-SD](https://github.com/openprx/prx-sd) | [File hold and restore](../src/hold.rs) | Exclusive handle and digest check. The restore test covers a name collision. No encrypted vault. |
| [A Better Antivirus](https://github.com/vulnix0x4/a-better-antivirus) | [Alert grouping and review](../src/ui.rs), [row identity](../src/desktop.rs) | Equal evidence collapses in the view. A new reason can produce a new alert. |
| [LOKI](https://github.com/Neo23x0/Loki) | [Hash and format evidence](../src/scan.rs), [reporting](../src/report.rs) | Review prompts and matches remain distinct. The actual indicators come from signature-base. |
| [OpenCode Rune](https://github.com/anomalyco/opencode-rune) | [Program modes](../src/desktop.rs), [per-user setup](../src/install.rs) | Desktop application reference. RustyScan uses the same executable for setup and portable mode. |
| [Rune](https://github.com/anomalyco/rune) | [Palette and screenshot test mode](../src/ui.rs) | Toolkit design reference. The current renderer uses eframe and requires a graphics context. |
| [Makepad skills](https://github.com/ZhangHanDong/makepad-skills) | [Overview and theme selection](../src/ui.rs) | Shared colors and static artwork. Test contrast in both themes. |
| [GPUI Kit](https://github.com/longbridge/gpui-kit) | [Activity panel](../src/ui.rs) | Pages limit layout to 30 results. The filter still evaluates the full saved list. |
| [GPUI skills](https://github.com/cnwzhu/gpui-skills) | [Dashboard tasks](../src/ui.rs), [tray thread](../src/tray.rs) | Long scans run in a child process. The UI can cancel that process and keep the previous report. |

## How the design choices interact

### A download arrives

The monitor accepts file events through a 2,048-slot channel and tracks at most 1,024 pending paths. It waits roughly 1.6 seconds after the latest event and checks size again. A changed size delays inspection. Each pass takes up to 12 ready paths. The automatic size ceiling is 512 MiB. A queue overflow means monitoring can miss work. Use a manual scan if events were lost. The monitor observes writes and cannot stop execution before inspection.

### An archive is scanned

[The scanner](../src/scan.rs) hashes the outer file before inspecting supported members. Within one outer archive, both layers share 256 entries and 32 MiB of expanded data. A regular member has a 16 MiB ceiling. A nested container has a 4 MiB ceiling. The scanner also limits aggregate expansion to 256 MiB for ordinary scans and 4 GiB for full scans. Limits control memory and work at the cost of coverage. Treat incomplete items as unresolved.

### Evidence becomes an alert

The dashboard combines monitor history with the selected scan report. It groups identical row IDs and puts matches before review prompts. The monitor retains up to 300 events. Dismissal changes presentation only. A digest match says the bytes match an indicator. A permission prompt describes an extension capability. A baseline change records a difference since a previous inventory. Each calls for a different review decision.

### The user chooses an action

[Holding a matched download](../src/hold.rs) changes its name in place after checking the recorded digest. [Recycling a cache](../src/cleaner.rs) uses a metadata check followed by a Windows shell operation. The hold supports an explicit restore command. Recovery of recycled caches depends on Windows. Neither operation runs automatically in response to a scan.

## Selected upstream files and implementation notes

Selective review of repository trees, documentation, implementations and tests. No upstream binaries were executed. This is a design comparison, not an audit of every file or a comparative detection benchmark.

### [CripterHack/Amaru](https://github.com/CripterHack/Amaru/tree/850ec7e20c125a6b6462a85672fd8f55fb94aea3)

The monitor separates filtering, resource usage and repeated-event handling. RustyScan uses one hashing worker and a bounded pending queue. Repeated findings merge by exact alert ID for display. Changed files still get hashed. Skipping an item solely because its name or timestamp was cached could miss changed content. No persistent clean verdict cache.

- [src/cache.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/src/cache.rs)
- [src/concurrency_manager.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/src/concurrency_manager.rs)
- [src/resource_manager.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/src/resource_manager.rs)
- [realtime-monitor/src/filters.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/realtime-monitor/src/filters.rs)
- [tests/performance_tests.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/tests/performance_tests.rs)
- [src/quarantine.rs](https://github.com/CripterHack/Amaru/blob/850ec7e20c125a6b6462a85672fd8f55fb94aea3/src/quarantine.rs)

### [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav/tree/9420b871c9b9d5cad0ffb50b784a522618a7ccaa)

The scanner and archive tests informed shared recursion budgets and reporting incomplete work. RustyScan reads stored and deflated ZIP entries and gzip streams with no extraction. The importer supports a [subset of whole-file hash records](https://docs.clamav.net/manual/Signatures/HashSignatures.html). It does not load CVD databases or embed libclamav. A separate engine would need its own updates and resource measurements.

- [libclamav/cache.c](https://github.com/Cisco-Talos/clamav/blob/9420b871c9b9d5cad0ffb50b784a522618a7ccaa/libclamav/cache.c)
- [libclamav/scanners.c](https://github.com/Cisco-Talos/clamav/blob/9420b871c9b9d5cad0ffb50b784a522618a7ccaa/libclamav/scanners.c)
- [libclamav_rust/src/scanners.rs](https://github.com/Cisco-Talos/clamav/blob/9420b871c9b9d5cad0ffb50b784a522618a7ccaa/libclamav_rust/src/scanners.rs)
- [unit_tests/clamscan/lzh_lha_archive_test.py](https://github.com/Cisco-Talos/clamav/blob/9420b871c9b9d5cad0ffb50b784a522618a7ccaa/unit_tests/clamscan/lzh_lha_archive_test.py)
- [clamscan/clamscan.c](https://github.com/Cisco-Talos/clamav/blob/9420b871c9b9d5cad0ffb50b784a522618a7ccaa/clamscan/clamscan.c)

### [openprx/prx-sd](https://github.com/openprx/prx-sd/tree/df613b75e8460831708c54475a9e93bf618a7400)

The hash import tests and separate vault suggested testing actual imported matches and reversible file handling independently. The local tests cover invalid lists, exact size, wildcard size, changed contents and restore collisions. The Windows hold is only a rename. An authenticated encrypted vault and automatic remediation remain out of scope for this build.

- [crates/core/src/scanner.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/src/scanner.rs)
- [crates/core/src/engine.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/src/engine.rs)
- [crates/parsers/src/archive.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/parsers/src/archive.rs)
- [crates/quarantine/src/vault.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/quarantine/src/vault.rs)
- [crates/core/tests/hash_import_scan.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/core/tests/hash_import_scan.rs)
- [crates/heuristic/src/scoring.rs](https://github.com/openprx/prx-sd/blob/df613b75e8460831708c54475a9e93bf618a7400/crates/heuristic/src/scoring.rs)

### [vulnix0x4/a-better-antivirus](https://github.com/vulnix0x4/a-better-antivirus/tree/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a)

Alert merge and checklist examples informed the order of evidence, reasons and next steps. Exact duplicates collapse across the active report and event history. Browser permission reviews include publisher guidance. Dismissal hides the same row and never excludes the file from hashing. Different reason strings stay separate.

- [internal/alerts/alerts.go](https://github.com/vulnix0x4/a-better-antivirus/blob/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a/internal/alerts/alerts.go)
- [internal/alerts/merge_test.go](https://github.com/vulnix0x4/a-better-antivirus/blob/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a/internal/alerts/merge_test.go)
- [internal/alerts/checklist_test.go](https://github.com/vulnix0x4/a-better-antivirus/blob/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a/internal/alerts/checklist_test.go)
- [internal/alerts/browser_test.go](https://github.com/vulnix0x4/a-better-antivirus/blob/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a/internal/alerts/browser_test.go)
- [internal/engine/preview.go](https://github.com/vulnix0x4/a-better-antivirus/blob/b2bbf14614a6ff7dc64710eaba8bd5a1ca06d94a/internal/engine/preview.go)

### [Neo23x0/Loki](https://github.com/Neo23x0/Loki/tree/7688421a7094e95453802d97484f2a0b8694a664)

The multi-signal approach inspired distinguishing filename and file-type anomalies from exact hash matches. Executable headers in common image, document and media types prompt review. Existing signature-base attribution remains intact. YARA rules, process memory inspection and numeric risk scores are excluded. No calibration data supports a malware probability.

- [loki.py](https://github.com/Neo23x0/Loki/blob/7688421a7094e95453802d97484f2a0b8694a664/loki.py)
- [lib/lokilogger.py](https://github.com/Neo23x0/Loki/blob/7688421a7094e95453802d97484f2a0b8694a664/lib/lokilogger.py)
- [lib/helpers.py](https://github.com/Neo23x0/Loki/blob/7688421a7094e95453802d97484f2a0b8694a664/lib/helpers.py)

### [ZhangHanDong/makepad-skills](https://github.com/ZhangHanDong/makepad-skills/tree/6e16c8d5beefcb410d57e83a799014beb2957977)

The design and performance guides informed a consistent palette, an explicit monitor state and restrained repainting. The radar is static to avoid continuous animation work.

- [skills/makepad-2.0-design-judgment/SKILL.md](https://github.com/ZhangHanDong/makepad-skills/blob/6e16c8d5beefcb410d57e83a799014beb2957977/skills/makepad-2.0-design-judgment/SKILL.md)
- [skills/makepad-2.0-performance/SKILL.md](https://github.com/ZhangHanDong/makepad-skills/blob/6e16c8d5beefcb410d57e83a799014beb2957977/skills/makepad-2.0-performance/SKILL.md)
- [skills/makepad-2.0-theme/SKILL.md](https://github.com/ZhangHanDong/makepad-skills/blob/6e16c8d5beefcb410d57e83a799014beb2957977/skills/makepad-2.0-theme/SKILL.md)

### [longbridge/gpui-kit](https://github.com/longbridge/gpui-kit/tree/80babc997507b8fdf0a00cd8865baa47fe52f364)

Theme tokens inspired semantic color pairs. Activity uses an explicit 30-row page to limit layout costs while preserving wrapping for long paths. This is pagination, not the GPUI list implementation.

- [crates/base/src/theme_tokens.rs](https://github.com/longbridge/gpui-kit/blob/80babc997507b8fdf0a00cd8865baa47fe52f364/crates/base/src/theme_tokens.rs)
- [crates/component/src/virtual_list.rs](https://github.com/longbridge/gpui-kit/blob/80babc997507b8fdf0a00cd8865baa47fe52f364/crates/component/src/virtual_list.rs)
- [crates/base/src/theme.rs](https://github.com/longbridge/gpui-kit/blob/80babc997507b8fdf0a00cd8865baa47fe52f364/crates/base/src/theme.rs)

### [anomalyco/rune](https://github.com/anomalyco/rune/tree/404f308aecb2fdcb874de306effd3645d71152a0)

The theme and headless rendering references informed shared appearance settings and screenshot checks. RustyScan already uses eframe. Reusing its window and graphics context avoids shipping a second toolkit. The screenshot tests require a Windows desktop.

- [crates/rune-kit-core/src/tokens/theme.rs](https://github.com/anomalyco/rune/blob/404f308aecb2fdcb874de306effd3645d71152a0/crates/rune-kit-core/src/tokens/theme.rs)
- [crates/rune/src/el/virtual_list.rs](https://github.com/anomalyco/rune/blob/404f308aecb2fdcb874de306effd3645d71152a0/crates/rune/src/el/virtual_list.rs)
- [crates/rune-core/src/headless.rs](https://github.com/anomalyco/rune/blob/404f308aecb2fdcb874de306effd3645d71152a0/crates/rune-core/src/headless.rs)

### [cnwzhu/gpui-skills](https://github.com/cnwzhu/gpui-skills/tree/393a3da0a6e0d379d0e8aaeb7d856951641b47cf)

The styling and async patterns informed keeping the dashboard separate from scanner processes and the tray worker. The tests exercise workers independently of frame rendering. No GPUI or Makepad dependency was added.

- [gpui-styling/SKILL.md](https://github.com/cnwzhu/gpui-skills/blob/393a3da0a6e0d379d0e8aaeb7d856951641b47cf/gpui-styling/SKILL.md)
- [gpui-async/SKILL.md](https://github.com/cnwzhu/gpui-skills/blob/393a3da0a6e0d379d0e8aaeb7d856951641b47cf/gpui-async/SKILL.md)
- [gpui-testing/SKILL.md](https://github.com/cnwzhu/gpui-skills/blob/393a3da0a6e0d379d0e8aaeb7d856951641b47cf/gpui-testing/SKILL.md)
## Earlier references and data sources

- [BleachBit cleaner definitions](https://github.com/bleachbit/bleachbit/tree/master/cleaners) informed the integrated cache cleanup catalog. The Rust implementation limits executable cleanup actions to supported paths, previews candidates, checks for changes and uses Windows recycling. A catalog entry alone does not enable deletion. See [catalog](../catalog.txt) and [GPL license](../COPYING).
- [Neo23x0 signature-base](https://github.com/Neo23x0/signature-base/blob/master/iocs/hash-iocs.txt) supplies the bundled hash records. The [DRL](../DRL.txt) applies to this data. The scanner also recognizes the harmless EICAR test fingerprint. The machine-specific cache rule used during prototyping was removed before committing.
- [OpenCode Rune](https://github.com/anomalyco/opencode-rune) informed the native desktop experience and installation workflow. [egui and eframe](https://github.com/emilk/egui) render the actual application. [notify](https://github.com/notify-rs/notify) supplies file events and [windows-rs](https://github.com/microsoft/windows-rs) exposes Windows APIs.
- See [Cargo.toml](../Cargo.toml) for direct dependencies and [Cargo.lock](../Cargo.lock) for pinned packages. The links above distinguish upstream data from design references. No private browser data is required for building.

## Development evidence

See [the build PC and test notes](BUILD-PC.md) for measurements, privacy boundaries and test limitations.
