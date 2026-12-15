# Build PC and test notes

## Toolchain and hardware

| Component | Development machine |
| --- | --- |
| Windows | NT 10.0 build 26300, x64 |
| Processor | Intel Core i5-13420H, 12 logical processors |
| Usable physical memory reported by Windows | 15.6 GiB |
| Rust target | x86_64-pc-windows-msvc |
| rustc and Cargo | 1.98.1 |
| Build | Release profile, locked dependencies, three parallel jobs |

These are observations from one machine. Minimum requirements were not established. See the [build instructions](../README.md) for setup. The original tests used the local Cargo cache with the offline flag.

## What influenced the design

The development PC had many browser profiles, several browsers, changing startup programs, scheduled tasks and a large Downloads folder. This led to showing browser display names, grouping repeated findings, separating baseline changes from signature matches and keeping the monitor separate from the dashboard. Browser settings and caches can contain sensitive data. Cleanup is previewed and never triggered by a scan result.

## Historical measurements

The predecessor LocalScan Desktop 2.0 quick scan on this machine took 16.10 seconds, consumed 4.55 CPU seconds, averaged 2.4% CPU and peaked at 18.4 MiB working set for the scanner worker. It hashed 5,617 files, inventoried 51 profiles and skipped 7,250 items. It recorded no read errors, access denials or incomplete items. The quick scan sampled selected locations. It cannot establish whole-machine safety.

A separate 10-second idle monitor sample used an isolated local app-data directory and nine watched roots. Its working set was 15.45 MiB with a 15.68 MiB peak. No file events were processed during that sample. These figures exclude the graphics dashboard, do not measure sustained load and are not benchmarks of the renamed binary.

## RustyScan validation

The renamed source passed 16 Windows release tests. They cover nested ZIP and gzip, hash sizes, event handling, installer registration and shortcuts, cleanup safeguards and reversible file holding. They use disposable fixtures and do not establish a malware detection rate. The installer was not deployed for this check.

## Data kept local

This repository omits raw reports, user and machine identifiers, paths from the development PC, browser profile names, browsing records, registry dumps, screenshots, personal file fingerprints and monitor logs. RustyScan stores runtime state separately from LocalScan. The original installation and reports are not migrated.
