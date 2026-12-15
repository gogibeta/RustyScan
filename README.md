# RustyScan 2.0 for Windows x64

RustyScan is a per-user desktop scanner, a tray monitor and a cache cleanup tool. All three run as compiled Rust code. No BleachBit, PowerShell, Python, browser engine, administrator account or Defender scan command is required. The app uses Windows APIs for file events, signature checks, configuration inventory, notifications and recycling. It needs a working OpenGL graphics driver. It is an unsigned local build.

## Version 2

Switch light and dark themes at the top right. The preference is stored per Windows user. Alerts group identical evidence and put hash matches first. Activity shows 30 results per page.

Settings accepts a UTF-8 text file up to 4 MiB with at most 20,000 unique records. Use one SHA-256 hex digest per line or MD5/SHA-256 records in the form HASH:SIZE:LABEL. Use * for any size. Blank lines and # comments are allowed. Trust the source before importing. A valid list replaces the last import. Existing built-in rules remain. The monitor refreshes imports every 45 seconds. No automatic feed download.

Alerts offers Hold file for exact fingerprint matches directly inside the standard Desktop or Downloads folder, up to 16 MiB. It verifies SHA-256 under an exclusive file handle and appends .HASH.lshold. Use Restore held file to select the renamed file. Restore checks the digest and refuses to overwrite a file. A hold discourages accidental opening. It provides no encryption, execution prevention or isolation from other applications. No automatic removal. Keep your real-time antivirus enabled.

See [Project references](repoinspire/README.md) for implementation choices and omitted capabilities.

## Getting started

1. Open RustyScan-Setup.exe. Select whether monitoring should start immediately and at Windows sign-in. Click Install RustyScan. Setup copies the executable to %LOCALAPPDATA%\Programs\RustyScan, registers the app in Windows Installed apps and creates a Start menu shortcut.
2. The separate RustyScan.exe runs directly without installation. It shares local data with the installed app. Use one instance at a time. Exit the dashboard and stop its monitor before updating.
3. Run a quick scan. Open Alerts to review results and Activity for detailed coverage and inventories. The first inventory is an observation, not a guarantee that the system was clean.
4. Closing the dashboard leaves a running tray monitor active. Click the tray shield to reopen RustyScan. Right-click it to stop monitoring. Settings separately controls startup at sign-in. Stopping a monitor does not change the sign-in setting.
5. To uninstall, close the dashboard, then use Windows Settings → Apps → Installed apps → RustyScan. Reports and preferences in %LOCALAPPDATA%\RustyScan are retained. Windows may leave the former executable as a temporary file until temporary storage is cleaned.

## Detection and limits

The monitor looks for new or changed files in the account's standard Desktop, Downloads, local Programs and Startup folders plus detected browser extension directories. Add redirected or custom locations in Settings. It waits for writes to settle, then checks files up to 512 MiB. It reports download and installer events, selected extension capabilities, suspicious file names and fingerprint matches. For common installer formats it requests an offline Windows trust check. A valid signature does not prove safety. Notifications depend on Windows notification settings.

Windows inventory changes are compared about every 45 seconds while running. The monitor can miss events before it starts, during heavy activity or in directories without read access. The settings page displays watched roots, dropped events and pending work. A browser's first extension in a newly created extensions folder can precede the next discovery pass. Run a manual scan after a burst of changes.

This is an after-write monitor. It cannot intercept execution, inspect encrypted browser traffic, guarantee detection of new malware or replace a real-time antivirus. It does not remove threats automatically. Keep Windows security protection enabled. If a file is flagged, avoid opening it and verify its origin.

* Daily scans sample caches and selected folders, and check services, scheduled tasks, startup, local privacy settings, visible processes and browser profiles.
* Full scans hash readable files on local fixed drives and count accessible registry keys and values. Links, cloud placeholders and selected private stores are skipped. Registry inventory fingerprints selected settings. The registry count does not mean that every value was analyzed.
* File and folder mode accepts a path selected inside the app. ZIP and gzip processing is limited to two layers, 256 entries and 32 MiB expanded per outer file. Individual members are limited to 16 MiB and nested containers to 4 MiB. Password-protected and unsupported containers may be incomplete.
* Browser statistics estimate selected cache and website database sizes. Age is based on file modification time. These numbers do not reveal remote data collection or actual site retention.
* Dismiss a specific alert to hide it. Open Dismissed to restore it. No folders or files are exempted from scanning by this action. Events are kept locally for up to 300 entries. The interface displays live events and findings from the selected report. One local report per mode is retained. The reports can contain names and paths.

The detection data is a fixed snapshot with 3,077 distinct file indicators including the EICAR test fingerprint. Changes to a file can defeat an exact match. There is no live cloud lookup or signature updater. An optional extra-sha256.txt in the data folder accepts one trusted SHA-256 hash per line. Restart monitoring to pick up changes.

## Native cleanup

[How cleanup works](repoinspire/CLEANUP.md) · [Browse all 289 options](repoinspire/CATALOG.md) · [All 11 project references](repoinspire/README.md)

Choose Cleanup → Preview files. Examine the profile names, paths, item counts and sizes. Review and recycle asks for confirmation for the entire checked selection, including filtered-out rows. Check the Recycle Bin before emptying it. Windows recycling may depend on volume settings. Recovery and immediate free space are not guaranteed.

Only selected regenerable graphics and code caches from applications with known process checks are suggested automatically. Applications can rebuild those caches more slowly on next launch. Active applications are excluded where recognized. Each target is checked again for changes, running processes and links. No cleaner runs in the background. Close the relevant apps before cleanup. Review categories carefully, especially optional crash reports and old temporary files.

The built-in Windows catalog includes 289 option names and descriptions adapted from the installed BleachBit version. 155 entries include native local path patterns for inspection. 50 categories have candidate cleanup paths subject to further safety checks. Some patterns may never produce eligible items on this computer. Other entries are reference only. No external cleaners are executed. Options such as password deletion, session clearing, arbitrary registry removal, disk wiping and editing browser databases are not implemented. This is partial coverage of the catalog.

## Building from source

Install Rust for x86_64-pc-windows-msvc with Visual Studio C++ build tools and the Windows SDK. Use cargo build --release --locked in this folder. The binary is target\release\RustyScan.exe. Copy the resulting EXE to RustyScan-Setup.exe for installer mode or RustyScan.exe for portable mode. Both use the same binary. No data from the user's live profiles is needed to compile.

Run cargo test --release --locked on Windows. Tests use temporary files, a temporary registry key and a temporary shortcut. One test sends a generated disposable text file to the Recycle Bin. The cleanup preview test reads local metadata. No test requires malware samples.

## Sources and licenses

* Original Rust code for this distribution is supplied under GPL-3.0-or-later. See COPYING. The cleaner catalog in cleaners.json and catalog.txt was adapted from [BleachBit](https://github.com/bleachbit/bleachbit/tree/master/cleaners), © 2008–2026 Andrew Ziem and contributors. The original XML was normalized into static metadata with a subset of Windows path patterns. RustyScan has its own Rust implementation and does not require or execute BleachBit.
* The embedded hash-iocs.txt comes from [Neo23x0 signature-base](https://github.com/Neo23x0/signature-base/blob/master/iocs/hash-iocs.txt), © its respective authors, under the Detection Rule License 1.1 in DRL.txt. Indicators retain upstream annotations. A fingerprint match is a lead for investigation.
* The native UI uses [egui and eframe](https://github.com/emilk/egui). The watcher uses [notify](https://github.com/notify-rs/notify). The Windows APIs are accessed through [windows-rs](https://github.com/microsoft/windows-rs). Dependency versions are pinned in Cargo.lock.
* [OpenCode Rune](https://github.com/anomalyco/opencode-rune) was a reference for the native desktop and installer architecture. No Rune or OpenCode runtime is required.

