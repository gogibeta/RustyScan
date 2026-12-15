# How RustyScan decides what to clean

Start with **Cleanup → Preview files**. Close the affected application and run preview again if its rows are locked. Use **Clear selection** before choosing a single location. Review the full selection before confirming. **Filtering hides rows without unchecking them.** A selected folder can contain many files.

## Where BleachBit fits

[bleachbit/bleachbit](https://github.com/bleachbit/bleachbit) is the cleanup project supplied for this build. Its cleaner definitions provided application names, labels, process names and path templates. RustyScan bundles a Windows subset in [cleaners.json](../cleaners.json). A label such as “Passwords” describes an upstream option. It does not grant permission to delete that data.

| Upstream reference | What to look for | RustyScan decision |
| --- | --- | --- |
| [Brave XML](https://github.com/bleachbit/bleachbit/blob/master/cleaners/brave.xml) | Profile-specific caches and separate browsing data options | Match individual cache locations and use the browser display name where available. Keep cookies, passwords and history outside recycling. |
| [Firefox XML](https://github.com/bleachbit/bleachbit/blob/master/cleaners/firefox.xml) | Cache, session, login and form categories | Evaluate directory names individually. A database in a cache rule does not qualify just because of the rule name. |
| [VS Code XML](https://github.com/bleachbit/bleachbit/blob/master/cleaners/vscode.xml) | Several editor variants, graphics caches and backups | Check executable names across variants. A running sibling editor may suppress suggestions. Backups stay excluded. |
| [Action.py](https://github.com/bleachbit/bleachbit/blob/master/bleachbit/Action.py) | Variable expansion and action construction | Rust expands a limited path grammar. No external cleaner actions, scripts or arbitrary XML commands run. |
| [Worker.py](https://github.com/bleachbit/bleachbit/blob/master/bleachbit/Worker.py) | Preview and execution phases | Rust prepares a reviewable list, requests confirmation and checks each selected target again. |

The upstream links follow master. The imported catalog came from an installed copy. Its exact upstream commit was not recorded. The repository tracks the resulting [option IDs](../catalog.txt), [metadata](../cleaners.json) and [license](../COPYING). See the [complete coverage index](CATALOG.md) for all 289 options.

## Worked examples

These are illustrative names from templates. They reveal nothing about a particular machine.

| Candidate | Expected behavior | Reason to review |
| --- | --- | --- |
| Brave profile GPUCache or Code Cache | Can be preselected when closed | The browser can regenerate these files. The next launch or page load may take longer. |
| Brave profile Cache | Manual choice | Cached resources may have to download again. |
| Firefox cache2 or jumpListCache | Manual choice | Both match general cache names. Neither is in the preselection list. |
| Firefox OfflineCache or netpredictions.sqlite | Excluded by the final name and type checks | A path template is insufficient on its own. |
| VS Code CachedData | Manual choice if otherwise eligible | Avoid interrupting editor activity. Unsaved work and backups are outside this category. |
| Crashpad directory under a crash_reports rule | Manual choice, no age threshold for the directory | It may contain recent diagnostics needed for troubleshooting. |
| Individual .log, .tmp or .dmp file | Manual choice only when the category and pattern match and the file is at least 14 days old | Age alone cannot establish that a file is disposable. |
| Windows temporary files | One additional pattern for .tmp files directly under the local Temp folder | This does not recursively clear the entire Temp tree. |
| Defender categories, registry cleanup, free-space wiping and Recycle Bin emptying | No cleanup action | They do not pass the category filter. |

## From a catalog entry to a recycle request

1. [Expand a template](../src/cleaner.rs#L44-L86). Only the local and roaming application-data roots are accepted. Each slash-separated segment is checked. Empty segments, dot traversal, backslashes, colons and question marks are rejected. The wildcard matcher uses a prefix and suffix around the first asterisk. It is not a general glob engine.
2. [Check the category and final name](../src/cleaner.rs#L123-L213). A candidate must pass both. The nine directory names eligible for recommendation are GPUCache, ShaderCache, GrShaderCache, DawnGraphiteCache, DawnWebGPUCache, GraphiteDawnCache, GPUPersistentCache, Code Cache and shader-cache. Matching ignores case. Some names have no matching template for a given app.
3. [Check running applications](../src/cleaner.rs#L214-L230). The process snapshot is compared with executable names and selected browser and editor aliases. A generated cache also needs a nonempty catalog process list for preselection. An unrecognized process can still be using the files.
4. [Inspect the tree](../src/cleaner.rs#L87-L122). Rust checks ancestors and file attributes, rejects unreadable entries, limits recursion to depth 20 and stops when the running file count exceeds 200,000. A protected file name, such as Bookmarks or Preferences, rejects the candidate. The [private-name filter](../src/scan.rs#L5-L44) covers additional stores. Name checks cannot recognize every possible sensitive file.
5. [Build the preview](../src/cleaner.rs#L231-L291). Exact paths are deduplicated. Empty candidates are skipped. Profile labels come from matching an ancestor, with Shared as the fallback. The UI sorts recommended items first. The separate [path inspector](../src/cleaner.rs#L373-L391) returns at most 256 distinct locations per rule. That limit does not cap the cleanup preview.
6. [Confirm the selection](../src/ui.rs#L891-L938). Recommended resets the selection to the suggested rows. Review and recycle counts selected locations, including rows hidden by search. There is no scheduled cleanup.
7. [Revalidate and recycle](../src/cleaner.rs#L292-L349). Rust checks the allowed roots, policy, fingerprint and running processes again. The fingerprint covers file paths, sizes and last-write times. It does not hash contents. Changes after the final check remain possible. The Windows shell receives a recycle request for each accepted location. Aborted operations and paths still present count as skipped.

## How to interpret the result

- **No preview items** can mean no installed app, no eligible matching name, an unreadable tree or a skipped duplicate. It does not prove that no cache exists.
- **Recommended** means the candidate passed narrow checks. No selection can guarantee zero loss. Clear the selection if you need to preserve offline content or diagnostic evidence.
- **Sent to the Recycle Bin** counts locations, not individual files. File lengths estimate logical size. Space may remain occupied until the bin is emptied. Restore availability depends on Windows and the volume.
- **Skipped** combines multiple causes. Close the application, preview again and compare the paths. Avoid forcing removal of an unexplained item.

## Tests and remaining gaps

The [cleaner tests](../src/cleaner.rs#L350) exercise catalog loading, changed metadata, preview invariants and recycling a generated fixture. They do not certify every application version, every template, restoration on every volume or changes during a shell operation. Future tests should cover a mixed folder with protected files, a process starting after preview, redirected folders, concurrent writes and hidden checked rows.
