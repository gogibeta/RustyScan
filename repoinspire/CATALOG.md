# Windows cleaner coverage

This index maps the [bundled catalog](../cleaners.json) to the initial filter in [cleaner.rs](../src/cleaner.rs#L196-L213). Search for an application name or an exact option ID. The counts describe templates in source, independent of installed software.

| Stage | Options | What it means |
| --- | ---: | --- |
| Preview | 50 | The category passes the first filter and has a pattern. Name, type, age, process and metadata checks still apply. |
| Inspect | 106 | Local path inspection is available. The UI labels these reference only for cleanup. |
| Reference | 133 | Catalog description only. No local pattern or recycling action. |

There are 1,325 catalog pattern entries across 155 options. The extra system.tmp pattern is added by Rust at preview time. The patterns column excludes that special case. Process counts are the number of executable names in the catalog, before the extra checks for certain apps. A zero never means that an app is known to be closed.

See [cleanup decisions](CLEANUP.md) for examples, age rules and reasons a row may be skipped.

## Adobe Reader (adobe_reader)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`adobe_reader.cache`| Cache | Reference | 0 | 1 |
|`adobe_reader.mru`| Most recently used | Reference | 0 | 1 |
|`adobe_reader.tmp`| Temporary files | Reference | 0 | 1 |

## aMule (amule)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`amule.backup`| Backup files | Inspect | 2 | 0 |
|`amule.known_clients`| Known clients and friends | Inspect | 2 | 0 |
|`amule.known_files`| Known files history | Inspect | 3 | 0 |
|`amule.logs`| Logs | Preview | 1 | 0 |
|`amule.temp`| Temporary files | Preview | 1 | 0 |

## Android Studio (android_studio)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`android_studio.gradle_cache`| Gradle cache | Reference | 0 | 2 |
|`android_studio.ide_cache`| IDE cache | Preview | 1 | 2 |
|`android_studio.logs`| Logs | Preview | 2 | 2 |

## Brave (brave)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`brave.cache`| Cache | Preview | 32 | 1 |
|`brave.cookies`| Cookies | Inspect | 8 | 1 |
|`brave.crash_reports`| Crash reports | Preview | 2 | 1 |
|`brave.form_history`| Form history | Reference | 0 | 1 |
|`brave.history`| History | Inspect | 54 | 1 |
|`brave.passwords`| Passwords | Inspect | 4 | 1 |
|`brave.search_engines`| Search engines | Reference | 0 | 1 |
|`brave.session`| Session | Inspect | 10 | 1 |
|`brave.site_data`| Site data | Inspect | 22 | 1 |
|`brave.site_preferences`| Site preferences | Reference | 0 | 1 |
|`brave.sync`| Sync | Inspect | 4 | 1 |
|`brave.vacuum`| Vacuum | Reference | 0 | 1 |

## Chromium (chromium)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`chromium.cache`| Cache | Preview | 32 | 1 |
|`chromium.cookies`| Cookies | Inspect | 8 | 1 |
|`chromium.crash_reports`| Crash reports | Preview | 2 | 1 |
|`chromium.form_history`| Form history | Inspect | 2 | 1 |
|`chromium.history`| History | Inspect | 58 | 1 |
|`chromium.passwords`| Passwords | Inspect | 8 | 1 |
|`chromium.search_engines`| Search engines | Reference | 0 | 1 |
|`chromium.session`| Session | Inspect | 10 | 1 |
|`chromium.site_data`| Site data | Inspect | 20 | 1 |
|`chromium.site_preferences`| Site preferences | Reference | 0 | 1 |
|`chromium.sync`| Sync | Inspect | 2 | 1 |
|`chromium.vacuum`| Vacuum | Reference | 0 | 1 |

## Claude (claude)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`claude.backup`| Backup files | Reference | 0 | 1 |
|`claude.cache`| Cache | Reference | 0 | 1 |
|`claude.file_history`| File history | Reference | 0 | 1 |
|`claude.logs`| Logs | Reference | 0 | 1 |
|`claude.session`| Session | Reference | 0 | 1 |
|`claude.shell_snapshots`| Shell snapshots | Reference | 0 | 1 |
|`claude.tmp`| Temporary files | Reference | 0 | 1 |

## Deep scan (deepscan)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`deepscan.angular`| .angular | Reference | 0 | 0 |
|`deepscan.backup`| Backup files | Reference | 0 | 0 |
|`deepscan.ds_store`| .DS_Store | Reference | 0 | 0 |
|`deepscan.node_modules`| node_modules | Reference | 0 | 0 |
|`deepscan.pycache`| __pycache__ | Reference | 0 | 0 |
|`deepscan.thumbs_db`| Thumbs.db | Reference | 0 | 0 |
|`deepscan.tmp`| Temporary files | Reference | 0 | 0 |
|`deepscan.venv`| venv | Reference | 0 | 0 |
|`deepscan.vim_swap_root`| VIM swap files across system | Reference | 0 | 0 |
|`deepscan.vim_swap_user`| VIM swap files under user profile | Reference | 0 | 0 |

## Discord (discord)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`discord.cache`| Cache | Reference | 0 | 4 |
|`discord.cookies`| Cookies | Reference | 0 | 4 |
|`discord.history`| History | Reference | 0 | 4 |
|`discord.vacuum`| Vacuum | Reference | 0 | 4 |

## Docker Desktop (docker)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`docker.cache`| Cache | Preview | 11 | 2 |
|`docker.logs`| Logs | Preview | 1 | 2 |
|`docker.session`| AI assistant | Reference | 0 | 2 |

## FileZilla (filezilla)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`filezilla.mru`| Most recently used | Inspect | 1 | 1 |

## Firefox (firefox)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`firefox.backup`| Backup files | Inspect | 2 | 1 |
|`firefox.cache`| Cache | Preview | 4 | 1 |
|`firefox.cookies`| Cookies | Inspect | 1 | 1 |
|`firefox.crash_reports`| Crash reports | Preview | 2 | 1 |
|`firefox.forms`| Form history | Inspect | 2 | 1 |
|`firefox.passwords`| Passwords | Inspect | 5 | 1 |
|`firefox.session`| Session | Inspect | 8 | 1 |
|`firefox.site_data`| Site data | Inspect | 3 | 1 |
|`firefox.site_preferences`| Site preferences | Inspect | 2 | 1 |
|`firefox.url_history`| URL history | Inspect | 9 | 1 |
|`firefox.vacuum`| Vacuum | Reference | 0 | 1 |

## Flash Player (flash)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`flash.cache`| Cache | Preview | 5 | 0 |
|`flash.cookies`| Cookies | Inspect | 2 | 0 |

## GIMP (gimp)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`gimp.cache`| Cache | Reference | 0 | 4 |
|`gimp.tmp`| Temporary files | Preview | 1 | 4 |

## Google Chrome (google_chrome)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`google_chrome.ai`| AI | Inspect | 7 | 1 |
|`google_chrome.cache`| Cache | Preview | 34 | 1 |
|`google_chrome.cookies`| Cookies | Inspect | 10 | 1 |
|`google_chrome.crash_reports`| Crash reports | Preview | 2 | 1 |
|`google_chrome.form_history`| Form history | Reference | 0 | 1 |
|`google_chrome.history`| History | Inspect | 54 | 1 |
|`google_chrome.passwords`| Passwords | Inspect | 4 | 1 |
|`google_chrome.search_engines`| Search engines | Reference | 0 | 1 |
|`google_chrome.session`| Session | Inspect | 10 | 1 |
|`google_chrome.site_data`| Site data | Inspect | 20 | 1 |
|`google_chrome.site_preferences`| Site preferences | Reference | 0 | 1 |
|`google_chrome.sync`| Sync | Inspect | 4 | 1 |
|`google_chrome.vacuum`| Vacuum | Reference | 0 | 1 |

## Google Earth (google_earth)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`google_earth.temporary_files`| Temporary files | Reference | 0 | 0 |

## Google Toolbar (google_toolbar)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`google_toolbar.search_history`| Search history | Reference | 0 | 0 |

## gPodder (gpodder)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`gpodder.cache`| Cache | Reference | 0 | 0 |
|`gpodder.downloaded_podcasts`| Downloaded podcasts | Reference | 0 | 0 |
|`gpodder.logs`| Logs | Reference | 0 | 0 |
|`gpodder.vacuum`| Vacuum | Reference | 0 | 0 |

## Helium (helium)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`helium.cache`| Cache | Preview | 30 | 2 |
|`helium.cookies`| Cookies | Inspect | 10 | 2 |
|`helium.crash_reports`| Crash reports | Preview | 2 | 2 |
|`helium.form_history`| Form history | Inspect | 2 | 2 |
|`helium.history`| History | Inspect | 58 | 2 |
|`helium.passwords`| Passwords | Inspect | 8 | 2 |
|`helium.search_engines`| Search engines | Reference | 0 | 2 |
|`helium.session`| Session | Inspect | 10 | 2 |
|`helium.site_data`| Site data | Inspect | 20 | 2 |
|`helium.site_preferences`| Site preferences | Reference | 0 | 2 |
|`helium.sync`| Sync | Inspect | 4 | 2 |
|`helium.vacuum`| Vacuum | Reference | 0 | 2 |

## HexChat (hexchat)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`hexchat.logs`| Chat logs | Reference | 0 | 0 |

## Hippo OpenSim Viewer (hippo_opensim_viewer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`hippo_opensim_viewer.cache`| Cache | Reference | 0 | 0 |
|`hippo_opensim_viewer.logs`| Logs | Reference | 0 | 0 |

## Internet Explorer (internet_explorer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`internet_explorer.cache`| Cache | Preview | 19 | 0 |
|`internet_explorer.cookies`| Cookies | Inspect | 3 | 0 |
|`internet_explorer.downloads`| Download history | Inspect | 2 | 0 |
|`internet_explorer.forms`| Form history | Reference | 0 | 0 |
|`internet_explorer.history`| History | Inspect | 7 | 0 |
|`internet_explorer.logs`| Logs | Preview | 2 | 0 |

## Java (java)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`java.cache`| Cache | Reference | 0 | 0 |

## LibreOffice (libreoffice)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`libreoffice.history`| History | Reference | 0 | 1 |

## LibreWolf (librewolf)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`librewolf.backup`| Backup files | Inspect | 2 | 0 |
|`librewolf.cache`| Cache | Preview | 4 | 0 |
|`librewolf.cookies`| Cookies | Inspect | 1 | 0 |
|`librewolf.crash_reports`| Crash reports | Preview | 2 | 0 |
|`librewolf.forms`| Form history | Inspect | 2 | 0 |
|`librewolf.passwords`| Passwords | Inspect | 5 | 0 |
|`librewolf.session`| Session | Inspect | 8 | 0 |
|`librewolf.site_data`| Site data | Inspect | 3 | 0 |
|`librewolf.site_preferences`| Site preferences | Inspect | 2 | 0 |
|`librewolf.url_history`| URL history | Inspect | 8 | 0 |
|`librewolf.vacuum`| Vacuum | Reference | 0 | 0 |

## Microsoft Edge (microsoft_edge)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`microsoft_edge.cache`| Cache | Preview | 31 | 1 |
|`microsoft_edge.cookies`| Cookies | Inspect | 8 | 1 |
|`microsoft_edge.crash_reports`| Crash reports | Preview | 2 | 1 |
|`microsoft_edge.form_history`| Form history | Reference | 0 | 1 |
|`microsoft_edge.history`| History | Inspect | 54 | 1 |
|`microsoft_edge.passwords`| Passwords | Inspect | 4 | 1 |
|`microsoft_edge.search_engines`| Search engines | Reference | 0 | 1 |
|`microsoft_edge.session`| Session | Inspect | 2 | 1 |
|`microsoft_edge.site_data`| Site data | Inspect | 18 | 1 |
|`microsoft_edge.site_preferences`| Site preferences | Reference | 0 | 1 |
|`microsoft_edge.sync`| Sync | Inspect | 2 | 1 |
|`microsoft_edge.vacuum`| Vacuum | Reference | 0 | 1 |

## Microsoft Office (microsoft_office)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`microsoft_office.debug_logs`| Debug logs | Preview | 1 | 0 |
|`microsoft_office.mru`| Most recently used | Inspect | 1 | 0 |

## Midnight Commander (midnightcommander)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`midnightcommander.history`| History | Reference | 0 | 0 |

## Miro (miro)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`miro.cache`| Cache | Preview | 2 | 0 |
|`miro.logs`| Logs | Reference | 0 | 0 |

## Octave (octave)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`octave.history`| History | Reference | 0 | 0 |

## Apache OpenOffice (openoffice)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`openoffice.cache`| Cache | Reference | 0 | 2 |
|`openoffice.recent_documents`| Most recently used | Reference | 0 | 2 |

## Opera (opera)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`opera.cache`| Cache | Preview | 29 | 1 |
|`opera.cookies`| Cookies | Inspect | 10 | 1 |
|`opera.crash_reports`| Crash reports | Preview | 2 | 1 |
|`opera.form_history`| Form history | Reference | 0 | 1 |
|`opera.history`| History | Inspect | 50 | 1 |
|`opera.passwords`| Passwords | Inspect | 4 | 1 |
|`opera.session`| Session | Inspect | 12 | 1 |
|`opera.site_data`| Site data | Inspect | 21 | 1 |
|`opera.site_preferences`| Site preferences | Reference | 0 | 1 |
|`opera.vacuum`| Vacuum | Reference | 0 | 1 |

## Paint (paint)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`paint.mru`| Most recently used | Reference | 0 | 0 |

## Pale Moon (palemoon)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`palemoon.backup`| Backup files | Inspect | 2 | 1 |
|`palemoon.cache`| Cache | Preview | 3 | 1 |
|`palemoon.cookies`| Cookies | Reference | 0 | 1 |
|`palemoon.crash_reports`| Crash reports | Preview | 2 | 1 |
|`palemoon.forms`| Form history | Inspect | 1 | 1 |
|`palemoon.passwords`| Passwords | Inspect | 1 | 1 |
|`palemoon.session`| Session | Inspect | 7 | 1 |
|`palemoon.site_data`| Site data | Inspect | 5 | 1 |
|`palemoon.site_preferences`| Site preferences | Inspect | 1 | 1 |
|`palemoon.url_history`| URL history | Inspect | 2 | 1 |
|`palemoon.vacuum`| Vacuum | Reference | 0 | 1 |

## Pidgin (pidgin)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`pidgin.cache`| Cache | Reference | 0 | 0 |
|`pidgin.logs`| Chat logs | Reference | 0 | 0 |

## Python (python)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`python.history`| History | Reference | 0 | 0 |

## RealPlayer (realplayer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`realplayer.cookies`| Cookies | Reference | 0 | 0 |
|`realplayer.history`| History | Reference | 0 | 0 |
|`realplayer.logs`| Logs | Reference | 0 | 0 |

## Safari (safari_windows)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`safari_windows.cache`| Cache | Reference | 0 | 0 |
|`safari_windows.cookies`| Cookies | Reference | 0 | 0 |
|`safari_windows.history`| History | Reference | 0 | 0 |
|`safari_windows.vacuum`| Vacuum | Reference | 0 | 0 |

## Screenlets (screenlets)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`screenlets.logs`| Logs | Reference | 0 | 0 |

## SeaMonkey (seamonkey)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`seamonkey.cache`| Cache | Reference | 0 | 2 |
|`seamonkey.chat_logs`| Chat logs | Reference | 0 | 2 |
|`seamonkey.cookies`| Cookies | Reference | 0 | 2 |
|`seamonkey.download_history`| Download history | Reference | 0 | 2 |
|`seamonkey.history`| History | Reference | 0 | 2 |

## Second Life Viewer (secondlife_viewer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`secondlife_viewer.Cache`| Cache | Reference | 0 | 0 |
|`secondlife_viewer.Logs`| Debug logs | Reference | 0 | 0 |

## Silverlight (silverlight)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`silverlight.cookies`| Cookies | Inspect | 1 | 0 |
|`silverlight.temp`| Temporary files | Reference | 0 | 0 |

## Skype (skype)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`skype.chat_logs`| Chat logs | Reference | 0 | 1 |
|`skype.installers`| Installers | Reference | 0 | 1 |

## Slack (slack)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`slack.cache`| Cache | Reference | 0 | 1 |
|`slack.cookies`| Cookies | Reference | 0 | 1 |
|`slack.history`| History | Reference | 0 | 1 |
|`slack.vacuum`| Vacuum | Reference | 0 | 1 |

## SmartFTP (smartftp)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`smartftp.cache`| Cache | Reference | 0 | 0 |
|`smartftp.log`| Logs | Reference | 0 | 0 |
|`smartftp.mru`| Most recently used | Reference | 0 | 0 |

## System (system)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`system.clipboard`| Clipboard | Reference | 0 | 0 |
|`system.custom`| Custom | Reference | 0 | 0 |
|`system.dns_cache`| Dns Cache | Reference | 0 | 0 |
|`system.empty_space`| Empty Space | Reference | 0 | 0 |
|`system.logs`| Logs | Reference | 0 | 0 |
|`system.memory_dump`| Memory Dump | Reference | 0 | 0 |
|`system.muicache`| Muicache | Reference | 0 | 0 |
|`system.prefetch`| Prefetch | Reference | 0 | 0 |
|`system.recycle_bin`| Recycle Bin | Reference | 0 | 0 |
|`system.tmp`| Tmp | Preview | 0 | 0 |
|`system.updates`| Updates | Reference | 0 | 0 |

## TeamViewer (teamviewer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`teamviewer.logs`| Logs | Preview | 1 | 0 |
|`teamviewer.mru`| Most recently used | Inspect | 2 | 0 |

## Thunderbird (thunderbird)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`thunderbird.cache`| Cache | Preview | 3 | 1 |
|`thunderbird.cookies`| Cookies | Inspect | 1 | 1 |
|`thunderbird.crash_reports`| Crash reports | Preview | 3 | 1 |
|`thunderbird.index`| Index | Inspect | 1 | 1 |
|`thunderbird.passwords`| Passwords | Inspect | 3 | 1 |
|`thunderbird.sessionjson`| Session restore | Inspect | 1 | 1 |
|`thunderbird.vacuum`| Vacuum | Reference | 0 | 1 |

## TortoiseSVN (tortoisesvn)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`tortoisesvn.history`| History | Reference | 0 | 0 |

## VIM (vim)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`vim.history`| History | Reference | 0 | 0 |

## Vivaldi (vivaldi)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`vivaldi.cache`| Cache | Preview | 24 | 1 |
|`vivaldi.cookies`| Cookies | Inspect | 4 | 1 |
|`vivaldi.crash_reports`| Crash reports | Preview | 2 | 1 |
|`vivaldi.form_history`| Form history | Reference | 0 | 1 |
|`vivaldi.history`| History | Inspect | 22 | 1 |
|`vivaldi.passwords`| Passwords | Inspect | 4 | 1 |
|`vivaldi.session`| Session | Inspect | 2 | 1 |
|`vivaldi.site_data`| Site data | Inspect | 16 | 1 |
|`vivaldi.sync`| Sync | Inspect | 2 | 1 |
|`vivaldi.vacuum`| Vacuum | Reference | 0 | 1 |

## VLC media player (vlc)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`vlc.memory_dump`| Memory dump | Inspect | 1 | 1 |
|`vlc.mru`| Most recently used | Inspect | 1 | 1 |

## Visual Studio Code and forks (vscode)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`vscode.backup`| Backup files | Inspect | 8 | 8 |
|`vscode.cache`| Cache | Preview | 120 | 8 |
|`vscode.crash_reports`| Crash reports | Preview | 8 | 8 |
|`vscode.logs`| Logs | Preview | 8 | 8 |

## Vuze/Azureus (vuze)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`vuze.backup`| Backup files | Inspect | 1 | 0 |
|`vuze.cache`| Cache | Preview | 2 | 0 |
|`vuze.logs`| Logs | Preview | 5 | 0 |
|`vuze.stats`| Statistics | Inspect | 1 | 0 |
|`vuze.temp`| Temporary files | Preview | 7 | 0 |

## Warzone2100 (warzone2100)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`warzone2100.logs`| Logs | Reference | 0 | 0 |

## Waterfox (waterfox)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`waterfox.backup`| Backup files | Inspect | 2 | 1 |
|`waterfox.cache`| Cache | Preview | 4 | 1 |
|`waterfox.cookies`| Cookies | Inspect | 1 | 1 |
|`waterfox.crash_reports`| Crash reports | Preview | 2 | 1 |
|`waterfox.forms`| Form history | Inspect | 2 | 1 |
|`waterfox.passwords`| Passwords | Inspect | 5 | 1 |
|`waterfox.session`| Session | Inspect | 3 | 1 |
|`waterfox.site_data`| Site data | Inspect | 3 | 1 |
|`waterfox.site_preferences`| Site preferences | Inspect | 2 | 1 |
|`waterfox.url_history`| URL history | Inspect | 7 | 1 |
|`waterfox.vacuum`| Vacuum | Reference | 0 | 1 |

## Winamp (winamp)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`winamp.mru`| Most recently used | Inspect | 2 | 0 |

## Windows Defender (windows_defender)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`windows_defender.backup`| Backup files | Reference | 0 | 0 |
|`windows_defender.history`| History | Reference | 0 | 0 |
|`windows_defender.logs`| Logs | Reference | 0 | 0 |
|`windows_defender.quarantine`| Quarantine | Reference | 0 | 0 |
|`windows_defender.temp`| Temporary files | Reference | 0 | 0 |

## Windows Explorer (windows_explorer)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`windows_explorer.mru`| Most recently used | Reference | 0 | 0 |
|`windows_explorer.recent_documents`| Recent documents list | Inspect | 3 | 0 |
|`windows_explorer.run`| Run | Reference | 0 | 0 |
|`windows_explorer.search_history`| Search history | Reference | 0 | 0 |
|`windows_explorer.shellbags`| Shellbags | Reference | 0 | 0 |
|`windows_explorer.thumbnails`| Thumbnails | Inspect | 1 | 0 |

## Windows Media Player (windows_media_player)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`windows_media_player.cache`| Cache | Preview | 3 | 0 |
|`windows_media_player.mru`| Most recently used | Reference | 0 | 0 |

## WinRAR (winrar)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`winrar.history`| History | Reference | 0 | 0 |
|`winrar.temp`| Temporary files | Preview | 1 | 0 |

## WinZip (winzip)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`winzip.mru`| Most recently used | Reference | 0 | 0 |

## WordPad (wordpad)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`wordpad.mru`| Most recently used | Reference | 0 | 0 |

## Yahoo! Messenger (yahoo_messenger)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`yahoo_messenger.cache`| Cache | Reference | 0 | 0 |
|`yahoo_messenger.chat_logs`| Chat logs | Reference | 0 | 0 |
|`yahoo_messenger.logs`| Logs | Preview | 2 | 0 |

## Zen (zen)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`zen.backup`| Backup files | Inspect | 2 | 1 |
|`zen.cache`| Cache | Preview | 4 | 1 |
|`zen.cookies`| Cookies | Inspect | 1 | 1 |
|`zen.crash_reports`| Crash reports | Preview | 2 | 1 |
|`zen.forms`| Form history | Inspect | 2 | 1 |
|`zen.passwords`| Passwords | Inspect | 6 | 1 |
|`zen.session`| Session | Inspect | 10 | 1 |
|`zen.site_data`| Site data | Inspect | 4 | 1 |
|`zen.site_preferences`| Site preferences | Inspect | 2 | 1 |
|`zen.url_history`| URL history | Inspect | 8 | 1 |
|`zen.vacuum`| Vacuum | Reference | 0 | 1 |

## Zoom (zoom)

| Option ID | Catalog label | Stage | Patterns | Process names |
| --- | --- | --- | ---: | ---: |
|`zoom.cache`| Cache | Reference | 0 | 1 |
|`zoom.logs`| Logs | Preview | 2 | 1 |
|`zoom.recordings`| Recordings | Reference | 0 | 1 |
