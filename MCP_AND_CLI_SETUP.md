# RustyScan v3.3.5 — CLI & MCP Setup Guide

RustyScan v3.3.5 exposes **72 capabilities** and **7 MCP resources** over local CLI (`rustyscanctl`) and MCP stdio (`rustyscanctl mcp --stdio`) with the desktop GUI closed.

## 1. Enable Local Agent Access (Human Action Required)

Agent access is **disabled by default** (`agent_policy.json` -> `enabled: false`).
Before calling protected commands from Codex, OpenCode, Claude Code, or scripts:

1. Open **RustyScan Desktop -> Settings -> Agent access**.
2. Enable **Local Agent Access** and grant **Read** (and optionally **Scoped Write**).
3. Consequential actions (quarantine add/restore/delete, signature import/clear, protection settings, cleanup apply, startup toggle, app close) create expiring **Action Plans** that you approve either in Desktop UI or in a live terminal via:
   ```powershell
   rustyscanctl.exe plans approve-interactive <plan_id>
   ```
   *(Non-interactive shells, pipes, and agent subprocesses fail closed with `ERR_NON_INTERACTIVE_TERMINAL`.)*

Public discovery (`capabilities`, `health`, `doctor`, `self-test --isolated --all`) works immediately without enabling write access.

## 2. Client MCP Configuration (Windows x64)

Replace `C:\Users\<you>\AppData\Local\Programs\RustyScan\rustyscanctl.exe` with your actual installed path.

### Codex (`~/.codex/config.toml` or `.codex/config.toml`)
```powershell
codex mcp add rustyscan -- "C:\Users\<you>\AppData\Local\Programs\RustyScan\rustyscanctl.exe" mcp --stdio
```
Or configure manually:
```toml
[mcp_servers.rustyscan]
command = "C:\Users\<you>\AppData\Local\Programs\RustyScan\rustyscanctl.exe"
args = ["mcp", "--stdio"]
```

### OpenCode (`opencode.json` or `~/.config/opencode/opencode.json`)
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "rustyscan": {
      "type": "local",
      "command": [
        "C:\\Users\\<you>\\AppData\\Local\\Programs\\RustyScan\\rustyscanctl.exe",
        "mcp",
        "--stdio"
      ]
    }
  }
}
```
Verify with `opencode mcp list`.

### Claude Code (`.mcp.json` or CLI)
```powershell
claude mcp add --transport stdio rustyscan -- "C:\Users\<you>\AppData\Local\Programs\RustyScan\rustyscanctl.exe" mcp --stdio
```
Or in `.mcp.json`:
```json
{
  "mcpServers": {
    "rustyscan": {
      "command": "C:\\Users\\<you>\\AppData\\Local\\Programs\\RustyScan\\rustyscanctl.exe",
      "args": ["mcp", "--stdio"]
    }
  }
}
```

## 3. Essential Headless CLI Commands

```powershell
# Discovery & Diagnostics (desktop closed, zero windows)
rustyscanctl.exe health --json
rustyscanctl.exe capabilities --json
rustyscanctl.exe doctor --json

# One-command isolated full acceptance run (0 windows, 0 screenshots)
rustyscanctl.exe self-test --isolated --all --json

# Live headless Memory Manager sampling
rustyscanctl.exe memory groups --refresh --samples 2 --interval-ms 250 --json
rustyscanctl.exe memory snapshot --json
rustyscanctl.exe memory tree --json
rustyscanctl.exe memory history --json

# Cooperative async scan & cancellation
rustyscanctl.exe scan start --path "C:\Path\To\Folder" --async --json
rustyscanctl.exe jobs cancel <job_id> --json
rustyscanctl.exe jobs wait <job_id> --timeout-ms 15000 --json

# Typed 52-key settings control
rustyscanctl.exe settings schema --json
rustyscanctl.exe settings get --json
rustyscanctl.exe settings apply --expected-rev 1 --changes '{"appearance.theme":"light"}' --json
rustyscanctl.exe settings rollback --json

# Real native per-user monitor worker
rustyscanctl.exe monitor start --json
rustyscanctl.exe monitor status --json
rustyscanctl.exe monitor stop --json

# Offscreen egui layout geometry audit (816 cases, 0 windows)
rustyscanctl.exe ui layout-audit --json
```

# Cleanup safety preview & 289-entry catalog transparency
rustyscanctl.exe cleanup catalog --json
rustyscanctl.exe cleanup preview --root "C:\Path\To\Fixture" --categories logs --json

# Brave / Chromium isolated profile, extension & cache-class audit
rustyscanctl.exe browsers list --root "C:\Path\To\BraveUserData" --browser Brave --json

# Scoped false-positive recovery (exact sha256 + full path)
rustyscanctl.exe alerts list --json


## Memory Manager CLI & MCP Commands (v3.3.4 / Hardened in v3.3.5)
- `rustyscanctl memory processes [--sort ...] [--filter ...] [--search ...] [--limit N] [--json]` (`memory_processes`)
- `rustyscanctl memory spikes [--spike-id ID] [--json]` (`memory_spikes`, MCP resource `rustyscan://memory/spikes`)
- `rustyscanctl memory browsers [--browser Brave] [--root <User Data>] [--json]` (`memory_browser_attribution`)
- `rustyscanctl memory plan-force-end --pid <PID> [--expected-create-time-100ns <CT>] [--json]` (`memory_plan_force_end` — requires explicit human approval via desktop modal or interactive TTY `plans approve-interactive`; agent `plans.approve` is strictly blocked)
- `rustyscanctl memory plan-tab-action --tab-id <ID> --action discard|close [--json]` (`memory_plan_tab_action` — requires opted-in verified local companion bridge; otherwise returns `Shift+Esc` guidance)
