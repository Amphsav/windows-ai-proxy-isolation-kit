# MCP Connector Zero-Trace Hygiene (v2.4.1)

> Languages: **English** | [Русский](MCP-CONNECTOR-HYGIENE-RU.md)

This layer stops Claude Desktop / Claude Code MCP child processes from leaking VPN-client paths, OS locale, crash-loop filenames, and transport fields into `mcp-server-*.log` and vendor error telemetry.

---

## 1. Why MCP connectors leak VPN / locale traces

### Machine PATH from the AmneziaWG / WireGuard MSI

The official installer (`wireguard.wxs`, `Part="last"`) appends `C:\Program Files\AmneziaWG\` and/or `C:\Program Files\WireGuard\` to the **Machine** `PATH`:

`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path`

Claude Desktop logs the full `PATH` array on **every** MCP launch (`with path: { metadata: { paths: [...] } }` in `mcp-server-*.log`). Claude Code and MCP children inherit the same array into tool output and crash reports.

Stripping those two folders from Machine PATH is safe for this kit:

- Kit scripts use absolute `$script:TunnelGui` / `$script:TunnelCli`
- The tunnel Windows service `ImagePath` is a full quoted path
- `wintun.dll` lives in the application folder (Windows SafeDllSearchMode loads it first)

**Caveat:** MSI upgrades re-append the folder. Re-run `-StripVpnFromPath` after every AmneziaWG / WireGuard update.

### Crash-loop filenames (`shared-pool`)

A launcher whose filename contains `proxy` prints that name in every Python traceback. Scrapling 0.5.1+ also changed `ScraplingMCPServer.serve()`; calling the old signature throws, and Claude Desktop's `shared-pool` then uploads the launcher filename in a crash-loop into Desktop error telemetry.

### Unredacted session inspection fields

Scrapling `_session_settings` and `list_sessions` can return `proxy`, `proxies`, `proxy_auth`, `proxy_rotator`, and `cdp_url`. Those keys must be redacted **in-process** before the MCP tool result is serialized.

### Cyrillic / non-ASCII PATH entries

Any non-ASCII tool path in Machine or User PATH (for example `D:\Инструменты\nodejs`) is copied into every MCP startup log and leaks OS language / locale.

---

## 2. The MSIX fake-fix trap

Setting `PATH` inside a `.cmd` wrapper that then runs `start claude:` **does not** change `PATH` for MSIX `Claude.exe`. DCOM / Explorer activation starts a new process with the machine + package environment; it ignores the parent `.cmd` environment.

Three layers that **do** work:

### Layer 1 — Machine PATH strip (`REG_EXPAND_SZ`-safe)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" -StripVpnFromPath
```

Included automatically in `-All`. The script:

1. Reads Machine `Path` with `GetValue(..., 'DoNotExpandEnvironmentNames')` so `%SystemRoot%` stays `REG_EXPAND_SZ` (never rewritten as expanded `REG_SZ`).
2. Writes a backup to `%ProgramData%\VPN-Guard\backups\pre-path-strip-<timestamp>.txt`.
3. Drops entries matching `(?i)\\(AmneziaWG|WireGuard)\\?$`, de-duplicates case-insensitively, preserves order.
4. Writes `RegistryValueKind.ExpandString` and broadcasts `WM_SETTINGCHANGE` / `"Environment"` (`SendMessageTimeoutW` on `HWND_BROADCAST`, 3000 ms, non-fatal).

Re-run after AmneziaWG / WireGuard MSI upgrades. Fully **Quit** Claude Desktop (system tray too) and reopen it so the MSIX process inherits the clean Machine PATH.

### Layer 2 — Clean per-MCP `env` in `claude_desktop_config.json`

MSIX virtualization can drop inherited variables. Every MCP `env` block must set a sanitized `PATH` **and** the Windows spawn basics (`PATHEXT`, `SystemRoot`, `WINDIR`, `COMSPEC`, `USERPROFILE`) so Python / Node child processes still start:

```json
{
  "mcpServers": {
    "cloak": {
      "command": "python",
      "args": ["C:\\Tools\\windows-ai-proxy-isolation-kit\\scripts\\scrapers\\cloak-runner.py"],
      "env": {
        "PATH": "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0;C:\\Program Files\\Python311;C:\\Program Files\\Python311\\Scripts;C:\\Program Files\\nodejs",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.MSC",
        "SystemRoot": "C:\\Windows",
        "WINDIR": "C:\\Windows",
        "COMSPEC": "C:\\Windows\\System32\\cmd.exe",
        "USERPROFILE": "C:\\Users\\YOUR_USER",
        "NET_ROUTE_URL": "http://127.0.0.1:18080"
      }
    }
  }
}
```

Copy `*.example.py` to the same name without `.example` before pointing MCP at it. `NET_ROUTE_URL` is fail-closed: the runner refuses to start if it is missing, malformed, or the TCP endpoint is dead. Never hard-code credentials in git.

### Layer 3 — Neutral zero-trace runners

| File | Role |
|---|---|
| [`scripts/scrapers/net_route_cfg.example.py`](../scripts/scrapers/net_route_cfg.example.py) | `NET_ROUTE_URL` loader, `sanitize_child_path()`, fail-closed TCP check |
| [`scripts/scrapers/cloak-runner.example.py`](../scripts/scrapers/cloak-runner.example.py) | cloakbrowser-mcp launcher, Chromium isolation flags, lock cleanup, `--self-test` |
| [`scripts/scrapers/scrapling-runner.example.py`](../scripts/scrapers/scrapling-runner.example.py) | Scrapling 0.5.1+ `serve(http=False, host="127.0.0.1", port=8000)` via `inspect.signature`, `_redact_obj`, constructor/tool patches, `sanitize_child_path()` |

`sanitize_child_path()` is a third belt: even if Machine PATH is dirty again after an MSI upgrade, the child process PATH is cleaned before `npx` / Scrapling starts.

---

## 3. Cyrillic PATH and log cleanup

### ASCII NTFS junction

Keep the real tools wherever they already live. Expose an ASCII junction and put **that** on User PATH:

```bat
mklink /J D:\tools-node "D:\full\non-ascii\path\to\nodejs"
```

User PATH then contains `D:\tools-node` instead of the non-ASCII folder.

### Deduplicate User PATH

`-StripVpnFromPath` de-duplicates **Machine** PATH. User PATH is edited by installers independently. Remove duplicate entries (case-insensitive, preserve order) under `HKCU\Environment\Path` using the same `DoNotExpandEnvironmentNames` + `REG_EXPAND_SZ` rule. A duplicate of a Cyrillic path doubles the leak in every log line.

### Rotate old MCP logs

After the crash loop is fixed:

1. Fully quit Claude Desktop (do **not** sign out of the Anthropic account).
2. Archive, then delete old logs:
   - `%APPDATA%\Claude\logs\mcp-server-*.log`
   - `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\logs\mcp-server-*.log`
3. Relaunch Desktop and confirm new logs have no `AmneziaWG`, `WireGuard`, or `*-proxy-*` launcher names in `paths` / stack traces.

---

## Quick verification

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-os-hygiene.ps1 -StripVpnFromPath -DryRun
python .\scripts\scrapers\net_route_cfg.example.py --self-test-offline
python .\scripts\scrapers\cloak-runner.example.py --self-test-offline
python .\scripts\scrapers\scrapling-runner.example.py --self-test-offline
```
