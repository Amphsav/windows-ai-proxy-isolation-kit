# Pre-launch IP guard — wiring guide

This document describes how the pre-launch IP guard (`scripts/pre-launch-ip-guard.ps1`, sidecar shipped in v2.3)
is wired into day-to-day Claude usage: two Desktop shortcuts, one Scheduled Task, and one watchdog hook.

## What the sidecar does

`pre-launch-ip-guard.ps1` is a read-only, non-Admin probe that answers one question: **is the tunnel up right
now AND is its exit IP still the expected country?** It dot-sources `VPNGuard-Common.ps1`, calls `Get-CfTrace`
with `--interface $TunnelIp` to force the HTTPS probe through the tunnel, maps Cloudflare's trace result to one
of 11 verdicts (`PASS_STATIC_EXIT`, `PASS_LOC_EXIT`, `WARN_FALLBACK_EXIT_IP`, `FAIL_UNBOUND`,
`FAIL_FALLBACK_EXIT_IP_DRIFT`, etc.) and returns:

| Exit | Meaning                                          |
|------|--------------------------------------------------|
| 0    | PASS / WARN (also every `-Mode Warn` and `-Mode Report` run) |
| 2    | IP drift: tunnel is up but the exit IP is wrong |
| 3    | Tunnel is down, precheck fails, or network is unreachable |

Every run writes a JSON snapshot (`%ProgramData%\VPN-Guard\pre-launch-ip-guard.json`, schema
`vpn-guard/pre-launch-ip-guard/v1`) and appends one log line to `%ProgramData%\VPN-Guard\pre-launch-ip-guard.log`.
Neither contains the raw exit IP (`Format-TracePublic` strips it) — only verdict + loc + colo + kind.

## Wiring overview

```
                                 scripts/pre-launch-ip-guard.ps1
                                           (sidecar)
                                              ^
          Desktop .lnk --> buttons/claude-cli-guarded.cmd ------+
          Desktop .lnk --> buttons/claude-desktop-guarded.cmd --+
          Scheduled Task  VPN-Guard-PreLaunchIpGuard  ----------+--  -Mode Block / Report
          vpn-watchdog.ps1 (every 3 min after handshake OK) ----+
```

Four callers. The two wrappers are user-facing (**one click = gate + exec**); the Task and the watchdog keep
the baseline JSON fresh so the first click after a long idle has an accurate snapshot.

## 1. Desktop .lnk shortcuts (default — created by `install.ps1`)

`install.ps1` Phase 8 creates two new shortcuts next to the existing `VPN ON/OFF` buttons:

- **Claude Code (Guarded)** → `claude-cli-guarded.cmd` → Guard → `claude` on PATH in a fresh cmd window.
- **Claude Desktop (Guarded)** → `claude-desktop-guarded.cmd` → Guard → `claude:` URI handler (MSIX).

Both wrappers:

1. Resolve `pre-launch-ip-guard.ps1` next to themselves (`%~dp0`), so they work whether `-GuardDir` is the
   default `C:\ProgramData\VPN-Guard\` or a custom path.
2. Call the sidecar in **`-Mode Block -Quiet`**. On non-zero exit, print a banner with the exit code, the log
   path and the JSON path, then `pause` (the cmd window stays open so the user sees the reason).
3. On exit 0, launch Claude.

The CLI wrapper honors `CLAUDE_CLI_EXE` for users with non-standard Claude Code installs (fnm shim, pnpm global,
etc.). Default is bare `claude`.

The Desktop wrapper uses the registered `claude:` protocol handler (HKCR\claude, set up by the MSIX installer).
Fallback is `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`.

## 2. Scheduled Task `VPN-Guard-PreLaunchIpGuard`

Registered by `register-tasks.ps1` alongside the four existing VPN-Guard tasks. Runs the sidecar in
**`-Mode Report`** (never blocks, always exit 0, always logs). Triggered by:

- `LogonTrigger` with 8-second delay — refreshes the baseline right after login.
- `EventTrigger` on `Microsoft-Windows-NetworkProfile/Operational` ID 10000 — refreshes when Windows marks a
  network as "connected" (new Wi-Fi, VPN brought up, tether, etc.).

`MultipleInstancesPolicy=IgnoreNew`, SYSTEM principal, 2-minute execution cap. The Task is **diagnostic only**
— it never kills anything.

## 3. `vpn-watchdog.ps1` baseline refresh

After `vpn-watchdog.ps1` confirms a healthy handshake (`Test-TunnelIpAssigned` + handshake age under 300s), it
fires the sidecar in `-Mode Report` fire-and-forget (errors swallowed). This means every ~3 minutes the JSON
snapshot gets updated from the SYSTEM-context watchdog, so a user who tabs back after an hour-long idle sees a
fresh baseline — not stale `kind=UNBOUND` from last boot.

## Troubleshooting

| Symptom                                                | Likely cause                                           | Fix                                                                 |
|--------------------------------------------------------|--------------------------------------------------------|---------------------------------------------------------------------|
| Wrapper says `pre-launch-ip-guard.ps1 not found`       | Sidecar not copied to `$GuardDir`                       | Re-run `install.ps1` with `-ConfPath ... -ExpectedLoc US`           |
| Wrapper exit 3 right after a fresh reboot              | Tunnel service not up yet                               | Wait 10s or click `VPN ON` first                                    |
| Wrapper exit 2 (IP drift) on a WARN-level VPN provider | `ExpectedLoc` matches but `ExpectedExitIp` is stale     | Re-run `install.ps1` with the new static exit IP, or clear it       |
| `claude` not found in CLI wrapper                      | Non-standard install (fnm, pnpm, local)                 | Set env `CLAUDE_CLI_EXE=C:\full\path\to\claude.ps1`                  |
| `claude:` URI does nothing in Desktop wrapper          | MSIX not installed, or protocol registration broken     | Fallback `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App` will fire; verify with `Get-AppxPackage *Claude*` |
| Scheduled Task never triggers after login              | Task disabled / SYSTEM context blocked                  | `Get-ScheduledTask VPN-Guard-PreLaunchIpGuard | Select State`       |
| Users bypass the wrapper and run `claude.exe` directly | No hard-enforcement in v2.3 — wrapper is opt-in         | Consider AppLocker rule (requires Win Enterprise) — tracked as T-12-III |

## How to disable

- Delete both `*.lnk` from the Desktop.
- `Disable-ScheduledTask -TaskName VPN-Guard-PreLaunchIpGuard`.
- The watchdog refresh is a 3-line try/catch block; comment it out or set an env var gate if needed. The main
  watchdog verdict logic is unchanged — disabling the refresh only means the baseline JSON ages.

## Known limitations (v2.3–v2.5.1)

- **No hard enforcement.** A user who double-clicks the raw `claude.exe` or the MSIX tile bypasses the wrapper.
  This is by design (minimal Admin footprint, no IFEO/AppLocker). AppLocker enforcement is tracked as T-12-III
  and will be an opt-in flag on `install.ps1`.
- **One probe per invocation.** The sidecar does one HTTPS round-trip to Cloudflare; a flaky route can produce
  a one-off false FAIL. The sidecar then returns `FAIL_UNREACHABLE` (exit 3); re-run.
- **No per-site detection.** The sidecar does not check if Anthropic has flagged the exit IP via VPN detection
  heuristics — it only checks the IP country/colo. Paid/residential-grade providers tracked as T-18.

## Related tasks

- R032 shipped `pre-launch-ip-guard.ps1` sidecar (this repo PR #26, squash `75d9d4f`).
- R033 shipped wiring: wrappers, docs, install/tasks/watchdog integration (this doc).
- T-12-III (future): opt-in AppLocker hard-block on `claude.exe` outside wrapper path.
- T-18 (backlog): residential/mobile paid-proxy matrix for hard-to-flag exits.
