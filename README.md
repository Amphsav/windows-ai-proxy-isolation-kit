# Windows AI Proxy & VPN Egress Isolation Kit (`Variant B` · v2.5.3)

<p align="center">
  <strong>🇺🇸 English</strong> &nbsp;|&nbsp;
  <a href="README.ru.md">🇷🇺 Русский</a> &nbsp;|&nbsp;
  <a href="README.zh-CN.md">🇨🇳 中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square&logo=windows" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square&logo=powershell" alt="PowerShell 5.1+" />
  <img src="https://img.shields.io/badge/Tunnel-AmneziaWG%20%7C%20WireGuard-88171A?style=flat-square" alt="AmneziaWG and WireGuard" />
  <img src="https://img.shields.io/badge/Release-v2.5.3-2EA043?style=flat-square" alt="Release v2.5.3" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

> **A turnkey, non-bricking App-Scoped Kill Switch for Windows 10/11 workstations running WireGuard or AmneziaWG.** Pins AI desktop apps, CLIs, MCP runtimes, and your chosen AI browser strictly to the VPN tunnel (`0` leaked packets proven via `pktmon`), prevents accidental launches of local-only browsers while VPN is ON via Windows IFEO (`FilterFullPath`), fixes IPv6 / WebRTC / DNS / Modern Standby S0 leaks, and **never breaks Windows DNS, NLA, or Wi-Fi** when the tunnel drops.

---

## What's New in v2.5.1–v2.5.3 (Mutex Race Fix, Fail-Loud Dotted-Mask Read-Back, Tunnel-Bound Hygiene Probe & Trilingual Docs Sync)

- **Serialized `firewall-policy.ps1` mutations (`Global\VPNGuardLock`):** `LockTunnel`, `LockAWG`, `AllowBackupPIA`, and `Remove` now acquire `Enter-GuardMutex`, eliminating concurrent WFP rule clobber between `VPN-Guard-MSIX-Rebuild` (`PT0S` + `Queue`), `vpn-watchdog.ps1`, and `vpn-toggle.ps1`.
- **Fail-loud `Anthropic-CIDR` & `cidr`-mode per-exe dotted-mask read-back (`v2.5.2`–`v2.5.3`):** `Invoke-ApplyAnthropicCidrBlock` passes explicit `-InterfaceAlias Any` on create, verifies strict `InterfaceAlias=Any` and both `/prefix` and Windows dotted-subnet-mask (`IP/255.255.x.0`) forms via `Convert-V4CidrToMaskForm` across `Test-AnthropicCidrLockedToIp`, `Test-AiBlockLockedToIp`, and `Invoke-ApplyAiBlock`, and fails loud on any CIDR error. `vpn-watchdog.ps1` also canonicalizes paths in its Claude binary scan to prevent junction-induced relocks.
- **Hardened `apply-os-hygiene.ps1`:** includes `-CleanWinInetProxyOverride` under `-All` (keeping `-ChromeAppLocale` explicit opt-in), binds the post-IPv6-unbind Cloudflare connectivity probe strictly to the tunnel IPv4 (`--interface`) so physical Wi-Fi cannot mask a stalled tunnel, enumerates all interactive user profiles in `Test-ChromeAccountValuesLang` using `.NET JavaScriptSerializer` + balanced-brace fallback, and guards `PSNativeCommandUseErrorActionPreference` for PowerShell 7.
- **`cowork-svc.exe` & canonical-path observability:** adds `cowork-svc.exe` to `$names` and `Claude-Data`/Roaming/share scans (both `VPNGuard-Common.ps1` and `vpn-watchdog.ps1`), and logs `Resolve-CanonicalFilePath` failures instead of swallowing them silently.

## What's New in v2.5.0 (NTFS Junction & Claude-Data WFP, PT0S Auto-Update Guard, Chrome DualLayer & WinINET Hygiene)

- **NTFS Junction WFP bypass closed (`Resolve-CanonicalFilePath`):** `VPNGuard-Common.ps1` now resolves every target binary through Win32 `GetFinalPathNameByHandleW` (`FILE_NAME_NORMALIZED`) so CLIs/tools installed via NTFS junctions or symlinks are locked by their kernel-canonical image path.
- **Claude Desktop 20.x bundled `claude-code` & auto-update hardening:** scans `AppData\Local\Claude-Data\*\claude*.exe`, `AppData\Roaming\Claude\*\claude*.exe`, and `.local\share\claude\*\claude*.exe`; cuts `VPN-Guard-MSIX-Rebuild` delay from `PT8S` to **`PT0S`**; adds automatic new-binary detection in `vpn-watchdog.ps1` (`watchdog-new-claude-binary-locked`); switches `Anthropic-CIDR` to all-NICs (`InterfaceAlias=Any`) and adds COM `HNetCfg.FwPolicy2` fast-path for 2–4s WFP refreshes. *(Note: `New-NetFirewallRule -Package` only matches UWP AppContainer SIDs and does not cover full-trust `mediumIL` Win32 MSIX apps like `Claude.exe`; do not set `HKLM\SOFTWARE\Policies\Claude\disableAutoUpdates` alone as any value under that key forces Enterprise managed mode.)*
- **Chrome `DualLayerUserPrefStore` (`account_values.intl`) & WinINET hygiene:** `apply-os-hygiene.ps1` now detects cloud-synced `account_values.intl` language overrides (which silently beat local `Preferences.intl.accept_languages`), adds `-ChromeAppLocale "en-US"` (`ApplicationLocaleValue` HKLM policy), and adds `-CleanWinInetProxyOverride` (clears stale domestic domains from `ProxyOverride` when `ProxyEnable=0` and unsets empty `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` footguns). Tip: remove legacy proxy extensions cleanly via Chrome `ExtensionInstallBlocklist` policy rather than hand-editing `Secure Preferences` (which breaks Chrome's HMAC).

## What's New in v2.4.3 (MSIX Depth-6 WFP, PS 5.1 Snapshot & GuardDir Portability)

- **MSIX deep scan (`-Depth 6`):** `VPNGuard-Common.ps1` now scans MSIX packages (`Claude_*`, `OpenAI.Codex_*`, `OpenAI.ChatGPT*`, `AnthropicPBC.*`) to depth 6 so nested bundled MCP binaries (such as `app.asar.unpacked\resources\github-mcp\github-mcp-server.exe`) are automatically locked into WFP Kill Switch rules.
- **PowerShell 5.1 & `$GuardDir` polish:** fixed `ConvertTo-Json` `.ToArray()` serialization in `create-restore-point.ps1`, replaced hardcoded `C:\ProgramData\VPN-Guard` paths with `$PSScriptRoot`/`$GuardDir` auto-detection across helper scripts, and upgraded `vpn-on`/`vpn-off`/`vpn-rollback-emergency.cmd` to token-based Admin elevation (`whoami /groups` + `fltmc`).

## What's New in v2.4.1 (MCP Connector Zero-Trace Hygiene)

- **Machine PATH strip:** `apply-os-hygiene.ps1 -StripVpnFromPath` (on by default under `-All`) removes `AmneziaWG` / `WireGuard` folders from Machine PATH as `REG_EXPAND_SZ`, backups the unexpanded value, and broadcasts `WM_SETTINGCHANGE`. Re-run after MSI upgrades. A `.cmd` wrapper that sets `PATH` and then `start claude:` does **not** sanitize MSIX `Claude.exe`.
- **Neutral MCP runners:** [`scripts/scrapers/net_route_cfg.example.py`](scripts/scrapers/net_route_cfg.example.py), [`cloak-runner.example.py`](scripts/scrapers/cloak-runner.example.py), [`scrapling-runner.example.py`](scripts/scrapers/scrapling-runner.example.py) (Scrapling 0.5.1+ `serve()` fix, session-field redaction, child `PATH` sanitizer). Legacy `*-proxy-*` example filenames removed.
- **Guide:** [docs/MCP-CONNECTOR-HYGIENE-EN.md](docs/MCP-CONNECTOR-HYGIENE-EN.md) ([RU](docs/MCP-CONNECTOR-HYGIENE-RU.md)) — MSIX fake-fix trap, three working layers, Cyrillic PATH junctions, MCP log rotation.

## What's New in v2.4 (Zero-Brick Resilience)

- **Kill-switch deadlock fixed:** a dead AmneziaWG/WireGuard `0.0.0.0/0` tunnel no longer blinds `NlaSvc` into an infinite “skip fail-count” loop. The watchdog stops the dead tunnel when Wi-Fi is gone, and trips the Circuit-Breaker when a physical gateway is present.
- **DHCP Wi-Fi DNS is the safe default** under `apply-os-hygiene.ps1 -All` (pass `-SetDnsCloudflare` only if you want `1.1.1.1` and your ISP allows UDP/53 to it).
- **Mandatory Step 0:** `install.ps1` creates a Windows System Restore Point + pre-install snapshot **before** touching the tunnel or firewall.
- **Standalone offline rescue:** [`EMERGENCY-RESTORE-INTERNET.cmd`](EMERGENCY-RESTORE-INTERNET.cmd) (also copied to the Desktop as **EMERGENCY RESTORE INTERNET** before any WFP rule is armed). Zero dependency on `VPNGuard-Common.ps1` / `config.psd1` / mutex.

## Emergency Failsafe — internet is gone?

1. Double-click **EMERGENCY RESTORE INTERNET** on the Desktop (or run [`EMERGENCY-RESTORE-INTERNET.cmd`](EMERGENCY-RESTORE-INTERNET.cmd)).
2. If the shortcut is missing, follow the 4-level ladder in **[docs/EMERGENCY-RECOVERY-GUIDE-EN.md](docs/EMERGENCY-RECOVERY-GUIDE-EN.md)** (also [Русский](docs/EMERGENCY-RECOVERY-GUIDE-RU.md)): copy-paste PowerShell, then `rstrui.exe` System Restore.
3. Create a restore point first with [`scripts/create-restore-point.ps1`](scripts/create-restore-point.ps1) (or Win+R → `sysdm.cpl` → System Protection → Create). `install.ps1` does this as Step 0.
4. After **VPN OFF**, Edge working while Chrome/Claude/Cursor stay locked is the kill switch (home-IP leak protection), not a broken PC.

---

## Who Is This For (and Who Is It Not For)?

- ✅ **Built for:** Windows 10/11 users (including **Windows 11 Home**) with their own **AmneziaWG 3.x** or **WireGuard** `.conf` file who want rock-solid network egress isolation for **Claude, ChatGPT/Codex, Gemini/Antigravity, OpenCode, Grok, Perplexity Comet**, and MCP toolchains — with **any browser setup** (single or multi-browser) and **any antivirus** (Windows Defender, Kaspersky, ESET, Avast, AVG, Bitdefender, Dr.Web, Norton, AdGuard).
- ❌ **Not for:** Payment/billing manipulation, document spoofing, CAPTCHA automation, or reckless global `DefaultOutboundAction = Block` firewall scripts that brick Windows networking.

---

## Architecture (`Variant B` — App-Scoped Kill Switch + IFEO Browser Isolation)

```mermaid
flowchart TD
    A["Windows 10/11 Workstation<br/>DefaultOutboundAction = Allow (OS & Wi-Fi never brick)"] --> B{"VPN Tunnel (AmneziaWG / WireGuard)<br/>Up & Exit Country Verified?"}
    B -- "YES (Proxy ON)" --> C["AI Apps, CLI, MCP, AI Browser<br/>Pinned strictly to Tunnel IPv4 + loopback"]
    B -- "YES (Proxy ON)" --> D["Local-Only Browsers (Firefox / Yandex / etc.)<br/>Launch blocked via IFEO FilterFullPath + WFP LocalOnly"]
    B -- "YES (Optional)" --> E["Scrapers (Fail-Closed)<br/>Routed via separate secondary proxy"]
    B -- "NO (Drop / S0 Sleep / VPN OFF / Circuit-Breaker)" --> F["Persistent WFP Action=Block (IPv4 + 7 IPv6 prefixes)<br/>0 packets from AI/Chrome leave physical NIC"]
    B -- "NO (VPN OFF / Rollback)" --> G["IFEO Released Instantly → Edge & Local Browsers<br/>work normally on direct Wi-Fi"]
```

### Comparison: Global Outbound Block vs. `Variant B` (This Kit) vs. Hardware Router

| Capability | Global `DefaultOutboundAction = Block` | **This Kit (`Variant B` v2.5.3)** | Hardware OpenWrt / GL.iNet Router |
|---|---|---|---|
| **When VPN drops or wakes from S0 sleep** | Frequently breaks `Dnscache` / `NlaSvc` / Wi-Fi | AI apps & AI browser stay locked (`0` leaked packets); Edge & Windows stay online | Whole LAN stops; PC OS unaffected |
| **IPv6 leak protection** | Often misses Happy Eyeballs or breaks `::1` | 7 IPv6 prefixes per exe (`2000::/3`..`64:ff9b:1::/48`) + physical NIC `ms_tcpip6` OFF (`::1` intact) | Closed at LAN gateway |
| **Local-only browser separation** | All-or-nothing | WFP LocalOnly + reversible IFEO `FilterFullPath` launch-block on `VPN ON`; instant unlock on `VPN OFF` | Separate VLAN/SSID needed |
| **Emergency rollback** | Importing `.wfw` often corrupts Windows Firewall | `rollback.ps1` removes IFEO pre-mutex + only `VPN-Guard-*` rules | Bypass router cable |
| **WSL2 / Hyper-V / Mobile Phone** | Not covered | Honest boundary (host exe-scoped only) | Covers Ethernet; not phone on home Wi-Fi |
| **Setup complexity** | High risk on Windows Home | 10-min AI Master Prompt or 4 PowerShell commands | Extra hardware required |

---

## Quick Start — Option 1: 10-Minute Setup with Any AI Assistant (Recommended)

Works with **Claude Code, Grok CLI, Codex CLI, OpenCode, Gemini CLI, Antigravity, Cursor**:
1. Download or clone this repository (e.g., to `C:\Tools\windows-ai-proxy-isolation-kit`).
2. Launch your AI assistant **as Administrator**.
3. Open **[docs/AI-SETUP-MASTER-PROMPT-EN.md](docs/AI-SETUP-MASTER-PROMPT-EN.md)** *(also in [Русский](docs/AI-SETUP-MASTER-PROMPT-RU.md) / [中文](docs/AI-SETUP-MASTER-PROMPT-ZH.md))*, fill the 6-line User Card, and send it.
4. The assistant starts with **Phase 0a** (interactive browser role & antivirus interview — supports multi-browser and single-browser setups), validates your `.conf` in `-DryRun`, installs the tunnel & Kill Switch, applies Windows hygiene, proves `0` leaks with `pktmon`, and gives you a 3-minute visual checklist.

---

## Quick Start — Option 2: Manual Setup (Elevated PowerShell)

```powershell
# Step 0. Windows System Restore Point + pre-install snapshot (also runs inside install.ps1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\create-restore-point.ps1
# Manual GUI: Win+R -> sysdm.cpl -> System Protection -> Configure -> Turn on -> Create
# Keep EMERGENCY-RESTORE-INTERNET.cmd ready (Desktop shortcut is created at the start of install.ps1)

# Step 1. Dry-run validation of your .conf (makes zero system changes; previews Step 0)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai -DryRun

# Step 2. Install tunnel service, App-Scoped Kill Switch, watchdog & non-EoP Desktop .lnk shortcuts
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai

# Step 3. Apply Windows 10/11 OS hygiene
# DHCP physical Wi-Fi DNS is kept by default under -All.
# -All also runs -StripVpnFromPath and -CleanWinInetProxyOverride (clears stale domestic ProxyOverride domains & empty proxy env vars).
# Pass -ChromeAppLocale "en-US" (optional) to pin Chrome UI locale to your exit region; pass -SetDnsCloudflare only if you explicitly want 1.1.1.1 and your ISP allows UDP/53 to it.
# Note: Windows GeoId (244 for US) is NOT Chrome's countryid_at_install (21843 for US)!
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
  -All -Timezone "Eastern Standard Time" -GeoId 244 -ChromeAppLocale "en-US"

# Step 4. Run packet-level pktmon zero-leak proof (verifies 0 leaked packets while Wi-Fi stays alive)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
```

Then run the 3-minute human verification in **[docs/MANUAL-CHECKLIST-EN.md](docs/MANUAL-CHECKLIST-EN.md)** before signing into AI platforms.

---

## Frequently Asked Questions (FAQ)

### Why does a WireGuard kill switch break Windows DNS and Wi-Fi?
Standard guides set Windows Firewall `DefaultOutboundAction = Block`, disable built-in `CoreNet-*` rules, or attach Task Scheduler triggers to firewall `EventID 2071/2073`. When the VPN drops or wakes from Modern Standby S0, `Dnscache`, DHCP, and `NlaSvc` cannot resolve the VPN endpoint or renew Wi-Fi, causing a permanent lockout. `Variant B` leaves `DefaultOutboundAction = Allow` and blocks only specific AI/browser executables outside the tunnel IP.

### Does turning off IPv6 on Windows 11 break localhost (`::1`) or MCP servers?
Not when done properly. Setting `DisabledComponents = 0xFF` in the registry breaks loopback `::1` and local MCP/Node tooling. This kit disables `ms_tcpip6` binding only on physical Wi-Fi/Ethernet adapters (leaving loopback intact) and adds 7 targeted IPv6 WFP block prefixes (`2000::/3`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`) that exclude `::1`.

### How do I test a WebRTC leak without installing a browser extension?
Apply native Chromium/Edge policies (`WebRtcIPHandling = disable_non_proxied_udp` in Chrome; `WebRtcLocalhostIpHandling = disable_non_proxied_udp` in Edge — handled by `apply-os-hygiene.ps1`), verify them at `chrome://policy` or `edge://policy`, and open `https://browserleaks.com/webrtc` to confirm `No Leak`. Third-party "anti-detect" or WebRTC extensions are unnecessary and add detectable browser fingerprints.

### What is an app-scoped VPN kill switch?
Instead of blocking all outbound traffic on the entire operating system, an app-scoped kill switch creates persistent Windows Filtering Platform (`WFP`) `Action = Block` rules bound to specific executable paths (`chrome.exe`, `claude.exe`, `codex.exe`, `node.exe`, `python.exe`, etc.) for every local IP address *except* the VPN tunnel IP and loopback `127.0.0.0/8`. If the tunnel disappears, the kernel instantly rejects packets from those apps (`WinError 10013` / `EACCES`) while Windows and fallback browsers keep working.

### Why can Firefox or Yandex still leak if only `chrome.exe` is firewalled?
Because app-scoped rules match specific executable paths. In `v2.3`, configure `LocalOnlyBrowserPaths` in `config.psd1`: while VPN is ON, those local browsers are blocked both from tunnel egress (WFP `VPN-Guard-LocalOnly`) and from launching at all via Windows IFEO (`UseFilter = 1` + `FilterFullPath` + `VPNGuardRb = 1`), and are automatically unlocked on `VPN OFF`, Circuit-Breaker pause, or `rollback.ps1`.

### How does this kit defend against supply-chain attacks on AI developer tools themselves (Cursor marketplace `Anthropic.claude-code` 2.1.312 / 2.1.313 on 2026-10-29, Vite `_sw_rpc` CVE-2026-140097)?
It does not — the kernel-level WFP rules only block tunnel egress, not malicious code that runs *inside* a trusted Claude Desktop process after a compromised extension or marketplace delivers it. For the complementary supply-chain layer (Anthropic's managed-config registry policies that gate desktop extensions, plugin marketplaces, and local MCP servers), see **[docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md](docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md)**.

### How do I verify my installed `claude.exe` is a genuine Anthropic build (post-Cursor-Marketplace incident)?
Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\verify-installer-integrity.ps1`. It enumerates every `claude.exe` on disk (MSIX package, classic per-user Squirrel install, Program Files), calls `Get-AuthenticodeSignature`, and writes a JSON verdict to `%ProgramData%\VPN-Guard\integrity-report.json`. A binary is `OK_SIGNED_BY_ANTHROPIC` when its signature is `Valid` and the signer subject contains `Anthropic`; `FAIL_INVALID` on `HashMismatch`/`NotTrusted` (tampered or untrusted chain); `WARN_SIGNED_OTHER` on a valid signature with a non-Anthropic signer. Read-only, does not require Admin. Add `-StrictMode` to fail on warnings. Diagnostic only — complements the kit's egress controls, does not replace them.

### What if my mobile ISP (A1 / МТС in Belarus, some Russian regional carriers) throttles or blackholes WireGuard handshakes on UDP during evening peak hours?
Even the AmneziaWG v3.1 obfuscation that this kit already supports (T-41 / PR #4) does not always survive the heaviest DPI. In that case switch the transport to **VLESS + REALITY + XTLS-Vision over TCP/443** via sing-box 1.14+: it mimics a real TLS-1.3 handshake to a popular HTTPS site and is the current gold standard for DPI resistance in both Russia and Belarus. The watchdog, App-Scoped Kill Switch, and zero-leak `pktmon` proof run on top of sing-box the same way they run on top of AmneziaWG — see **[docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md)** for the step-by-step client-side recipe (install, `config.json` template, service registration, integration with `install.ps1 -TunnelClient SingBox`).

### How do I deprovision this Windows device (selling it, giving it away, migrating 1P→3P, or cleaning after a corrupted MSIX update)?
Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1` in dry-run first to see exactly which paths would be moved; then re-run with `-Execute` to quarantine them under `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\`. The script never calls `Remove-Item` — every path is `Move-Item` into the quarantine tree, so a rollback is always one move away. It enumerates ten known Claude locations (CLI home, two config files, Desktop roaming, MSIX user data including the Cowork Hyper-V VM under `Claude-Data\`, Squirrel classic, 3P-mode residue, CLI Node data), honors `-IncludeCredentials` + `-ConfirmCredentials` for Windows Credential Manager cleanup, `-IncludeProjectClaudeDirs` + `-ProjectRoots` for project-scoped `.claude\` folders, and `-CleanTimeMcp` for surgical deletion of the `"time"` MCP entry. Read **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)** first — it covers the 15 CFR §746.8 / OFAC note, the 13 GB Hyper-V VM warning, the MSIX reinstall trap (HRESULT `0x80073CF6`), and the full quarantine model.

### I want a clean reinstall in one command — can `install.ps1` wipe state and reinstall for me?
Yes — add `-ResetState` to `install.ps1`. It runs `clean-claude-state.ps1 -Execute -SkipConfirmation` BEFORE Phase 1 of the installer, with an interactive `Y/N` prompt to `Remove-AppxPackage` the Claude MSIX FIRST (that step is what avoids the half-dead state that breaks the next MSIX install with HRESULT `0x80073CF6`; claudeissues `#56949`, `#66635`, `#73505`, `#87314`). `-DryRun` previews the full plan without touching anything. No other cleanup flags are passed through — use `clean-claude-state.ps1` directly if you need `-IncludeCredentials`, `-IncludeProjectClaudeDirs`, or `-CleanTimeMcp`. See the "Integration with install.ps1 -ResetState" section in [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md).

### Why does Claude Desktop log `C:\Program Files\AmneziaWG\` on every MCP launch, and why does a `.cmd` that sets `PATH` then `start claude:` not fix it?
The AmneziaWG / WireGuard MSI appends its folder to **Machine** `PATH`. Claude Desktop dumps that array into `mcp-server-*.log` on every server start. MSIX `Claude.exe` is activated by DCOM / Explorer, so a parent `.cmd` environment is ignored. Run `apply-os-hygiene.ps1 -StripVpnFromPath` (included in `-All`), put a clean `env` block (with `PATHEXT`, `SystemRoot`, `WINDIR`, `COMSPEC`, `USERPROFILE`) on each MCP server, and use the neutral runners in `scripts/scrapers/`. Full write-up: **[docs/MCP-CONNECTOR-HYGIENE-EN.md](docs/MCP-CONNECTOR-HYGIENE-EN.md)** ([RU](docs/MCP-CONNECTOR-HYGIENE-RU.md)). Re-run `-StripVpnFromPath` after AmneziaWG / WireGuard MSI upgrades.

### How do I verify my tunnel is actually up and the exit IP is still the US one — BEFORE I click Claude, not three minutes later when the watchdog runs?
Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-launch-ip-guard.ps1`. It dot-sources `VPNGuard-Common.ps1`, calls `Get-CfTrace` with `--interface` bound to `$script:TunnelIp` (so a down tunnel cannot fall back to the physical NIC), classifies the Cloudflare trace into one verdict (`PASS_STATIC_EXIT` / `PASS_LOC_EXIT` / `WARN_FALLBACK_EXIT_IP` / `FAIL_FALLBACK_EXIT_IP_DRIFT` / `FAIL_BLOCKED_ORIGIN` / `FAIL_UNBOUND` / `FAIL_UNREACHABLE`), and exits `0` on pass / warn, `2` on IP drift (tunnel up but exit wrong), `3` on tunnel down. Read-only, non-Admin, no `Set-*`/`Add-*` calls — just one JSON report + one log line under `%ProgramData%\VPN-Guard\`. Use `-Mode Warn` to log the drift without blocking, or `-Mode Report` for a silent probe. Closes the race window between a tunnel drop and the next `vpn-watchdog.ps1` cycle (~3 min) — the watchdog remains the periodic sweep; this is the gate BEFORE the first byte.

---

### Is there a one-click way that runs the pre-launch guard AND launches Claude?
Yes — v2.3 ships two wrapper `.cmd` files in `scripts\buttons\` (installed to `%ProgramData%\VPN-Guard\` by `install.ps1`) plus two Desktop `.lnk` shortcuts: **Claude Code (Guarded)** and **Claude Desktop (Guarded)**. One double-click runs `pre-launch-ip-guard.ps1 -Mode Block -Quiet`; on exit `0` it launches Claude, on exit `2`/`3` it prints a banner with the log and JSON paths and `pause`s so you see the reason. A Scheduled Task `VPN-Guard-PreLaunchIpGuard` refreshes the JSON baseline at logon and on every NetworkProfile change (ID 10000). Full wiring (triggers, troubleshooting, how to disable) in [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md).

---

### I want architectural isolation — AI stack in its own VM, VPN in a separate VM, host untouched. Does this kit support that?
Yes — as an optional **Variant A** recipe alongside the default host-level **Variant B** (WFP + IFEO + watchdog). Variant A puts an OpenWrt gateway VM on a Private Virtual Switch with the VPN inside it (nftables fail-closed, no `lan → wan` forwarding rule), and a Windows 11 Pro Workspace VM with ONLY the Private NIC — if either VM dies, the Workspace is physically offline. The kit's `apply-os-hygiene.ps1` and `pre-launch-ip-guard.ps1` run inside the Workspace the same way they run on a bare host. Needs Windows 11 Pro/Enterprise + 16 GB RAM + 50 GB SSD + nested virtualization overhead ~5-10% CPU. Step-by-step recipe (6 phases, troubleshooting matrix, known limits) in **[docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md)**.

---

## Repository Map

| File | Description |
|---|---|
| [README.md](README.md) · [README.ru.md](README.ru.md) · [README.zh-CN.md](README.zh-CN.md) | Trilingual project overview & SEO FAQ (EN / RU / ZH). |
| [docs/AI-SETUP-MASTER-PROMPT-EN.md](docs/AI-SETUP-MASTER-PROMPT-EN.md) · [RU](docs/AI-SETUP-MASTER-PROMPT-RU.md) · [ZH](docs/AI-SETUP-MASTER-PROMPT-ZH.md) | Turnkey AI assistant setup prompt (Phase 0a browser/AV interview + 7 safe phases). |
| [docs/MANUAL-CHECKLIST-EN.md](docs/MANUAL-CHECKLIST-EN.md) · [RU](docs/MANUAL-CHECKLIST-RU.md) · [ZH](docs/MANUAL-CHECKLIST-ZH.md) | Complete plain-language human verification checklist (IPv6, DNS/DoH, Ping/RTT/MTU/JA4T, NTP/TZ/`countryid_at_install`, WebRTC, AV TLS MITM, Google Account & mobile). |
| [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) | Full 4-tier technical marker audit reference (Russian). |
| [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md) | Deterministic 7-block read-only PowerShell audit prompt for fast Flash-class models. |
| [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md) | Postmortem of 6 fatal Windows Kill Switch anti-patterns & `Variant B` math. |
| [docs/EMERGENCY-RECOVERY-GUIDE-EN.md](docs/EMERGENCY-RECOVERY-GUIDE-EN.md) · [RU](docs/EMERGENCY-RECOVERY-GUIDE-RU.md) | Plain-language 4-level failsafe if internet is gone (Desktop 1-click, copy-paste, System Restore, VPN OFF vs broken internet). |
| [EMERGENCY-RESTORE-INTERNET.cmd](EMERGENCY-RESTORE-INTERNET.cmd) | Standalone offline 1-click internet restore (self-elevates; finds the `.ps1` next to the repo, GuardDir, or USB copy). |
| [scripts/create-restore-point.ps1](scripts/create-restore-point.ps1) | Step 0: pre-install firewall/NIC/service snapshot + native Windows System Restore Point (bypasses the 24h throttle). |
| [scripts/emergency-restore-internet.ps1](scripts/emergency-restore-internet.ps1) | Zero-dependency rescue script (no Common, no config.psd1, no mutex). |
| [docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md](docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md) | Optional supply-chain hardening via Claude Desktop managed-config registry policies (desktop extensions, plugin marketplaces, local MCP servers). |
| [docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md) | Optional DPI-resistant transport recipe (sing-box 1.14+ with VLESS+REALITY+XTLS-Vision over TCP/443) for users whose mobile ISP blocks WireGuard handshakes — the kit's watchdog, Kill Switch, and zero-leak proof work on top of sing-box the same way they do on top of AmneziaWG. |
| [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md) | Owner-side device-deprovisioning recipe for `clean-claude-state.ps1` — framing (device deprovisioning, NOT account rotation), 15 CFR §746.8 / OFAC note, 13 GB Hyper-V VM warning for `Claude-Data\`, MSIX reinstall trap (HRESULT `0x80073CF6`), `Move-Item` quarantine model, six usage examples, troubleshooting matrix. |
| [scripts/install.ps1](scripts/install.ps1) | Turnkey installer (Step 0 restore point + rescue shortcut, `-DryRun`, AmneziaWG/WireGuard auto-detect, `.conf` SID ACL lock, auto `PersistentKeepalive = 25` on the GuardDir copy, clean tunnel re-install, Desktop `.lnk` shortcuts). `-ResetState` wipes prior Claude state via `clean-claude-state.ps1 -Execute -SkipConfirmation` first, with `Y/N` prompt to `Remove-AppxPackage` the MSIX before the wipe (avoids HRESULT `0x80073CF6`). |
| [scripts/config.example.psd1](scripts/config.example.psd1) | Zero-secret configuration template (`AiBrowserPaths`, `LocalOnlyBrowserPaths`, `SingleBrowserMode`, `EnableLocalBrowserLaunchBlock`, `AvProduct`). |
| [scripts/VPNGuard-Common.ps1](scripts/VPNGuard-Common.ps1) | Core library: IPv4 range/CIDR complement math, 7 IPv6 prefixes, incremental CIM WFP apply, MSIX/CLI/Comet discovery, IFEO `FilterFullPath` manager. |
| [scripts/apply-os-hygiene.ps1](scripts/apply-os-hygiene.ps1) | Automated Windows 10/11 hygiene (IPv6, **DHCP Wi-Fi DNS default under `-All`**, opt-in `-SetDnsCloudflare`, **`-StripVpnFromPath` (on under `-All`)**, SMHNR, TZ/`GeoId`, Location Deny, S0 Disconnected, Chrome/Edge policies, GoogleUpdater manual lock, pre-hygiene JSON snapshot). |
| [docs/MCP-CONNECTOR-HYGIENE-EN.md](docs/MCP-CONNECTOR-HYGIENE-EN.md) · [RU](docs/MCP-CONNECTOR-HYGIENE-RU.md) | MCP / connector zero-trace hygiene: Machine PATH strip, MSIX fake-fix trap, clean per-MCP `env`, Cyrillic PATH junctions, MCP log rotation. |
| [scripts/vpn-toggle.ps1](scripts/vpn-toggle.ps1) | Safe `On` / `Off` / `BackupPIA` handler with stale-handshake auto-restart, IFEO lifecycle, and Wi-Fi preservation on failure. |
| [scripts/vpn-watchdog.ps1](scripts/vpn-watchdog.ps1) | Smart S0/boot watchdog with anti-flapping Circuit-Breaker and `SleepKill` (`PT0S`). |
| [scripts/test-zero-leak-pktmon.ps1](scripts/test-zero-leak-pktmon.ps1) | Packet-level `pktmon` zero-leak proof + positive Wi-Fi control (JSON verdict). |
| [scripts/verify-installer-integrity.ps1](scripts/verify-installer-integrity.ps1) | Post-install Authenticode validation of every discovered `claude.exe` (MSIX + classic + Program Files) against the `Anthropic, PBC` signer — supply-chain diagnostic, JSON verdict, read-only, non-Admin. |
| [scripts/pre-launch-ip-guard.ps1](scripts/pre-launch-ip-guard.ps1) | Pre-launch independent IP probing sidecar — dot-sources `VPNGuard-Common.ps1`, calls `Get-CfTrace` through `$script:TunnelIp`, maps `Kind` into `PASS_*` / `WARN_*` / `FAIL_*` verdict, exits `0` / `2` / `3`; `Mode=Block|Warn|Report`; JSON schema `vpn-guard/pre-launch-ip-guard/v1` + log line under `%ProgramData%\VPN-Guard\`; read-only, non-Admin, closes the race between a tunnel drop and the next `vpn-watchdog.ps1` cycle. |
| [scripts/buttons/claude-cli-guarded.cmd](scripts/buttons/claude-cli-guarded.cmd) | Pre-launch guard wrapper for Claude Code CLI — runs `pre-launch-ip-guard.ps1 -Mode Block -Quiet` and only launches `claude` (via fresh `cmd.exe` window) on exit `0`; override non-standard install via env `CLAUDE_CLI_EXE`. Installed by `install.ps1` to `%ProgramData%\VPN-Guard\`, Desktop `.lnk` named "Claude Code (Guarded)". |
| [scripts/buttons/claude-desktop-guarded.cmd](scripts/buttons/claude-desktop-guarded.cmd) | Pre-launch guard wrapper for Claude Desktop (MSIX) — runs `pre-launch-ip-guard.ps1 -Mode Block -Quiet` and only invokes the registered `claude:` URI handler on exit `0`; fallback `shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`. Installed by `install.ps1` to `%ProgramData%\VPN-Guard\`, Desktop `.lnk` named "Claude Desktop (Guarded)". |
| [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md) | Wiring guide for the pre-launch IP guard — two Desktop shortcuts, `VPN-Guard-PreLaunchIpGuard` Scheduled Task (Logon + NetworkProfile 10000), `vpn-watchdog.ps1` baseline refresh, troubleshooting matrix, how to disable, known limitations. |
| [docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md) | Optional **Variant A** architectural isolation recipe — OpenWrt gateway VM (Private Virtual Switch + nftables fail-closed + VPN inside the gateway) + Windows 11 Pro Workspace Guest VM (Gen2, TPM 2.0, Private NIC only, en-US locale) running the kit's own `apply-os-hygiene.ps1` and `pre-launch-ip-guard.ps1` inside. Six phases, qemu-img conversion, troubleshooting matrix, known limits (Windows Home not supported, ~5-10% nested-virt CPU overhead). Docs only — no scripts in this preset. |
| [scripts/rollback.ps1](scripts/rollback.ps1) | Safe emergency rollback (releases IFEO pre-mutex, never aborts on mutex timeout, resets outbound Block, stops tunnel + `start=demand`, optional `-ResetDns`). |
| [scripts/clean-claude-state.ps1](scripts/clean-claude-state.ps1) | Owner-side device deprovisioning: quarantines (`Move-Item`, never `Remove-Item`) local Claude Code / Desktop state on this machine — dry-run default, SHA-256 manifest, opt-in Credential Manager + `mcpServers.time` surgery, `ValidateScript` on `-QuarantineRoot`, see **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)**. |
| [scripts/firewall-policy.ps1](scripts/firewall-policy.ps1) | WFP executor for `ProbeSyntax`, `LockTunnel`, `LockSetupPIA`, `AllowBackupPIA`, `Status`, `Remove` — called by `install.ps1` phase 7 and by the scheduled watchdog. |
| [scripts/register-tasks.ps1](scripts/register-tasks.ps1) | Registers the three Scheduled Tasks via XML (`VPN-Guard-Watchdog-Boot`, `-Watchdog`, `-SleepKill`), principal `S-1-5-18` (SYSTEM), full trigger coverage (Kernel-Power 42/506/507, Power-Troubleshooter 1, NetworkProfile 10000, Boot+Logon). |
| [scripts/ai-guard.ps1](scripts/ai-guard.ps1) | `SleepKill` action — called by the Kernel-Power 42/506 trigger to close AI apps on sleep. |
| [scripts/scrapers/net_route_cfg.example.py](scripts/scrapers/net_route_cfg.example.py) | Neutral `NET_ROUTE_URL` loader, `sanitize_child_path()`, fail-closed TCP check. |
| [scripts/scrapers/cloak-runner.example.py](scripts/scrapers/cloak-runner.example.py) | Neutral cloakbrowser-mcp runner (Chromium isolation flags, lock cleanup, `--self-test`). |
| [scripts/scrapers/scrapling-runner.example.py](scripts/scrapers/scrapling-runner.example.py) | Neutral Scrapling MCP runner (0.5.1+ `serve()` fix, `_redact_obj`, constructor/tool patches). |

---

## Disclaimer & License

This repository is intended solely for **technical network egress isolation, leak diagnostics, and traffic routing control** on hardware you own running Windows 10/11. It contains no instructions for CAPTCHA automation, payment manipulation, document forgery, or unlawful activity.

Released under the [MIT License](LICENSE).
