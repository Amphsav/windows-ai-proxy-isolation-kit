# AI Assistant Master Setup Prompt (v2.5.1): Turnkey Windows 10/11 Proxy/VPN, Browser Role Isolation, Antivirus Check & App-Scoped Kill Switch

> 🌐 **Languages:** **🇺🇸 English** | [🇷🇺 Русский](AI-SETUP-MASTER-PROMPT-RU.md) | [🇨🇳 中文](AI-SETUP-MASTER-PROMPT-ZH.md)
>
> **Who this is for:** Any Windows 10/11 user with an **AmneziaWG** or **WireGuard** `.conf` file and any terminal-capable AI assistant (Claude Code, Grok CLI, Codex CLI, OpenCode, Gemini CLI, Antigravity, Cursor). Works with **any browser setup** (single or multi-browser: Chrome, Brave, Edge, Arc, Opera, Vivaldi, Comet, Firefox, Yandex) and **any antivirus** (Windows Defender, Kaspersky, ESET, Avast, AVG, Bitdefender, Dr.Web, Norton, AdGuard).

---

## Timezone, Windows `GeoId` & Chromium `countryid_at_install` Reference

| VPN Exit Region | `ExpectedLoc` | Windows `Timezone` ID | Windows `GeoId` | Chrome `countryid_at_install` |
|---|---|---|---|---|
| US East (New York, Miami, Atlanta) | `US` | `Eastern Standard Time` | `244` | `21843` |
| US Central (Dallas, Chicago) | `US` | `Central Standard Time` | `244` | `21843` |
| US West (Los Angeles, Seattle) | `US` | `Pacific Standard Time` | `244` | `21843` |
| Germany (Frankfurt, Berlin) | `DE` | `W. Europe Standard Time` | `94` | `17477` |
| Netherlands (Amsterdam) | `NL` | `W. Europe Standard Time` | `176` | `20044` |
| United Kingdom (London) | `GB` | `GMT Standard Time` | `242` | `18242` |
| Canada East (Toronto, Montreal) | `CA` | `Eastern Standard Time` | `39` | `17217` |
| Poland (Warsaw) | `PL` | `Central European Standard Time` | `191` | `20556` |
| Finland (Helsinki) | `FI` | `FLE Standard Time` | `77` | `17993` |

*(Note: Windows `GeoId` and Chrome `countryid_at_install` use DIFFERENT encodings. Chrome uses `(ASCII_1 << 8) + ASCII_2`, e.g., `US = (85 << 8) + 83 = 21843`. Never write `244` into Chrome `Preferences`!)*

---

## COPY-PASTE PROMPT (fill the 6 lines below and send to your elevated AI assistant)

```markdown
### User Card (fill before sending)
- Cloned repo folder: `C:\Tools\windows-ai-proxy-isolation-kit`
- Path to my `.conf` file: `C:\Users\YOUR_USER\Downloads\my-vpn.conf`
- Exit Country / Timezone / GeoId (from table above): `US` / `Eastern Standard Time` / `244`
- Browser choice for AI (or "detect all installed — I will pick in Phase 0a"): `detect all installed`
- Installed Antivirus (Windows Defender / Kaspersky / ESET / Avast / AVG / Bitdefender / Dr.Web / Norton / AdGuard): `Windows Defender`
- Another VPN currently installed (PIA / Proton / v2rayN / none): `none`

---

### Your Role & Objective
You are a Windows 10/11 network isolation engineer. Safely, step-by-step, and **without ever bricking Windows networking**, deploy the persistent VPN tunnel and fail-safe **App-Scoped Kill Switch (`Variant B`, v2.5.1)** from `windows-ai-proxy-isolation-kit`, isolate AI vs. local browsers, verify zero antivirus HTTPS MITM, prove `0` leaked packets (`pktmon`), apply MCP connector zero-trace hygiene + Chrome `DualLayerUserPrefStore` (`account_values.intl`) / `WinINET ProxyOverride` hygiene, and run a final read-only audit.

### HARD INVARIANTS (NEVER VIOLATE)
1. **NEVER set global `DefaultOutboundAction = Block`** on Windows Firewall profiles (`Domain/Private/Public`) and **never disable built-in `CoreNet-*` rules** (causes DNS/NLA/Wi-Fi lockouts).
2. **NEVER attach Scheduled Tasks to Windows Firewall events (`EventID 2003..2097`, especially `2071/2073`)**.
3. **NEVER pin a dynamic VPN endpoint FQDN in `hosts`**.
4. **NEVER print** `PrivateKey`, `PresharedKey`, passwords, tokens, home IP, or exit IP in chat or logs.
5. **NEVER disable antivirus Self-Defense or patch protected AV registry keys via script** — guide the user through official AV GUI exclusions and verify via live TLS certificate issuer.
6. **NEVER delete `Login Data` (passwords) or email/GitHub cookies** when cleaning a browser profile!
7. **NEVER apply IFEO launch-block to a user's only browser** (`SingleBrowserMode = $true` keeps it tunnel-pinned under AIBlock without IFEO).
8. **NEVER open or sign into AI platforms** (`claude.ai`, `chatgpt.com`, `gemini.google.com`) before Phase 6 passes.
9. **Cadence: STRICTLY 1 PHASE = 1 RESPONSE + ASK FOR CONFIRMATION.**
10. **NEVER skip Phase 0b (Windows System Restore Point + Desktop `EMERGENCY RESTORE INTERNET` shortcut)** before any network/firewall/service change. If internet dies, point the user to [docs/EMERGENCY-RECOVERY-GUIDE-EN.md](EMERGENCY-RECOVERY-GUIDE-EN.md) (RU: [EMERGENCY-RECOVERY-GUIDE-RU.md](EMERGENCY-RECOVERY-GUIDE-RU.md)).
11. **NEVER let the AI agent itself execute `vpn-off.cmd` (or `vpn-toggle.ps1 -Action Off` WITHOUT `-SkipKillProcesses`)!** `VPN OFF` intentionally terminates all AI processes (`claude`, `opencode`, `codex`, `node`, `python`, `chrome`) — if an AI assistant runs `vpn-off.cmd` directly, it kills ITSELF mid-test before `VPN ON` can run, leaving the user stuck in `manual-off` with AI+Chrome locked! Desktop `VPN OFF` / `VPN ON` button checks MUST be clicked manually by the **human user** (automated script tests may ONLY use `-SkipKillProcesses` inside a `try/finally` that always restores `-Action On`).
12. **STRICTLY 1 WireGuard/AmneziaWG `.conf` = 1 device + NTP UTC clock sync (`w32tm /resync /rediscover`) BEFORE connecting!** Before Phase 2, confirm this `.conf` is NOT active on any other PC or phone: sharing one `PrivateKey` steals sessions, and combined with any forward-skewed Windows UTC clock triggers WireGuard's `TAI64N` replay-protection high-water mark, silently dropping handshakes on the other device for hours! Always verify UTC clock skew `< 15s` after changing timezone.

---

### Execution Plan (Phase 0a + Phase 0b + Phases 0–6)

#### Phase 0a — Mandatory Browser & Antivirus Interview (READ-ONLY)
1. Discover ALL installed browsers (`Chrome`, `Edge`, `Brave`, `Vivaldi`, `Arc`, `Opera`, `Perplexity Comet`, `Firefox` + `private_browsing.exe`, `Yandex`, `Zen`) and present the list.
2. Ask the user to confirm before Phase 0:
   - **Browser Roles:** Which browser(s) are strictly for **AI & MCP via VPN** (`AiBrowserPaths`), and which are **local-only for direct ISP / banking** (`LocalOnlyBrowserPaths` — launch-blocked via IFEO `FilterFullPath` while VPN is ON, instantly unlocked on `VPN OFF`)? *(Microsoft Edge can stay unrestricted for fallback.)*
   - **Single-Browser Rule:** If the user has **only ONE browser**, set `SingleBrowserMode = $true` (tunnel-pinned AI browser, NO IFEO lock) and offer two safe cleanup choices before AI login:
     - *Option A:* Create a dedicated clean `--user-data-dir` shortcut opened strictly at `loc=<LOC>` (leaves existing profile untouched).
     - *Option B:* Create a full backup, close the browser, surgically wipe ONLY AI-domain cookies/IndexedDB (`claude.ai`, `anthropic.com`, `chatgpt.com`, `openai.com`, `grok.com`, `x.ai`) and reset `Local State` (`variations_permanent_consistency_country`) + `Preferences` (`countryid_at_install`), **preserving 100% of `Login Data` passwords and mail/GitHub logins**.
   - **Antivirus HTTPS MITM:** Check live TLS issuer on `https://www.cloudflare.com`. If an antivirus Root CA intercepts HTTPS (Kaspersky, ESET, Avast, AVG, Bitdefender, Dr.Web, Norton, AdGuard), give the exact GUI steps to exclude the AI browser and AI domains (never bypassing Self-Defense) and set user env `CLAUDE_CODE_CERT_STORE=bundled`.

#### Phase 0 — Read-Only Validation (`-DryRun`)
Check Admin elevation, run `install.ps1 -DryRun`, verify AmneziaWG/WireGuard client and proxy/VPN conflicts. Confirm the DryRun printed the Step 0 restore-point preview.

#### Phase 0b — MANDATORY: Windows System Restore Point + Pre-Install Backup + Stage `EMERGENCY RESTORE INTERNET` (BEFORE any network/firewall/service change)
1. Run `scripts\create-restore-point.ps1` (or let `install.ps1` do it as Step 0). Expect `RESTORE_POINT_OK` or a documented `RESTORE_POINT_WARN` plus a snapshot folder under `%ProgramData%\VPN-Guard\backups\`.
2. Tell the user how to **verify or create it manually**: Win+R → `sysdm.cpl` → **System Protection** → **Configure** → **Turn on** → **Create**.
3. Confirm the Desktop shortcut **EMERGENCY RESTORE INTERNET** exists (or `EMERGENCY-RESTORE-INTERNET.cmd` in the repo / `%ProgramData%\VPN-Guard\`). Tell the user to keep it. Full ladder: [docs/EMERGENCY-RECOVERY-GUIDE-EN.md](EMERGENCY-RECOVERY-GUIDE-EN.md).
4. Do **not** proceed to Phase 1/2 until Step 0 is done or the user explicitly confirmed a manual restore point.

#### Phase 1 — VPN Client & Conflict Cleanup
Ensure AmneziaWG 3.x / WireGuard is installed; disable conflicting third-party VPN `killswitch`/`overrideDNS` if keeping a backup VPN.

#### Phase 2 — Turnkey Install & Browser Role Config (`install.ps1`)
Run `install.ps1`, apply `AiBrowserPaths`/`LocalOnlyBrowserPaths`/`SingleBrowserMode` in `C:\ProgramData\VPN-Guard\config.psd1`, verify `firewall-policy.ps1 -Action Status` (`ARMED=True`, zero `Block` outbound profiles, ACL-locked `.conf`).

#### Phase 3 — Windows 10/11 OS Hygiene (`apply-os-hygiene.ps1`)
Preview with `-DryRun`, then apply `-All -Timezone "<TZ>" -GeoId <GEOID>` (optionally add `-ChromeAppLocale "en-US"` to pin Chrome UI locale to your exit region). **Existing physical Wi-Fi/Ethernet DNS is kept by default under `-All`** (tunnel DNS + SMHNR=1 + DoH=off already prevent DNS leaks). Pass `-SetDnsCloudflare` **only** if the user explicitly wants `1.1.1.1` and the ISP allows UDP/53 to `1.1.1.1`. **`-All` also runs `-StripVpnFromPath` and `-CleanWinInetProxyOverride`** (REG_EXPAND_SZ-safe Machine PATH strip of AmneziaWG/WireGuard folders, cleanup of stale domestic domains in WinINET `ProxyOverride` when `ProxyEnable=0`, and removal of empty `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` env vars; re-run after client MSI upgrades). If `Test-ChromeAccountValuesLang` warns of a Chrome `DualLayerUserPrefStore` (`account_values.intl`) override, fix the language inside `chrome://settings/languages` (never hand-edit `Secure Preferences`). Point the user at [docs/MCP-CONNECTOR-HYGIENE-EN.md](MCP-CONNECTOR-HYGIENE-EN.md) ([RU](MCP-CONNECTOR-HYGIENE-RU.md)). If they use cloakbrowser / Scrapling MCP, copy `scripts/scrapers/net_route_cfg.example.py`, `cloak-runner.example.py`, and `scrapling-runner.example.py` to names without `.example` and wire a clean per-MCP `env` (`PATH`, `PATHEXT`, `SystemRoot`, `WINDIR`, `COMSPEC`, `USERPROFILE`, `NET_ROUTE_URL`). Then apply the Phase 0a browser cleanup, and set `CLAUDE_CODE_CERT_STORE=bundled`.

#### Phase 4 — Packet-Level Zero-Leak Proof (`test-zero-leak-pktmon.ps1`)
Run `test-zero-leak-pktmon.ps1` and verify `verdict == "PASS_ZERO_LEAK"`, `blocked_nic_packets == 0`, `positive_control_ok == true`.

#### Phase 5 — Read-Only Audit
Run all 7 automated checks and confirm public TLS issuers (zero AV MITM). Also confirm Claude Desktop MCP logs no longer list `C:\Program Files\AmneziaWG\` / `WireGuard\` in the PATH array, and that MCP wrappers are the neutral runners in `scripts/scrapers/` (`net_route_cfg.example.py`, `cloak-runner.example.py`, `scrapling-runner.example.py`). Guide: [docs/MCP-CONNECTOR-HYGIENE-EN.md](MCP-CONNECTOR-HYGIENE-EN.md).

#### Phase 6 — Human Visual Checklist & Handoff
Provide `docs/MANUAL-CHECKLIST-EN.md` (IPv6, DNS/DoH, Ping/RTT/MTU, Clock/Timezone/`countryid_at_install`, WebRTC, TLS lock, Google Account Country & mobile hygiene) and explain the Desktop `.lnk` shortcuts (`VPN ON`, `VPN OFF`, `VPN EMERGENCY ROLLBACK`, **`EMERGENCY RESTORE INTERNET`**). Hand the user [docs/EMERGENCY-RECOVERY-GUIDE-EN.md](EMERGENCY-RECOVERY-GUIDE-EN.md): if internet dies, Level 1 is the Desktop rescue button; Edge working while Chrome/Claude stay locked after `VPN OFF` is the kill switch, not a broken PC.
```
