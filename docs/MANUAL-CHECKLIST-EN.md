# Comprehensive Manual PC Verification Checklist Before Signing Into AI Platforms (v2.5.1 — Plain-Language Human Guide)

> 🌐 **Languages:** **🇺🇸 English** | [🇷🇺 Русский](MANUAL-CHECKLIST-RU.md) | [🇨🇳 中文](MANUAL-CHECKLIST-ZH.md)
>
> **Why this matters:** Scripts validate Windows configuration internally, while these 7 visual checks show you **exactly what Cloudflare, Claude, ChatGPT/Codex, Gemini, and Grok see** from your browser. Takes 3–5 minutes.

---

## Step 1. IPv6 — The #1 Silent Leak Path (30 sec)
Even when IPv4 routes through a VPN, Windows/browsers using *Happy Eyeballs* can race out over your ISP's native IPv6 in 50 ms.

1. Press **`Win + R`** → type `ncpa.cpl` → **Enter**.
2. Right-click your **physical** adapter (**`Wi-Fi`** or **`Ethernet`**, NOT the VPN tunnel!) → **Properties**:
   - **Internet Protocol Version 6 (TCP/IPv6):** must be **UNCHECKED**. *(Do NOT set `DisabledComponents=0xFF` globally — it breaks `::1` localhost and local MCP servers!)*
3. Open `https://test-ipv6.com/` and `https://ipleak.net/` in your **AI browser**:
   - 🟢 **GREEN:** `No IPv6 address detected` / `IPv6: Not detected / Unreachable` (`0/10`).
   - 🔴 **RED:** Any native ISP IPv6 appears → re-run `apply-os-hygiene.ps1 -All` to disable `ms_tcpip6` on physical NICs and disable Teredo/6to4/ISATAP.

---

## Step 2. DNS, DoH & EDNS Client Subnet (45 sec)
Browser-built-in DNS-over-HTTPS (DoH) or Windows parallel DNS (SMHNR) can leak your home ISP resolver.

1. Inspect browser policies:
   - Chrome: `chrome://policy` → **`DnsOverHttpsMode = off`**, **`WebRtcIPHandling = disable_non_proxied_udp`**, NO leftover `ProxyMode = fixed_servers` (`127.0.0.1:xxxx`).
   - Edge: `edge://policy` → **`DnsOverHttpsMode = off`**, **`WebRtcLocalhostIpHandling = disable_non_proxied_udp`**.
2. Open `https://ipleak.net/` and `https://dnsleaktest.com/` (**Extended test**):
   - 🟢 **GREEN:** DNS servers belong ONLY to your VPN exit ISP or Cloudflare (`1.1.1.1`) in the exit country.
   - 🔴 **RED:** Your home ISP appears OR `Google LLC` (`8.8.8.8` forwards EDNS Client Subnet — use your tunnel DNS or `1.1.1.1` instead).
3. *(Laptop tip: use `-UseDhcpWifiDns` so hotel captive portals & mobile hotspots always work while your tunnel `.conf` enforces clean DNS when active.)*

---

## Step 3. Ping, TCP RTT, Jitter, MTU 1420, TTL & JA4T — Real Signals vs. Myths

| Signal | Real Risk or Myth? | Practical Check |
|---|---|---|
| **ICMP Ping (`ping 1.1.1.1`)** | ⚪ **Myth** — AI platforms never see ICMP pings to third-party servers. | No need to tweak or block ping. |
| **TCP RTT & Jitter** | 🟡 **Weak signal** — 120–250 ms cross-ocean RTT alone does not cause bans; anti-fraud looks for unnaturally flat datacenter patterns. | Use a **dedicated 1-to-1 residential ISP exit IP**, not shared datacenter VPS IPs. |
| **MTU `1420` / MSS `~1380`** | 🟡 **Secondary trait** — Standard WireGuard overhead is 60 bytes (`1500 − 60 = 1420`). Broken PMTU causes stalled pages, not geo-bans. | Heavy pages load smoothly in Chrome without hanging → 🟢 **GREEN**. |
| **TTL / Hop Count** | 🟡 **Weak signal** — Windows default TTL is `128`; spoofing TTL manually creates a bigger anomaly. | Leave Windows default TTL untouched. |
| **QUIC / HTTP3 (UDP/443)** | 🟢 On a full **L3 tunnel** (AmneziaWG/WireGuard), UDP/443 goes inside the tunnel — **keep QUIC enabled**. *(Only disable QUIC on HTTP/SOCKS5 proxies.)* | Leave QUIC at default. |
| **JA4 / JA4T (TLS + TCP fingerprint)** | 🔴 **REAL strong signal!** Broken by antivirus HTTPS MITM and "anti-detect" spoofing extensions. | Stock Chrome (no anti-detect plugins) + clean public TLS issuer (Step 6) → 🟢 **GREEN**. |

---

## Step 4. Clock Skew (NTP), Timezone, Language, `GeoId` & Location (45 sec)
1. Open `https://time.is/` in your AI browser:
   - 🟢 **GREEN:** Clock drift `< 2` seconds and timezone matches your exit region (e.g., `America/New_York` for US East).
2. In Windows (`Win + I` → **Time & language** → **Date & time**):
   - *Set time zone automatically:* **OFF** (`tzautoupdate` disabled).
   - *Set time automatically:* **ON** (`W32Time` running).
   - **Privacy & security → Location:** **OFF** (blocks Wi-Fi BSSID triangulation).
3. In `chrome://settings/languages` and `https://httpbin.org/headers`:
   - Top language matches exit country (e.g., `English (United States)` `en-US`) → 🟢 **GREEN**. *(Having a secondary keyboard layout installed in Windows is normal and not a ban signal.)*
   - **Chrome `DualLayerUserPrefStore` trap (`v2.5.0+`):** when signed into Google in Chrome, cloud-synced `account_values.intl.accept_languages` can silently override local `Preferences.intl`! Verify the live `Accept-Language` header at `https://httpbin.org/headers` and optionally pin UI locale via `apply-os-hygiene.ps1 -ChromeAppLocale "en-US"` (`ApplicationLocaleValue`).
   - **WinINET `ProxyOverride`:** confirm no stale domestic domains remain in `Internet Settings\ProxyOverride` (automatically cleaned in `v2.5.1` under `apply-os-hygiene.ps1 -All` via `-CleanWinInetProxyOverride`).

---

## Step 5. Hidden Browser Markers, WebRTC, Cookies & Local-Browser Lock (1 min)
1. **WebRTC:** Open `https://browserleaks.com/webrtc` → 🟢 **GREEN:** **`No Leak`** (Local/Public WebRTC IP fields empty).
2. **Hidden Chromium Markers (`Local State` + `Preferences`) — missed by 99% of guides!**
   - If Chrome/Brave ever ran on your home IP, `User Data\Local State` keeps `variations_permanent_consistency_country = ["...", "<home>"]`, and `Preferences` stores `countryid_at_install` (2-char ASCII integer: `US = 21843`, `DE = 17477`, `NL = 20044`, `GB = 18242`, `CA = 17217`, `PL = 20556` — different from Windows `GeoId`!).
   - 🟢 **GREEN:** Either use a dedicated clean `--user-data-dir` initialized at `loc=<EXIT>`, OR surgically reset `Local State` + `countryid_at_install` + AI-only cookies/IndexedDB (`claude.ai`, `anthropic.com`, `chatgpt.com`, `openai.com`, `grok.com`, `x.ai`) while **preserving 100% of `Login Data` passwords and mail/GitHub cookies**.
   - **Single-browser users:** Always complete this cleanup BEFORE signing into any AI platform.
3. **Local-only browser launch lock (IFEO):**
   - While VPN is ON, clicking a configured local-only browser (e.g., Firefox/Yandex) shows the friendly `"Proxy ON"` notice and refuses to launch; clicking `VPN OFF` unlocks it immediately → 🟢 **GREEN**.

---

## Step 6. Antivirus HTTPS MITM — TLS Lock Check (30 sec)
Antivirus HTTPS inspection replaces the site certificate with its own Root CA and breaks Chrome's TLS `JA4` fingerprint!

1. Open `https://claude.ai` (no login needed) → click the **lock / site settings icon** → **Connection is secure** → **Certificate is valid** → **Issued By**:
   - 🟢 **GREEN:** Public CA — **`Let's Encrypt`**, **`Google Trust Services`**, **`Cloudflare`**, **`DigiCert`**, **`Sectigo`**.
   - 🔴 **RED:** Antivirus Root CA (`Kaspersky`, `ESET`, `Avast`, `AVG`, `Bitdefender`, `Dr.Web`, `Norton`, `AdGuard`)!
2. **If RED:** Add your AI browser and AI domains (`claude.ai`, `anthropic.com`, `chatgpt.com`, `openai.com`, `gemini.google.com`, `x.ai`, `grok.com`) to your antivirus's **Encrypted Connections / HTTPS Scanning Exclusions** in its official GUI (also disable script injection in Kaspersky). Windows Defender does NOT intercept HTTPS.
3. **For CLI tools (Claude Code / Node):** Set user environment variable `CLAUDE_CODE_CERT_STORE=bundled` and ensure `NODE_USE_SYSTEM_CA` is NOT `1`.

---

## Step 7. Google Account Country, Mobile Device & Honest Tier 4 Boundaries (30 sec)
1. Open `https://policies.google.com/terms` → 🟢 **GREEN:** **Country version** matches your exit country (critical for Gemini / Antigravity).
2. **Mobile & Chrome Sync:** Do NOT run the same AI session simultaneously on a phone on home Wi-Fi, and keep Chrome Sync off for your isolated AI profile.
3. **Tier 4 limits:** Network hygiene does not change payment card country, prior account history, or KYC checks. For heavy CLI workloads, prefer official cloud APIs (AWS Bedrock / Google Vertex AI).
