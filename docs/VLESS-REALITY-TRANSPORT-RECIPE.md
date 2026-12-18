# VLESS + REALITY (sing-box) transport recipe — Windows 10/11

> **When to use this instead of AmneziaWG / WireGuard:** your mobile ISP (notably **A1** and **МТС** in Belarus,
> and some Russian regional carriers) throttles or blackholes WireGuard handshakes on UDP during evening peak hours.
> Standard WireGuard shows as `AmneziaWG obfuscation = $false` in `install.ps1 -DryRun`, and even AmneziaWG v3.1
> obfuscation (which this kit already supports — see T-41 / PR #4) does not always survive the heaviest DPI.
> **VLESS + REALITY + XTLS-Vision over TCP/443** mimics a real TLS-1.3 handshake to a popular HTTPS site and is the
> current gold standard for DPI resistance in both Russia and Belarus (verified against the main field report §3.3,
> December 2026).
>
> The kit still gives you the same defences on top of sing-box as on top of WireGuard: watchdog, App-Scoped Kill
> Switch, zero-leak pktmon proof, IFEO local-browser lockout, OS hygiene — nothing here replaces those.

**Status:** MVP (T-07). Verified against sing-box 1.14.9 released 2026-12-11 (https://sing-box.sagernet.org/).
**You still need:** a VPS that already runs a VLESS + REALITY server (XTLS-Vision flow). The kit does NOT
configure a server for you — only the Windows client side.

---

## Step 1 — Have a VLESS + REALITY server ready

You (or your VPS admin) must already have a VLESS inbound on port 443 with REALITY enabled, XTLS-Vision flow, and a
plausible camouflage SNI (for example `www.microsoft.com`, `www.cloudflare.com`, `www.icloud.com` — pick one that your
ISP would never block, and that supports TLS-1.3 + H2). You will need the following values from the server:

- Server public IP (`SERVER_IP`) and port (443 is the point).
- The user UUID (`UUID`).
- The REALITY **public key** (`PUBLIC_KEY`) — note this is the *public* key; the private key stays on the server.
- The REALITY **short_id** (`SHORT_ID`, 0-16 hex chars).
- The REALITY **server_name** (`SNI`) — the camouflage hostname chosen on the server.

If you do not have a server yet, see upstream guides (not maintained here): https://github.com/XTLS/REALITY,
https://www.jamesflare.com/vless-tcp-reality-xtls-utls-xudp/ (2026-12), https://github.com/233boy/sing-box,
https://github.com/fscarmen/sing-box.

---

## Step 2 — Install sing-box 1.14.9+ on Windows

**Option A — winget (recommended, keeps you updated):**

```powershell
winget install --id SagerNet.sing-box
```

This installs `sing-box.exe` on `PATH`. Verify:

```powershell
sing-box version
```

Expect `sing-box version 1.14.9` or newer.

**Option B — manual download** (if winget is unavailable or you want a specific build):

1. Open https://github.com/SagerNet/sing-box/releases.
2. Download `sing-box-1.14.9-windows-amd64.zip` (or the current stable).
3. Extract it to `C:\Program Files\sing-box\` (the folder where this kit's auto-detect also looks first).
4. Open an elevated PowerShell and confirm:
   ```powershell
   & 'C:\Program Files\sing-box\sing-box.exe' version
   ```

---

## Step 3 — Write the client `config.json`

Save the file as `C:\Program Files\sing-box\config.json` (or wherever you point the service at in step 4). Replace
every `<PLACEHOLDER>` with the server values from step 1. The `interface_name` becomes the Wintun adapter you will
tell the kit about in `-TunnelName`.

```json
{
  "log": { "level": "warn", "timestamp": true },
  "dns": {
    "servers": [
      { "tag": "google", "address": "tls://8.8.8.8" },
      { "tag": "local",  "address": "223.5.5.5", "detour": "direct-out" }
    ],
    "rules": [
      { "domain_suffix": [".cn"], "server": "local" }
    ],
    "strategy": "ipv4_only"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "sing-box-tun",
      "address": ["10.100.0.2/30"],
      "mtu": 1400,
      "auto_route": true,
      "strict_route": true,
      "stack": "system",
      "sniff": true
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-out",
      "server": "<SERVER_IP>",
      "server_port": 443,
      "uuid": "<UUID>",
      "flow": "xtls-rprx-vision",
      "packet_encoding": "xudp",
      "tls": {
        "enabled": true,
        "server_name": "<SNI>",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": {
          "enabled": true,
          "public_key": "<PUBLIC_KEY>",
          "short_id": "<SHORT_ID>"
        }
      }
    },
    { "type": "direct", "tag": "direct-out" }
  ],
  "route": {
    "auto_detect_interface": true,
    "final": "vless-out",
    "rules": [
      { "ip_cidr": ["<SERVER_IP>/32"], "outbound": "direct-out" },
      { "protocol": "dns", "outbound": "direct-out" }
    ]
  }
}
```

**Why these fields:**

- `interface_name = "sing-box-tun"` — Wintun adapter name the kit will reference as `-TunnelName sing-box-tun`.
- `address = ["10.100.0.2/30"]` — client-side tun IP; this is also the value that goes into the stub `.conf` in step 5
  so the kit's WFP allow rule binds the right address. sing-box 1.12+ switched the tun inbound to a unified `address`
  array; pre-1.12 split `ipv4_address`/`ipv6_address` no longer works.
- `flow = "xtls-rprx-vision"` + `packet_encoding = "xudp"` — Vision anti-replay and XUDP for UDP-over-TCP inside the
  tunnel (needed for WebRTC, QUIC-over-TLS fallback).
- `utls.fingerprint = "chrome"` — the ClientHello looks like a current Chrome (verified by `tls.peet.ws/api/all`
  during the T-43 JA4 self-check in `scripts/test-zero-leak-pktmon.ps1`).
- The `route.rules` entry with `<SERVER_IP>/32 → direct-out` prevents a routing loop (the sing-box client must reach
  the VPS *outside* its own tunnel). A missing rule here is the #1 cause of "no traffic" complaints.

Validate the file before registering the service — sing-box fails loudly on syntax errors:

```powershell
& 'C:\Program Files\sing-box\sing-box.exe' check -c 'C:\Program Files\sing-box\config.json'
```

Expect no output (success).

---

## Step 4 — Register sing-box as a Windows service

In an **elevated** PowerShell:

```powershell
# From the folder that holds your config.json (or pass -c <full-path> if you keep it elsewhere)
cd 'C:\Program Files\sing-box'
& .\sing-box.exe service install -c 'C:\Program Files\sing-box\config.json'
Start-Service sing-box
Get-Service sing-box    # expect: Status Running
```

The default service name is `sing-box`. If you (or a tool you used) registered it under another name (for example
`sing-box-service`, `sing-box-extended`, or anything a manager like WinSW inserted), you must tell this kit about it
by setting `TunnelService = '<your-service-name>'` in `C:\ProgramData\VPN-Guard\config.psd1` AFTER `install.ps1`
creates it.

Verify the Wintun adapter came up with the right IP:

```powershell
Get-NetAdapter -Name 'sing-box-tun' | Select-Object Name,InterfaceDescription,Status
Get-NetIPAddress -InterfaceAlias 'sing-box-tun' -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength
# Expect: Status=Up, IPAddress=10.100.0.2 (or whatever you set in config.json)
```

Sanity-check that web traffic actually goes through the tunnel:

```powershell
Invoke-RestMethod 'https://www.cloudflare.com/cdn-cgi/trace'
# Look at loc=<country> and ip=<SERVER_IP or carrier-NAT>; must NOT be your ISP's IP.
```

---

## Step 5 — Write a stub `.conf` for the kit's WFP binding

`install.ps1` historically expects a WireGuard / AmneziaWG `.conf` file to read the tunnel IP from. For the `SingBox`
backend that file is a stub that only supplies `[Interface] Address` (so the kill switch allows the right IP) plus
the WG header fields the parser requires. **None of its values are used to configure sing-box itself** — sing-box
reads its own JSON. Save as `C:\Users\you\sing-box-tun.conf`:

```ini
[Interface]
Address = 10.100.0.2/30
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Endpoint = 127.0.0.1:1
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

The `Address` MUST match the `address` from `config.json` (the kit's WFP rules bind to that IP). The dummy keys and
endpoint satisfy `install.ps1`'s "valid-looking WireGuard config" sanity check; they are never used by anything.

---

## Step 6 — Run the kit installer with `-TunnelClient SingBox`

Elevated PowerShell, from the repo root:

```powershell
# Dry-run first (no system changes)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\Users\you\sing-box-tun.conf" `
  -ExpectedLoc US `
  -TunnelName sing-box-tun `
  -TunnelClient SingBox `
  -DryRun

# Live install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\Users\you\sing-box-tun.conf" `
  -ExpectedLoc US `
  -TunnelName sing-box-tun `
  -TunnelClient SingBox
```

Expected output for the live run:

- `CONF_CHECK: TunnelIp=10.100.0.2 ...` (reads from the stub .conf).
- `CLIENT_RESOLVED: SingBox | Service=sing-box | TargetDir=C:\ProgramData\VPN-Guard`.
- `TUNNEL_SERVICE_RUNNING: sing-box` (because step 4 already started it; install.ps1 does NOT call
  `/installtunnelservice` for SingBox).
- `EXIT_VERIFIED: loc=US ip=<SERVER_IP>` after the 35-second verification window.
- `INSTALL_COMPLETE_OK`.

Then continue with the usual Phase 3 / Phase 4 steps from the main README:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
  -All -Timezone "Eastern Standard Time" -GeoId 244
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
```

`test-zero-leak-pktmon.ps1` captures on the physical NIC and the Wintun adapter; it does not care whether the
tunnel is AmneziaWG or sing-box, only that `0` packets leak outside it.

---

## Step 7 — Watchdog, kill switch, zero-leak

Once `INSTALL_COMPLETE_OK` prints, the kit's protections run on top of sing-box the same way they run on top of
AmneziaWG / WireGuard:

- **Watchdog** (`vpn-watchdog.ps1`) — restarts the `sing-box` service on sleep / network profile change / stale
  handshake. The handshake-age check (`Get-HandshakeAgeSeconds`) uses `wg show` syntax and will return `$null` for a
  sing-box service — the watchdog treats `$null` as "no WireGuard CLI handshake data" and falls back to its 300-second
  calendar restart trigger, which is enough to recover a dead sing-box service.
- **Kill switch** (`firewall-policy.ps1 -Action LockTunnel`) — binds AI apps strictly to the TunnelIp from step 5.
  If sing-box dies, those apps get `EACCES / 10013` instantly.
- **Zero-leak** (`test-zero-leak-pktmon.ps1`) — verifies `0` packets from AI binaries leave the physical NIC while
  Wi-Fi stays alive. T-43 JA4 self-check (merged PR #21, 2026-12-18) runs BEFORE the tunnel toggle so it reflects the
  user's normal TLS stack, not sing-box's.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `install.ps1` exits `SingBox requested but sing-box.exe was not found` | winget install failed or extraction path was wrong | re-run `winget install --id SagerNet.sing-box` or verify `C:\Program Files\sing-box\sing-box.exe` exists |
| `Windows service "sing-box" is not installed` | step 4 was skipped or registered under a different name | run `sing-box service install`; or set `TunnelService = '<your-name>'` in `C:\ProgramData\VPN-Guard\config.psd1` |
| `Failed to start sing-box service` | `config.json` syntax error or REALITY handshake rejected | run `sing-box check -c <path>`; verify PUBLIC_KEY / SHORT_ID / SNI match the server; check Event Viewer → Applications |
| `Get-NetAdapter -Name 'sing-box-tun'` — Not found | sing-box did not create the adapter (TUN permission error, Wintun driver missing) | reboot once; verify Windows Terminal is elevated; `wintun.dll` ships with sing-box 1.14.x |
| `EXIT_VERIFICATION_FAILED` with no trace | routing loop (tunnel tries to reach the server through itself), missing `<SERVER_IP>/32 → direct-out` rule | add the direct route in `config.json → route.rules`, restart the service |
| `reality verification failed` in logs | server runs Xray-core v26.9.8+ which requires X25519MLKEM768 key share | upgrade sing-box to latest 1.14.x or downgrade the server to v26.9.7; tracked upstream in SagerNet/sing-box#4520 |

---

## Known limits of this MVP

- **No XHTTP support** — XHTTP transport lives only in Xray-core (v26.2.6+), not in sing-box. For XHTTP consider
  Throne (sing-box + Xray + Qt) or a separate Xray service; the kit will treat either as `SingBox` if the Windows
  service is named `sing-box`, but XHTTP-specific config stays entirely in the user's JSON.
- **No automatic rollback of sing-box** — `scripts/rollback.ps1` only removes `VPN-Guard-*` firewall rules and the
  AWG/WG tunnel service it installed. To uninstall sing-box itself, run
  `sc stop sing-box; sc delete sing-box; winget uninstall SagerNet.sing-box` in an elevated prompt.
- **One transport at a time** — the kit cannot run AmneziaWG and sing-box simultaneously; `-TunnelClient SingBox`
  expects the WG/AWG tunnel services to be absent (or at least stopped and uninstalled).

---

## Sources (dated, December 2026)

- sing-box 1.14.9 release — https://sing-box.sagernet.org/ (stable 2026-12-11)
- sing-box releases — https://github.com/SagerNet/sing-box/releases
- Main field report §3.3 (DPI table for A1 / МТС / life:) — `D:\AI_Projects\Proxy\For AI\Настройка Claude на Windows-20261217-0258.md`
- REALITY spec — https://github.com/XTLS/REALITY
- VLESS + REALITY + Vision walkthrough — https://www.jamesflare.com/vless-tcp-reality-xtls-utls-xudp/ (2026-12)
- REALITY camouflage rationale (Lantern corpus) — https://corpus.lantern.io/defenses/reality/
- Upstream Xray-core key-share change breaking old sing-box clients — https://github.com/SagerNet/sing-box/issues/4520

Re-verify these quarterly: the sing-box JSON schema has shifted twice during 2026 (1.12 unified the tun `address`
array; 1.14 made DNS hijack the TUN default), and REALITY key-share compatibility can drift when either side
updates.
