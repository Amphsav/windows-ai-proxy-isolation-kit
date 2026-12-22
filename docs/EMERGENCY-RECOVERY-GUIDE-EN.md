# Emergency Recovery Guide (English) — VPN-Guard v2.4

If the PC “has no internet at all” after installing or using this kit, follow the ladder below **from the top**. Most cases are recovered in one click. Keep this page (or a photo of Level 2) on your phone.

Related files: [`EMERGENCY-RESTORE-INTERNET.cmd`](../EMERGENCY-RESTORE-INTERNET.cmd), [`scripts/create-restore-point.ps1`](../scripts/create-restore-point.ps1), [`scripts/emergency-restore-internet.ps1`](../scripts/emergency-restore-internet.ps1).

---

## MANDATORY Step 0 (before any install)

Do this **before** `install.ps1` touches the tunnel, firewall, or services.

### Automatic (recommended)

From an **elevated** PowerShell in the cloned repo:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\create-restore-point.ps1
```

`install.ps1` runs this as Step 0 unless you pass `-SkipRestorePoint`. You should see a line starting with `RESTORE_POINT_OK` (or `RESTORE_POINT_WARN` plus a snapshot folder if System Restore is disabled on a VM).

### Manual (about 30 seconds)

1. Press **Win+R**, type `sysdm.cpl`, press Enter.
2. Open the **System Protection** tab.
3. Select the system drive (usually `C:`), click **Configure**.
4. Choose **Turn on system protection**, set disk usage (5–10% is enough), click **OK**.
5. Click **Create**, type a name such as `VPN-Guard before install`, click **Create**.

Also keep a copy of `EMERGENCY-RESTORE-INTERNET.cmd` (or the Desktop shortcut **EMERGENCY RESTORE INTERNET**) ready. `install.ps1` copies it to `%ProgramData%\VPN-Guard\` and the Desktop **before** it arms any firewall rule.

> **Important (BitLocker & Windows SmartScreen):**
> - If your Windows 11 PC has **BitLocker / Device Encryption** enabled, running System Restore from WinRE may ask for your **48-digit BitLocker recovery key**. Save it in advance from `https://aka.ms/myrecoverykey` (or on paper/USB).
> - On first run of a downloaded `EMERGENCY-RESTORE-INTERNET.cmd`, Windows SmartScreen may show a blue prompt — click **More info → Run anyway**.

---

## Failsafe ladder — if internet is gone

### Level 1 (about 5 seconds, one click)

Double-click **EMERGENCY RESTORE INTERNET** on the Desktop.

If the shortcut is missing, run `EMERGENCY-RESTORE-INTERNET.cmd` from the cloned repo folder, from a USB copy of the kit, or from `C:\ProgramData\VPN-Guard\emergency-restore-internet.cmd`.

Approve the Administrator prompt. Wait until you see `EMERGENCY_RESTORE_OK`. Then try Microsoft Edge.

What this does: quiets the watchdog, stops hung installer/watchdog PowerShell, disables VPN-Guard scheduled tasks, closes AI apps and Chrome **before** dropping firewall rules (so they cannot leak your home IP), removes IFEO launch-blocks, removes `VPN-Guard-*` firewall rules, resets a stuck `DefaultOutboundAction = Block` if some other tool left it, stops AmneziaWG / WireGuard / sing-box tunnel services and sets them to **Manual** (so a reboot cannot re-break internet), resets physical Wi-Fi/Ethernet DNS to automatic DHCP, and checks core Windows networking services.

### Level 2 (offline copy-paste, if the shortcut is gone)

Photograph this block. Open **Windows PowerShell as Administrator** (Win+X) and paste:

```powershell
New-Item -ItemType Directory -Path 'C:\ProgramData\VPN-Guard' -Force | Out-Null
Set-Content -Path 'C:\ProgramData\VPN-Guard\manual_off.flag' -Value 'manual_off' -Encoding ASCII
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*VPN-Guard*' } | Disable-ScheduledTask -ErrorAction SilentlyContinue
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*VPN-Guard*' -or $_.DisplayName -like '*VPN-Guard*' -or $_.Group -like '*VPN-Guard*' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
foreach ($n in @('Domain','Private','Public')) {
  $p = Get-NetFirewallProfile -Name $n
  if ([string]$p.DefaultOutboundAction -eq 'Block') { Set-NetFirewallProfile -Name $n -DefaultOutboundAction Allow }
}
Get-Service | Where-Object { $_.Name -like 'AmneziaWGTunnel$*' -or $_.Name -like 'WireGuardTunnel$*' -or $_.Name -eq 'sing-box' } | ForEach-Object {
  sc.exe config $_.Name start= disabled | Out-Null
  sc.exe failure $_.Name reset= 0 actions= "" | Out-Null
  Stop-Service -Name $_.Name -Force -NoWait -ErrorAction SilentlyContinue
}
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }
sc.exe control Dnscache paramchange | Out-Null
Clear-DnsClientCache -ErrorAction SilentlyContinue
ipconfig /flushdns
Get-Service BFE,mpssvc,Dnscache,Dhcp,NlaSvc,nsi | Where-Object { $_.Status -ne 'Running' } | Start-Service -ErrorAction SilentlyContinue
Write-Output 'LEVEL2_RESTORE_DONE'
```

Then try Edge. If DNS still fails, unplug/replug Wi-Fi or toggle Airplane mode once.

### Level 3 (full Windows rollback)

Use the restore point from Step 0:

1. **Win+R** → `rstrui.exe` → pick **VPN-Guard Pre-Install Snapshot** (or the name you typed) → Next → Finish.
2. If Windows will not boot normally: hold **Shift** while clicking **Restart** → **Troubleshoot** → **Advanced options** → **System Restore**.

This rolls back services, drivers, and registry to the snapshot. Personal files stay.

### Level 4 (this is usually not a broken internet)

After **VPN OFF**, Microsoft Edge works, but Chrome / Claude / Cursor / ChatGPT will not connect. That is the kill switch doing its job: those apps are pinned to the tunnel so they cannot leak your home IP. Edge is the fallback browser for banking and local sites.

To use AI apps again: click **VPN ON** and wait until the tunnel is verified. To fully unlock everything (including Chrome) as on a stock PC: run Level 1 **EMERGENCY RESTORE INTERNET** or `rollback.ps1`.

---

## What v2.4 already prevents

- A dead AmneziaWG/WireGuard `0.0.0.0/0` tunnel no longer stays Running forever while the watchdog thinks "Wi-Fi is down" and skips the circuit-breaker; on stop / VPN OFF / emergency rescue, the tunnel service is set to `disabled` and SCM crash-recovery actions are cleared so reboot cannot resurrect a dead tunnel.
- `apply-os-hygiene.ps1 -All` preserves existing working physical NIC DNS by default (pass `-UseDhcpWifiDns` for DHCP or `-SetDnsCloudflare` which pre-probes `1.1.1.1:53` first) and skips unbinding `ms_tcpip6` on IPv6-only/DS-Lite adapters with no IPv4 gateway.
- `rollback.ps1` and `emergency-restore-internet.ps1` stop and disable scheduled tasks before killing hung workers, verify core Windows networking services before firewall cleanup, check `ActiveStore` and NRPT (`sc control Dnscache paramchange`), and return an honest non-zero exit code if real HTTP 200 `Microsoft Connect Test` verification fails.

If Level 1–3 all fail, the problem is outside this kit (NIC driver, ISP outage, airplane mode, or another VPN). Use Edge, check the Wi-Fi icon, and restore from `rstrui.exe`.
