# Hyper-V gateway preset (Variant A) — architectural isolation for Claude on Windows

> **When to use this instead of Variant B** (the default: host-level WFP + IFEO + watchdog):
> you want the AI stack to live in a **dedicated Workspace VM** that shares nothing with the host —
> no shared registry, no shared clock, no shared TLS stack, no shared locale, no shared NIC.
> All egress goes through a **separate OpenWrt gateway VM** on a Private Virtual Switch; the VPN runs
> **inside** the gateway, not on the host. If either VM dies, the Workspace VM is physically offline.
>
> Trade-off: ~5-10% CPU overhead for nested virtualization, ~50 GB SSD for two VMs, Windows 11
> Pro/Enterprise only (Home has no Hyper-V Platform feature), and you have to learn a bit of OpenWrt.
> If you're fine with host-level isolation, keep using Variant B — this document is additive, not
> a replacement.

**Status:** docs-only recipe (T-15). No scripts ship with this preset — the two scripts you already
have (`apply-os-hygiene.ps1` + `pre-launch-ip-guard.ps1`) run inside the Workspace VM the same way
they run on a bare host.

**US export control note (15 CFR 746.8 / OFAC):** this preset is **network isolation on your own
hardware**. It does not create accounts, rotate identities, or "evade" anything. It is the same
privacy posture as running Claude inside Windows Sandbox or inside WSL2 — a container choice, not
a sanctions choice. The same disclaimer that governs Variant B governs Variant A.

---

## Architecture at a glance

```
+-------------------------------------------------------------+
|                    Windows 11 Pro HOST                      |
|  (no VPN, no WFP rules, no IFEO — just hosts the two VMs)   |
|                                                             |
|  +----------------------+    +---------------------------+  |
|  |  OpenWrt Gateway VM  |    |   Workspace Guest VM      |  |
|  |  (Gen1, 512 MB)      |    |   Windows 11 Pro          |  |
|  |                      |    |   (Gen2, 8 GB, TPM 2.0)   |  |
|  |  NIC 1: External ----+--->|   NIC: Private only       |  |
|  |         (WAN)        |    |   Static 192.168.100.100  |  |
|  |  NIC 2: Private  <---+--- |   Gateway 192.168.100.1   |  |
|  |  Static 192.168.100.1|    |   DNS     192.168.100.1   |  |
|  |  VPN client inside   |    |                           |  |
|  |  nftables fail-closed|    |   apply-os-hygiene.ps1    |  |
|  +----------------------+    |   Claude Code + Desktop   |  |
|            |                  |   pre-launch-ip-guard.ps1 |  |
|            v                  +---------------------------+  |
|   Internet via VPN                                          |
+-------------------------------------------------------------+
```

- **External Virtual Switch** is Hyper-V's bridge to the host's physical NIC. Only the Gateway VM
  touches it.
- **Private Virtual Switch "ClaudeGateway"** is VM-to-VM only. Workspace VM has no other NIC.
- **If the Gateway VM is off, or its VPN is down, or OpenWrt's nftables rules refuse to forward**,
  the Workspace VM cannot reach the internet at all — this is the physical-layer kill switch.

---

## Requirements

- **Windows 11 Pro, Enterprise, or Education** (Home has no Hyper-V Platform). Build 22000 or newer.
- **16 GB RAM** on the host minimum (host 6-7 GB + Workspace 8 GB + Gateway 0.5 GB + overhead).
- **50 GB free SSD** (OpenWrt VHDX ~2 GB, Windows 11 VHDX ~30 GB, snapshots and paging).
- **CPU with virtualization + SLAT** (any Intel i5/i7 from 2015+, any AMD Ryzen).
- **Hyper-V features enabled:** `Microsoft-Hyper-V-All`, `HypervisorPlatform` (needed if you want
  Docker Desktop or WSL2 alongside).
- **BIOS/UEFI:** VT-x/AMD-V on, VT-d/AMD-Vi on (for SR-IOV later, not required for this preset).

Verify before you start:

```powershell
# Non-admin check: hypervisor present?
systeminfo | Select-String 'Hyper-V'
# Expect: "A hypervisor has been detected. Features required for Hyper-V will not be displayed."
# (that line appears whenever Hyper-V is running; its wording is Microsoft's.)

# Admin check: feature state
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
# Expect both: State = Enabled
```

---

## Phase 1 — Host prep (one-time, elevated)

```powershell
# Enable Hyper-V and the Hypervisor Platform (requires reboot after both)
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart
Restart-Computer
```

After reboot:

```powershell
# Confirm services are up
Get-Service vmms,vmcompute,vmicvss | Select-Object Name,Status
# Expect all three: Running
```

If you see `"Hyper-V is not supported on this edition"`, you are on Home — upgrade to Pro before
continuing. If `Enable-WindowsOptionalFeature` fails with `"The specified feature name is unknown"`,
check your Windows build (`winver` should show build 22000+).

---

## Phase 2 — Private Virtual Switch

```powershell
# External switch bound to your physical NIC (picks the first "Up" wired or Wi-Fi adapter)
$physical = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false } |
    Select-Object -First 1
New-VMSwitch -Name "ClaudeExternal" -NetAdapterName $physical.Name -AllowManagementOS $true

# Private switch — VM-to-VM only, isolated from host
New-VMSwitch -Name "ClaudeGateway" -SwitchType Private

Get-VMSwitch | Select-Object Name,SwitchType,NetAdapterInterfaceDescription
# Expect: ClaudeExternal (External, your NIC name) + ClaudeGateway (Private, no NIC)
```

**Why `AllowManagementOS $true` on the External switch:** your host still needs internet (updates,
RDP, Teams); only the Workspace VM must not touch it directly. If you want the HOST to be offline
too, flip it to `$false` — but then you cannot RDP into the host remotely.

**Why Private, not Internal, for the gateway switch:** Internal lets the host route to the VMs
(leak path); Private does not. The Workspace VM should be unreachable from the host's own TCP/IP
stack.

---

## Phase 3 — Gateway VM (OpenWrt 24.10.x)

### 3.1 Install qemu-img

Hyper-V wants `.vhdx`; OpenWrt ships `.img.gz`. The `qemu-img` tool converts between them.

```powershell
winget install --id cloudbase.qemu-img -e
# Verify
qemu-img --version
# Expect: qemu-img version 2.3.0 (or newer)
```

If winget cannot find the package, the fallback is Chocolatey (`choco install qemu-img`) or a direct
download from https://cloudbase.it/qemu-img-windows/.

### 3.2 Download + convert OpenWrt image

Pick the **current stable 24.10.x point release** from
https://downloads.openwrt.org/releases/ — at the time of writing 24.10.4 is the most recent x86/64
release with a confirmed generic image (24.10.6 showed only in x86/legacy folder). The filename
pattern for Gen1 (BIOS boot) is `openwrt-24.10.x-x86-64-generic-ext4-combined.img.gz` — **NOT** the
`-efi` variant, which is for Gen2 UEFI.

```powershell
# Pick a working folder (D:\VMs is a convention, change as you like)
$work = "D:\VMs\openwrt-gateway"
New-Item -ItemType Directory -Path $work -Force | Out-Null
cd $work

# Download — replace 24.10.4 with the current stable from downloads.openwrt.org
$ver = "24.10.4"
$url = "https://downloads.openwrt.org/releases/$ver/targets/x86/64/openwrt-$ver-x86-64-generic-ext4-combined.img.gz"
Invoke-WebRequest -Uri $url -OutFile "openwrt.img.gz"

# Gunzip — PowerShell has no built-in; use 7-Zip or:
# .\7z.exe e openwrt.img.gz
# Or if you have GNU gzip in PATH:
# gzip -d openwrt.img.gz

# Grow the raw image to 1 GB so OpenWrt has room for packages
qemu-img resize -f raw .\openwrt.img 1G

# Convert to Hyper-V VHDX (dynamic / growing)
qemu-img convert -f raw -O vhdx -o subformat=dynamic .\openwrt.img .\openwrt.vhdx

# Sanity check
qemu-img info .\openwrt.vhdx
# Expect: file format: vhdx, virtual size: 1 GiB
```

### 3.3 Create the Gateway VM

```powershell
New-VM -Name "ClaudeGateway-OpenWrt" `
       -Generation 1 `
       -MemoryStartupBytes 512MB `
       -VHDPath "$work\openwrt.vhdx" `
       -SwitchName "ClaudeExternal"

# Dynamic memory off — OpenWrt is happier with static
Set-VMMemory -VMName "ClaudeGateway-OpenWrt" -DynamicMemoryEnabled $false

# Add the second NIC attached to the Private switch
Add-VMNetworkAdapter -VMName "ClaudeGateway-OpenWrt" -SwitchName "ClaudeGateway"

# OpenWrt's kernel does not use VM BusChannel — disable for performance
Set-VMProcessor -VMName "ClaudeGateway-OpenWrt" -Count 1

# Start it
Start-VM -Name "ClaudeGateway-OpenWrt"
```

**Why Gen1 for OpenWrt:** Gen2 needs Secure Boot templates OpenWrt does not ship. Gen1 boots the
BIOS combined image out of the box. The LEDE 17.01.4 thread (2018) and later 23.05 forum threads
confirm Gen1 works reliably; 23.05 RCs had degraded Hyper-V integration services, but 24.10 is clean.

### 3.4 First-boot: find OpenWrt's console

Open Hyper-V Manager, right-click **ClaudeGateway-OpenWrt**, choose **Connect** (not Enhanced
Session — OpenWrt has no RDP server and Enhanced Session will fail; the plain console works).
Wait for the `root@OpenWrt:/#` prompt. Press Enter to get a shell. You are now inside the gateway.

---

## Phase 4 — OpenWrt config (inside the Gateway VM console)

### 4.1 Identify the two NICs

```sh
# In the OpenWrt console
ip link
# Expect two Ethernet NICs — on Hyper-V they will be named eth0 and eth1
# The ORDER of eth0/eth1 depends on Hyper-V — check which has a DHCP lease to confirm WAN:
udhcpc -i eth0 -T 3 -n  # if this gets a DHCP lease, eth0 is WAN
udhcpc -i eth1 -T 3 -n  # otherwise eth1 is WAN
```

Below, assume **eth0 = WAN (External switch)** and **eth1 = LAN (Private switch)** — swap if yours
is the other way round.

### 4.2 Configure /etc/config/network

```sh
cat > /etc/config/network <<'EOF'
config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'

config globals 'globals'
    option ula_prefix 'auto'

config interface 'wan'
    option device 'eth0'
    option proto 'dhcp'

config interface 'lan'
    option device 'eth1'
    option proto 'static'
    option ipaddr '192.168.100.1'
    option netmask '255.255.255.0'
EOF

/etc/init.d/network restart
```

### 4.3 Configure firewall — nftables fail-closed template

OpenWrt 24.10 uses `fw4` (nftables-based). The default policy must be: forward from LAN to WAN
allowed **only when VPN is up**; outbound from LAN to the raw WAN NIC always **blocked**.

```sh
cat > /etc/config/firewall <<'EOF'
config defaults
    option syn_flood '1'
    option input 'DROP'
    option output 'ACCEPT'
    option forward 'DROP'

config zone
    option name 'lan'
    list network 'lan'
    option input 'ACCEPT'
    option output 'ACCEPT'
    option forward 'DROP'

config zone
    option name 'wan'
    list network 'wan'
    option input 'DROP'
    option output 'ACCEPT'
    option forward 'DROP'
    option masq '1'
    option mtu_fix '1'

config zone
    option name 'vpn'
    list network 'vpn'
    option input 'ACCEPT'
    option output 'ACCEPT'
    option forward 'ACCEPT'
    option masq '1'
    option mtu_fix '1'

config forwarding
    option src 'lan'
    option dest 'vpn'

# NO forwarding from lan to wan — this is the kill switch.
# Only lan -> vpn is permitted. When the VPN interface is down, LAN cannot reach anything.
EOF

/etc/init.d/firewall restart
```

**The key design point:** there is no `config forwarding src lan dest wan`. When the VPN interface
is down, OpenWrt silently drops the Workspace VM's packets — that is the fail-closed guarantee.

### 4.4 Install a VPN client inside OpenWrt

**Option A — AmneziaWG (community packages, requires 24.10.3+):**

```sh
# Install opkg community repo for AmneziaWG — the kernel module must match your vermagic
# (see https://github.com/wadimk/awg-openwrt for the build-per-vermagic index)
opkg update
# Find your kernel vermagic first:
opkg info kernel | grep -i vermagic
# Then download the matching kmod from wadimk's releases (manual step — the repo lists per-kernel
# builds, and the vermagic mismatch is the #1 install failure)

# After manual opkg install of kmod-amneziawg, amneziawg-tools, luci-proto-amneziawg:
# Configure /etc/config/network with the vpn interface from your .conf

/etc/init.d/network restart
```

**Option B — sing-box for OpenWrt (VLESS + REALITY, cross-ref with VLESS-REALITY-TRANSPORT-RECIPE.md):**

```sh
opkg update
opkg install sing-box
# Place your client config.json at /etc/sing-box/config.json (see VLESS-REALITY-TRANSPORT-RECIPE.md
# Step 3 for the full schema — same config works, just adjust the 'interface_name' to 'vpn').
/etc/init.d/sing-box enable
/etc/init.d/sing-box start
```

**Option C — plain WireGuard (fastest, no obfuscation):**

```sh
opkg update
opkg install wireguard-tools kmod-wireguard luci-proto-wireguard
# Config via LuCI web UI at http://192.168.100.1 after Phase 5, or /etc/config/network manually.
```

After any of the three, verify the VPN interface is up and the forwarding works:

```sh
# Replace 'wg0' / 'awg0' / 'sing-box-tun' with your actual VPN interface name
ip link show wg0
# Expect: state UP

# From the Workspace VM later, ping 1.1.1.1 — if it works, the chain is good.
```

---

## Phase 5 — Workspace VM (Windows 11 Pro Guest)

### 5.1 Create the VM — Gen2, TPM, Private NIC only

```powershell
# Prep the VHDX (dynamic, 60 GB cap — Windows 11 needs ~30 GB after updates)
$workspace = "D:\VMs\workspace-claude"
New-Item -ItemType Directory -Path $workspace -Force | Out-Null
New-VHD -Path "$workspace\workspace.vhdx" -SizeBytes 60GB -Dynamic

New-VM -Name "ClaudeWorkspace" `
       -Generation 2 `
       -MemoryStartupBytes 8GB `
       -VHDPath "$workspace\workspace.vhdx" `
       -SwitchName "ClaudeGateway"       # ONLY the Private switch

# Attach the Windows 11 ISO (download separately from Microsoft)
Add-VMDvdDrive -VMName "ClaudeWorkspace" -Path "D:\ISO\Win11_Pro_en-US_x64.iso"

# Boot order — DVD first for the install
Set-VMFirmware -VMName "ClaudeWorkspace" `
               -BootOrder (Get-VMDvdDrive -VMName "ClaudeWorkspace"),
                          (Get-VMHardDiskDrive -VMName "ClaudeWorkspace")

# Enable TPM 2.0 — Windows 11 refuses to install without it
$owner = Get-HgsGuardian -Name UntrustedGuardian -ErrorAction SilentlyContinue
if (-not $owner) { $owner = New-HgsGuardian -Name UntrustedGuardian -GenerateCertificates }
$kp = New-HgsKeyProtector -Owner $owner -AllowUntrustedRoot
Set-VMKeyProtector -VMName "ClaudeWorkspace" -KeyProtector $kp.RawData
Enable-VMTPM -VMName "ClaudeWorkspace"

# Secure Boot already on by default for Gen2 — verify:
Get-VMFirmware -VMName "ClaudeWorkspace" | Select-Object SecureBoot,SecureBootTemplate
# Expect: SecureBoot=On, SecureBootTemplate=MicrosoftWindows

Set-VMMemory -VMName "ClaudeWorkspace" -DynamicMemoryEnabled $false

Start-VM -Name "ClaudeWorkspace"
```

Connect via Hyper-V Manager → Enhanced Session (works fine for Windows 11 Guest). Install Windows
11 Pro with **English (United States)** locale, **Eastern Time**, **United States region** — this
is the whole point of Variant A: the Guest VM's locale is independent of the host's.

### 5.2 Give the Guest a static IP on the Private switch

Inside the Guest (elevated PowerShell), after Windows is installed:

```powershell
$alias = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
New-NetIPAddress -InterfaceAlias $alias -IPAddress 192.168.100.100 -PrefixLength 24 -DefaultGateway 192.168.100.1
Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses 192.168.100.1

# Confirm
Test-NetConnection -ComputerName 192.168.100.1 -InformationLevel Detailed
# Expect: PingSucceeded=True (gateway reachable on the private segment)

Test-NetConnection -ComputerName 1.1.1.1 -InformationLevel Detailed
# Expect: PingSucceeded=True IF AND ONLY IF the gateway's VPN is up.
#         PingSucceeded=False if VPN down (physical-layer kill switch working).
```

### 5.3 Run the kit's own scripts inside the Guest

Clone the kit (the Guest has internet only when the VPN is up, so do this after the first `1.1.1.1`
ping succeeds):

```powershell
git clone https://github.com/Amphsav/windows-ai-proxy-isolation-kit.git C:\kit
cd C:\kit

# Apply US-locale hygiene INSIDE the Guest VM (not on the host)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-os-hygiene.ps1 `
    -All -Timezone "Eastern Standard Time" -GeoId 244

# You do NOT run install.ps1 inside the Guest — there is no WireGuard/AmneziaWG on this VM.
# The VPN is in the Gateway VM. Instead, install Claude Code and Claude Desktop normally:
winget install Anthropic.ClaudeCode
# Claude Desktop MSIX — download from https://claude.ai/download and install manually
```

### 5.4 Wire up the pre-launch IP guard

The sidecar from T-12 / T-12-II still works — it probes exit IP via Cloudflare `/cdn-cgi/trace`.
You just need to point it at the right place since there is no WireGuard adapter inside the Guest:

```powershell
# Copy just the sidecar and its common module into the Guest's VPN-Guard folder
New-Item -ItemType Directory -Path C:\ProgramData\VPN-Guard -Force | Out-Null
Copy-Item .\scripts\pre-launch-ip-guard.ps1 C:\ProgramData\VPN-Guard\
Copy-Item .\scripts\VPNGuard-Common.ps1 C:\ProgramData\VPN-Guard\

# Minimal config.psd1 — ExpectedLoc only, no TunnelName (no local tunnel in Guest)
@'
@{
    ExpectedLoc = 'US'
    ExpectedExitIp = ''      # leave empty if you do not pin the VPS IP
    GuardDir = 'C:\ProgramData\VPN-Guard'
    TunnelName = ''           # Guest has no tunnel adapter; sidecar still probes via default route
}
'@ | Set-Content C:\ProgramData\VPN-Guard\config.psd1 -Encoding ASCII

# Run the sidecar in Report mode
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\VPN-Guard\pre-launch-ip-guard.ps1 -Mode Report
# Expect verdict PASS_LOC_EXIT if gateway VPN is up and exits in US.
```

In Variant A the sidecar is **diagnostic, not enforcing** — the real kill switch is the OpenWrt
firewall in Phase 4. The sidecar's value here is catching the "VPN is up but exits somewhere
unexpected" case (a server-side misconfiguration), which the firewall alone will not notice.

---

## Phase 6 — Verification (the whole reason for Variant A)

### 6.1 Positive test — chain works

With the Gateway VM running AND its VPN up:

```powershell
# Inside the Workspace Guest VM
Invoke-RestMethod 'https://www.cloudflare.com/cdn-cgi/trace'
# Look at loc= and ip= — loc must be your VPN's exit country, ip must be the VPS IP (not your home ISP).
```

### 6.2 Negative test — Gateway VM off

Stop the Gateway VM:

```powershell
# On the host
Stop-VM -Name "ClaudeGateway-OpenWrt" -Force
```

Then inside the Guest:

```powershell
Test-NetConnection -ComputerName 1.1.1.1 -InformationLevel Detailed
# Expect: PingSucceeded=False. No alternative route exists.
Resolve-DnsName -Name www.google.com -ErrorAction SilentlyContinue
# Expect: no result, or a timeout error.
```

Restart the Gateway when done:

```powershell
Start-VM -Name "ClaudeGateway-OpenWrt"
```

### 6.3 Negative test — Gateway VM up, VPN down

SSH into the Gateway VM (from the HOST or from a management workstation on the LAN; the Private
switch does not reach the host, so SSH is via `hvc ssh`):

```powershell
# On the host, Hyper-V socket SSH (hvc ssh) — works even without network
hvc ssh ClaudeGateway-OpenWrt
# At the OpenWrt prompt, bring the VPN interface down:
ifdown wg0        # or awg0, or sing-box-tun
```

Then from the Guest:

```powershell
Test-NetConnection -ComputerName 1.1.1.1 -InformationLevel Detailed
# Expect: PingSucceeded=False. nftables forwarding policy was DROP all along for lan->wan.
```

If either of the negative tests leaks (PingSucceeded=True when VPN or Gateway is down), Phase 4's
firewall is wrong — recheck that the `wan` zone's `forward` is `DROP` and that there is no `lan`
to `wan` forwarding rule.

---

## Troubleshooting matrix

| Symptom | Likely cause | Fix |
|---|---|---|
| `Enable-WindowsOptionalFeature: The specified feature name is unknown` | Windows 11 Home (no Hyper-V Platform) | Upgrade to Pro/Enterprise/Education |
| `New-VM: The operation could not be performed because the object does not exist` after creating the switch | `New-VMSwitch` was run but the VMMS service is not running yet | `Start-Service vmms`, re-run |
| OpenWrt console is blank / stuck at a cursor | Enhanced Session was used instead of plain Connect | Close Enhanced Session, right-click the VM, Connect (no Enhanced Session); OpenWrt has no RDP server |
| `udhcpc` on eth0 does not get a lease | eth0 and eth1 are swapped relative to this recipe | Try `udhcpc -i eth1`; swap the `device` fields in `/etc/config/network` |
| Workspace VM has no internet even when gateway VPN is up | `/etc/config/firewall` is missing `config forwarding src lan dest vpn`, or the VPN zone is misnamed | Verify `uci show firewall` on the Gateway; the forwarding rule is the piece most often omitted |
| Workspace VM has internet when Gateway VM is **off** | Workspace VM has a second NIC or the External switch was attached to it by mistake | `Get-VMNetworkAdapter ClaudeWorkspace` — if more than one row, remove the extras |
| qemu-img conversion fails with `0xC0000135` | Visual C++ runtime missing (older qemu-img builds) | Install the latest `Microsoft Visual C++ Redistributable` (vc_redist.x64.exe), re-run |
| `kmod-amneziawg` fails with vermagic mismatch | Pre-built kmod does not match your OpenWrt kernel | Use the matching build from wadimk/awg-openwrt per-vermagic index; or compile locally; or switch to sing-box (Option B) |
| Windows 11 install refuses with "This PC can't run Windows 11" | TPM or Secure Boot not enabled on the Gen2 VM | Re-run `Enable-VMTPM` and `Get-VMFirmware ... SecureBoot=On`; delete + recreate the VM if needed |

---

## Known limits

- **Nested virtualization overhead ~5-10% CPU.** On an i5/i7 laptop you will notice a slower Guest
  VM than running Claude natively. Not a problem on a desktop or workstation.
- **Windows Home not supported.** Hyper-V Platform is Pro+ only. If you are on Home, the only
  Windows-native path is Variant B.
- **One Guest workflow per host.** This preset is NOT a multi-sandbox setup. If you want several
  en-US Workspace VMs running at once, you need more RAM and a plan for shared gateway
  state — out of scope here.
- **OpenWrt updates manual.** Nothing in this preset auto-updates the Gateway VM's OpenWrt or its
  VPN packages. Re-run `opkg update && opkg list-upgradable && opkg upgrade <pkg>` monthly.
- **Enhanced Session is Workspace-only.** The Gateway VM must be managed by plain console or
  SSH / `hvc ssh`; Enhanced Session cannot talk to OpenWrt.
- **No scripts in this preset.** `apply-os-hygiene.ps1` and `pre-launch-ip-guard.ps1` run inside
  the Workspace VM; `install.ps1` is NOT used (there is no local tunnel to install in the Guest).
- **AmneziaWG community packages only.** `kmod-amneziawg` is not in the official OpenWrt feeds yet;
  vermagic mismatches are the single most common install failure. Prefer sing-box if you are not
  comfortable debugging kernel-module compatibility.

---

## Sources (dated 2026-12-18)

- OpenWrt 24.10 release listings — https://downloads.openwrt.org/releases/ and https://archive.openwrt.org/releases/
- OpenWrt SSH baseline — https://openwrt.org/docs/guide-quick-start/sshadministration
- OpenWrt on Hyper-V (historical, LEDE 17.01.4) — https://forum.openwrt.org/t/solved-lede-17-01-4-on-hyper-v-windows-server-2016/15705
- OpenWrt 23.05 Hyper-V integration regression — https://forum.openwrt.org/t/degraded-hyper-v-integration-in-23-05-0-rcs/168340
- Hyper-V Enhanced Session technical note — https://ploegert.gitbook.io/til/general/virtualization/hyper-v-enhanced-mode-with-linux
- Hyper-V socket SSH (hvc ssh) — https://www.thomasmaurer.ch/2018/04/hvc-ssh-direct-for-linux-vms-on-hyper-v/ and https://github.com/PowerShell/Win32-OpenSSH/issues/2200
- AmneziaWG for OpenWrt (community builds) — https://github.com/wadimk/awg-openwrt, https://github.com/pro100it/awg-openwrt, https://github.com/ksdnsk/awg-openwrt
- AmneziaWG Russian setup guide — https://docs.amnezia.org/ru/documentation/instructions/openwrt-os-awg
- sing-box for OpenWrt (same client as `docs/VLESS-REALITY-TRANSPORT-RECIPE.md`) — https://sing-box.sagernet.org/
- qemu-img for Windows (cloudbase) — winget id `cloudbase.qemu-img`, https://cloudbase.it/qemu-img-windows/
- Architecture background (host-level WFP + IFEO): see `docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md` (Russian; EN/ZH translation tracked as backlog T-51)

Re-verify these quarterly: OpenWrt point releases roll every 2-3 months, AmneziaWG community
packages re-build when the OpenWrt kernel moves, and Microsoft occasionally changes Hyper-V default
switch behaviour across Windows feature updates.
