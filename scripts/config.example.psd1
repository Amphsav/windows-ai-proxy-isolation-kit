@{
    # Copy to C:\ProgramData\VPN-Guard\config.psd1 (or let install.ps1 generate it automatically).
    # NEVER commit real private keys, endpoints, or personal IPs!

    # Installation directory (must be Admin-writable only to prevent local privilege escalation)
    GuardDir                     = 'C:\ProgramData\VPN-Guard'

    # VPN client backend: 'Auto' (detects AmneziaWG, then WireGuard, then sing-box),
    # 'AmneziaWG', 'WireGuard', or 'SingBox' (VLESS+REALITY/TCP via sing-box 1.14+ for
    # DPI-resistant transport when mobile ISPs block WireGuard handshakes;
    # see docs/VLESS-REALITY-TRANSPORT-RECIPE.md)
    TunnelClient                 = 'Auto'

    # Tunnel adapter / config base name (matches <TunnelAdapter>.conf inside GuardDir)
    TunnelAdapter                = 'wg-ai'

    # Optional explicit Windows service name override (leave empty to auto-resolve from TunnelClient + TunnelAdapter)
    TunnelService                = ''

    # Internal tunnel IPv4 from [Interface] Address = X.X.X.X/32 (auto-read from <TunnelAdapter>.conf when readable;
    # keep populated as fallback when .conf is ACL-locked to SYSTEM/Administrators)
    TunnelIp                     = '10.99.0.2'

    # Expected 2-letter ISO country code returned by https://www.cloudflare.com/cdn-cgi/trace (e.g., US, DE, NL, GB, CA)
    ExpectedLoc                  = 'US'

    # Optional informational Cloudflare edge airport code (e.g., MIA, FRA, AMS). Never used as a hard failure gate.
    ExpectedColo                 = ''

    # Optional dedicated static exit IPv4 (RFC 5737 example below; leave empty if your exit IP can change)
    ExpectedExitIp               = ''

    # Fail-closed list of home/restricted 2-letter country codes that must NEVER be accepted as a safe VPN exit
    BlockedCountries             = @('BY', 'RU', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU')

    # Optional backup VPN (Private Internet Access) for emergency fallback via vpn-toggle.ps1 -Action BackupPIA
    BackupPiaEnabled             = $false
    BackupPiaRegion              = 'us-florida'

    # Universal Browser Isolation Roles (v2.3):
    # - AiBrowserPaths: browsers pinned strictly to the VPN tunnel (e.g., Chrome, Brave, Vivaldi, Comet, Arc).
    #   Leave empty to auto-detect Chrome + Perplexity Comet by default.
    AiBrowserPaths               = @()

    # - LocalOnlyBrowserPaths: browsers used ONLY on direct ISP (local banks/gov sites) when VPN is OFF.
    #   While VPN is ON, these browsers are blocked from tunnel egress (WFP LocalOnly) AND optionally blocked
    #   from launching at all via IFEO FilterFullPath (released automatically on VPN OFF / Rollback / Circuit-Breaker).
    #   Examples: 'C:\Program Files\Mozilla Firefox\firefox.exe', 'C:\Program Files\Yandex\YandexBrowser\Application\browser.exe'
    LocalOnlyBrowserPaths        = @()

    # - SingleBrowserMode: set $true if you have ONLY ONE browser on this PC.
    #   That browser is assigned strictly to AI (tunnel-pinned) and NEVER gets IFEO launch-blocked.
    SingleBrowserMode            = $false

    # - EnableLocalBrowserLaunchBlock: when $true (and SingleBrowserMode=$false), uses Windows IFEO UseFilter+FilterFullPath
    #   to prevent accidental launch of LocalOnlyBrowserPaths while VPN is ON (auto-released on VPN OFF & Rollback).
    EnableLocalBrowserLaunchBlock = $true

    # Informational tag for your installed antivirus (used by AI setup audit):
    # WindowsDefender | Kaspersky | ESET | Avast | AVG | Bitdefender | DrWeb | Norton | AdGuard | Other
    AvProduct                    = 'WindowsDefender'

    # Optional extra executable paths to lock to the tunnel (e.g., custom portable Node/Python/browser paths)
    ExtraBlockedExePaths         = @()

    # T-26: optional extra Windows user profile roots to scan on top of what HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList lists.
    # Watchdog's scheduled tasks run as SYSTEM, so $env:USERPROFILE expands to systemprofile and misses real user AI binaries.
    # Default (empty) relies only on the registry (canonical Windows source of truth). Supply absolute profile roots here
    # when a profile has been relocated (D:\Users\<name>), or to supplement a cached domain profile. Each path is verified
    # to exist and contain NTUSER.DAT is NOT required for these overrides (admin override wins over profile-shape check).
    # Example: @('D:\Users\alice', 'E:\RelocatedProfiles\bob')
    AdditionalUserProfiles       = @()
}
