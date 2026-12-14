@{
    # Copy to C:\ProgramData\VPN-Guard\config.psd1 (or let install.ps1 generate it automatically).
    # NEVER commit real private keys, endpoints, or personal IPs!

    # Installation directory (must be Admin-writable only to prevent local privilege escalation)
    GuardDir             = 'C:\ProgramData\VPN-Guard'

    # VPN client backend: 'Auto' (detects AmneziaWG first, then WireGuard), 'AmneziaWG', or 'WireGuard'
    TunnelClient         = 'Auto'

    # Tunnel adapter / config base name (matches <TunnelAdapter>.conf inside GuardDir)
    TunnelAdapter        = 'wg-ai'

    # Optional explicit Windows service name override (leave empty to auto-resolve from TunnelClient + TunnelAdapter)
    TunnelService        = ''

    # Internal tunnel IPv4 from [Interface] Address = X.X.X.X/32 (auto-read from <TunnelAdapter>.conf when readable;
    # keep populated as fallback when .conf is ACL-locked to SYSTEM/Administrators)
    TunnelIp             = '10.99.0.2'

    # Expected 2-letter ISO country code returned by https://www.cloudflare.com/cdn-cgi/trace (e.g., US, DE, NL, GB, CA)
    ExpectedLoc          = 'US'

    # Optional informational Cloudflare edge airport code (e.g., MIA, FRA, AMS). Never used as a hard failure gate.
    ExpectedColo         = ''

    # Optional dedicated static exit IPv4 (RFC 5737 example below; leave empty if your exit IP can change)
    ExpectedExitIp       = ''

    # Fail-closed list of home/restricted 2-letter country codes that must NEVER be accepted as a safe VPN exit
    BlockedCountries     = @('BY', 'RU', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU')

    # Optional backup VPN (Private Internet Access) for emergency fallback via vpn-toggle.ps1 -Action BackupPIA
    BackupPiaEnabled     = $false
    BackupPiaRegion      = 'us-florida'

    # Optional extra executable paths to lock to the tunnel (e.g., custom portable Node/Python/browser paths)
    ExtraBlockedExePaths = @()
}
