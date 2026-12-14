@{
    # Copy to C:\ProgramData\VPN-Guard\config.psd1 and adjust for your setup.
    # NEVER commit real private keys, endpoints, or personal IPs!
    GuardDir        = 'C:\ProgramData\VPN-Guard'
    TunnelService   = 'AmneziaWGTunnel$wg-tunnel'
    TunnelAdapter   = 'wg-tunnel'
    TunnelIp        = '10.99.0.2'          # Auto-read from wg-tunnel.conf if present
    ExpectedLoc     = 'US'                 # Expected Cloudflare trace loc=
    ExpectedColo    = 'MIA'                # Optional expected Cloudflare edge colo=
    ExpectedExitIp  = '203.0.113.10'       # Optional static exit IP (RFC 5737 example)
}
