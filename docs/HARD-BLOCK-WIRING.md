# Hard-block pre-launch IP guard - wiring guide

This document describes the **opt-in** hard-enforcement layer shipped in v2.4 on top of the R032/R033
pre-launch IP guard. It explains what each surface does, why the wrapper does not loop, what it misses,
and how to recover if anything goes wrong.

Opt-in flag on the installer: `install.ps1 -HardBlockClaude`. Rollback: `install.ps1 -RemoveHardBlock`
or `& <GuardDir>\remove-hardblock-policy.ps1`.

> The soft wrapper discipline from v2.3 (Claude Desktop (Guarded).lnk + Claude Code (Guarded).lnk) still
> ships as the DEFAULT. Hard-block is for operators who want to refuse non-wrapper launches at the
> OS-policy layer and have accepted the trade-offs below.

## What it does

Three enforcement surfaces, applied together:

1. **IFEO Debugger key on `claude.exe`**. `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image
   File Execution Options\claude.exe\Debugger = <GuardDir>\claude-ifeo-wrapper.cmd`. Every
   `CreateProcessW` call with image basename `claude.exe` is redirected to the wrapper first. The
   wrapper runs `pre-launch-ip-guard.ps1 -Mode Block -Quiet`, and on exit 0 launches Claude through
   `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`. MSIX activation through PSM /
   `IApplicationActivationManager` does NOT consult IFEO (MITRE T1546.012, cross-verified by the
   SnipEx project which had to switch to `IPackageDebugSettings` because the IFEO hook does not catch
   MSIX-packaged apps), so the wrapper does not loop.
2. **AppLocker SCRIPT rule in Enforce mode denying `claude.ps1`**. Rule path:
   `%OSDRIVE%\Users\*\AppData\Local\fnm_multishells\*\claude.ps1`. This catches `claude ...` typed in
   pwsh/cmd when Claude Code was installed through fnm, pnpm, npm, or similar. AppIDSvc is set
   Automatic + Started so the rule is live (not inert).
3. **Claude Desktop (Guarded) wrapper launch path changed to `explorer.exe shell:AppsFolder\...!App`**.
   The previous `start "" "claude:"` primary path went through the registered URL protocol handler,
   which under -HardBlockClaude would risk looping through CreateProcessW claude.exe -> IFEO. The
   new path uses MSIX activation directly.

## Wiring overview

```
                               IFEO Debugger on claude.exe
                                           |
     Double-click claude.exe --------------+--> claude-ifeo-wrapper.cmd ----+
     Start-Process claude --------+        |                                |
     & claude ---------------------\       |                                v
                                   +-> CreateProcessW -> IFEO hook     pre-launch-ip-guard.ps1 -Mode Block
                                                                            |
     `claude` on PATH ---> fnm claude.ps1 ---> AppLocker SCRIPT rule        |
                                              (Deny, Enforce mode)          |  exit 0?
                                                                            v
     Claude Desktop (Guarded).lnk --> claude-desktop-guarded.cmd --+        |
                                                                   |        yes
                                                                   v        v
                                                     explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App
                                                                            |
                                                                       PSM activation (bypasses IFEO)
                                                                            |
                                                                       Claude Desktop runs
```

## When to enable

Enable `-HardBlockClaude` when ALL of these apply:

- You run Claude Pro/Max from a US-sanctioned-region device (BY/RU/HK/CN/IR/KP/SY/CU) through a
  US-exit tunnel, and a tunnel-down + direct `claude.exe` launch would leak your real BY/RU IP to
  Anthropic edge on the first OAuth DNS resolve.
- You accept the brick risk (see trade-offs below).
- You accept that Microsoft Defender or your EDR may flag the IFEO write as a T1546.012 persistence
  pattern and you have the right to add a Defender exclusion for `C:\ProgramData\VPN-Guard\`.
- You can live with the Start Menu gap (see "Known limitations").

Do NOT enable if you are on managed hardware under a corporate SOC that would flag the IFEO write.

## Trade-offs

- **Brick risk**: if the wrapper file at `<GuardDir>\claude-ifeo-wrapper.cmd` is deleted or made
  unreadable, every `claude.exe` launch (including through Start Menu via IFEO-independent paths)
  will fail with "The system cannot find the file specified" until the IFEO key is removed. The
  installer copies the wrapper into an Admin-only ACL-locked folder before writing the IFEO key,
  and `install.ps1 -RemoveHardBlock` is a one-command rollback. Manual recovery is also in Recovery
  below.
- **Defender heuristic flag**: Microsoft Defender's anti-persistence signatures and third-party EDR
  tools (EventSentry's IFEO validation script, typical SOC Sysmon rules) flag any write to
  `Image File Execution Options\*\Debugger` as T1546.012. The DigiCert false-positive incident
  (April 2026) is a reminder that Defender itself can misclassify legitimate writes. Add a Defender
  exclusion for `C:\ProgramData\VPN-Guard\` before applying hard-block, see Defender exclusion
  below.
- **AppIDSvc change**: AppLocker needs the Application Identity service running. The default on
  Windows 11 Pro is `Manual`/`Stopped`. Hard-block sets it to `Automatic` + `Started`. Remove
  returns it to `Manual` + `Stopped`. This is visible in `services.msc` and `Get-Service AppIDSvc`.

## Recovery

If you ever cannot launch Claude and suspect the hard-block, in this order:

1. **One-command rollback** (preferred):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File <GuardDir>\remove-hardblock-policy.ps1
   ```
   or reinstall without hard-block:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\install.ps1 -RemoveHardBlock
   ```
2. **Manual registry clear** (if even step 1 fails):
   ```powershell
   Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\claude.exe' -Name Debugger -ErrorAction SilentlyContinue
   Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\claude.exe' -Force -ErrorAction SilentlyContinue
   Set-AppLockerPolicy -XmlPolicy '<AppLockerPolicy Version="1" />'
   ```
3. **Diagnostic snapshot**:
   ```powershell
   & <GuardDir>\remove-hardblock-policy.ps1 -Diagnostic
   ```
   This is read-only and prints the full state without changing anything.

## Defender exclusion recipe

If your Defender build flags the IFEO write, add a path exclusion BEFORE applying:

```powershell
Add-MpPreference -ExclusionPath 'C:\ProgramData\VPN-Guard'
```

Verify with `Get-MpPreference | Select-Object -ExpandProperty ExclusionPath`. For
`-HardBlockClaude` to run under Defender Attack Surface Reduction (ASR) rule "Block persistence
through WMI event subscription" or "Block abuse of exploited vulnerable signed drivers", you may
also need:

```powershell
Add-MpPreference -AttackSurfaceReductionOnlyExclusions 'C:\ProgramData\VPN-Guard\apply-hardblock-policy.ps1'
Add-MpPreference -AttackSurfaceReductionOnlyExclusions 'C:\ProgramData\VPN-Guard\claude-ifeo-wrapper.cmd'
```

Not required on a default Windows 11 Pro Defender install (no explicit ASR for IFEO writes as of
2026-12-18), but reported by some SOC-managed devices.

## Known limitations

- **Start Menu / taskbar pin bypass**. The native "Claude" Start Menu tile and any taskbar pin that
  points at it use PSM activation (`shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`), which bypasses
  IFEO by design. After applying hard-block, unpin Claude from Start Menu and Taskbar, and only
  use the "Claude Desktop (Guarded)" shortcut created by the installer. A future T-12-IV may add
  a Packaged App AppLocker rule for signed-publisher enforcement, but that approach also blocks our
  own wrapper unless a renamed-copy of claude.exe ships under GuardDir, and that is beyond the
  R037 scope.
- **PowerShell 5.1 Constrained Language Mode**. AppLocker SCRIPT rule in some
  "allow-list + implicit-deny" configurations only forces unlisted scripts into Constrained
  Language Mode instead of hard-denying them. Our rule is an EXPLICIT DENY in Enforce mode, which
  should fully block execution; VM tests in R038 are the authoritative measurement. If your VM
  test observes Constrained Language Mode instead of a hard block, open an issue.
- **Renamed binary bypass**. A user who copies `claude.exe` to `clod.exe` and launches that
  escapes both IFEO (basename differs) and the SCRIPT rule (not a .ps1). Hard-block addresses the
  "accidental double-click" threat, not deliberate circumvention by the same user.
- **Process hollowing / direct syscall**. IFEO is a `CreateProcessW` hook. A caller that injects
  into a running process or uses `NtCreateUserProcess` directly bypasses IFEO. Not a realistic
  threat model for an end-user kit.
- **Smart App Control activation**. If SAC is enabled in a future Windows update, the unsigned
  `.cmd` wrapper may be blocked. Tracked as T-44 part II (sign the kit's scripts).
- **Foreign kill-switch coexistence**. If ClaudeGuard v5, Claude-Guardian, CCNest or a similar tool
  has already written a Debugger value on `claude.exe`, `apply-hardblock-policy.ps1 -Mode Apply`
  refuses with a pre-flight error naming the existing value. Pass `-Force` to overwrite only after
  you have audited the foreign value.

## Operational notes

- `apply-hardblock-policy.ps1` writes `hardblock-report.json` to `<GuardDir>\` with a JSON schema
  `vpn-guard/hardblock-report/v1`. Fields: `verdict`, `ifeo_before`, `ifeo_after`, `wrapper`,
  `appidsvc_status_before/after`, `applocker_sha_before/after`, `script_rule_before/after`. One
  file is the latest state; previous runs can be archived externally.
- All hard-block log lines are appended to the pre-launch IP guard log channel
  (`<GuardDir>\pre-launch-ip-guard.log`) with prefix `hardblock:` so a single tail covers both
  layers.
- `VPN-Guard-MSIX-Rebuild` scheduled task was retargeted in R037 from `firewall-policy.ps1` to
  `msix-rebuild-dispatcher.ps1`. The dispatcher chains `firewall-policy.ps1 -Action LockTunnel`
  with `apply-hardblock-policy.ps1 -Mode Refresh`, so any Claude Desktop MSIX update re-asserts
  both the per-exe WFP rules AND the hard-block policy on the new install's claude.exe binary.

## Sources (all accessed 2026-12-18)

- MITRE ATT&CK T1546.012 - Image File Execution Options Injection
  (https://attack.mitre.org/techniques/T1546/012). Debugger-value semantics, defender detection
  patterns.
- SnipEx project (https://github.com/ryanries/SnipEx). Confirms MSIX-packaged apps on recent
  Windows 10/11 builds escape the classic IFEO hook because PSM activation does not go through
  the usual `CreateProcessW` route; the project had to switch to `IPackageDebugSettings` COM
  interface. This is the authoritative cross-reference for our wrapper's loop-free design.
- Microsoft Learn - Configure the Application Identity service
  (https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-the-application-identity-service).
  AppIDSvc Automatic setup requires `sc.exe config appidsvc start=auto` on Win10+.
- Microsoft Learn - Script rules in AppLocker
  (https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/script-rules-in-applocker).
  Script rule collection covers `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`.
- Microsoft Learn - Working with AppLocker rules
  (https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/working-with-applocker-rules).
  Rule collection types, publisher rule anatomy, Merge semantics.
- EventSentry IFEO validation reference
  (https://eventsentry.com/documentation/threatdetection/HTML/persistence_debugger.html).
  Commercial EDR flagging pattern on IFEO Debugger writes.

## Related tasks

- R032 shipped `pre-launch-ip-guard.ps1` sidecar (PR #26, squash `75d9d4f`).
- R033 shipped soft wrapper wiring + `docs/PRE-LAUNCH-GUARD-WIRING.md` (PR #27, squash `719c18c`).
- R036 produced the design round for this hard-block layer
  (`reports/R036-t12iii-design.md` in the companion project).
- T-12-IV (future, conditional): Packaged App AppLocker rule for Start Menu tile enforcement, if
  R038 VM testing finds the Start Menu gap unacceptable.
- T-18 (backlog): residential/mobile paid-proxy matrix.
- T-44 part II (backlog): sign the kit's own `.ps1` / `.cmd` files so SAC activation does not
  break the wrapper.
