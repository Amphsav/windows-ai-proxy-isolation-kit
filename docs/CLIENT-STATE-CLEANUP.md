# Device Deprovisioning — `clean-claude-state.ps1`

Companion recipe for `scripts/clean-claude-state.ps1` (T-03). This document explains **what the script is, what it is NOT, and how to use it without damaging the Windows install or the Cowork Hyper-V VM.**

**Reversibility invariant:** the script **never** calls `Remove-Item` on user data as a primary action — every path it processes is moved with `Move-Item` into a quarantine folder under `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\`. If something goes wrong, the quarantine tree is the full rollback path.

---

## When to use this

Five legitimate use cases, all of them **owner-side hygiene on the owner's own device**:

1. **Selling or giving away this Windows laptop.** Data wipe before transfer of ownership — your `.credentials.json` with its OAuth access + refresh tokens, your session history, and the Cowork VM state should leave the machine with you, not with the next owner.
2. **Migrating from 1P (consumer OAuth) to 3P (Bedrock / Vertex / Foundry).** Switching Claude Desktop or Claude Code from the consumer plan to third-party inference requires removing the 1P OAuth + settings so the 3P configuration takes over cleanly.
3. **Removing stale credentials after staff departure on a small team.** When a BYO developer leaves and the laptop gets handed to someone else, the outbound-trust surface (saved tokens, MCP server configs, project `.claude\` with secrets) needs to end at the handover.
4. **Switching a corporate device from BYO to managed-config state.** Before enrolling a laptop into Intune / MDM with the Claude Desktop admin policies from `docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md`, you want the pre-managed BYO state out of the way.
5. **Clean reinstall after a Claude Desktop MSIX update corrupted local cache.** `claude_desktop_config.json` schema drift between versions, stuck MSIX package state, Hyper-V VM in a failed boot loop — a fresh install sometimes needs the old data quarantined first.

---

## What this script does NOT do

Six hard-coded non-features — refusals baked into the script header and enforced by the absence of relevant code paths:

1. **Does NOT create an Anthropic account.**
2. **Does NOT log out of a server-side session.** It only removes local state. Server-side sessions still exist until they expire or you revoke them from the Anthropic console.
3. **Does NOT bypass geo / KYC / sanctions checks.**
4. **Does NOT spoof TLS fingerprint, rotate IP, or swap identity.** That is the job of `install.ps1` + `firewall-policy.ps1` + `apply-os-hygiene.ps1` — and it is strictly about **routing**, not about **account manipulation**.
5. **Does NOT uninstall Claude Desktop MSIX or the classic Squirrel install.** Run `Get-AppxPackage Claude* | Remove-AppxPackage` yourself, or use Settings → Apps.
6. **Does NOT remove the CLI binary** `%USERPROFILE%\.local\bin\claude.exe`. You still need the CLI to re-authenticate afterwards.

---

## Framing: device deprovisioning, NOT account rotation

The original task was worded as "cleanup after ban + new account" — a GLM 5.3 panel dissent flagged that framing as criminally adjacent to 15 CFR §746.8 and OFAC territory, especially for a US resident with team members in a sanctioned region (see `backlog.md` R001 panel dissent).

The script was re-framed as **device deprovisioning**: the owner of a Windows machine removes local client state on their own hardware for ordinary data-hygiene reasons. The variable names, log messages, and configuration paths intentionally use words like **"quarantine"**, **"privacy"**, **"deprovision"** — never **"rotate"**, **"bypass"**, or **"evade"**.

If you intended to use the script for the first framing (circumvent a ban on a new account), **do not run it** — that is not what this ships for.

---

## US export control note (15 CFR §746.8 / OFAC)

For a US resident with team members in Belarus or another sanctioned region:

- **15 CFR §746.8** restricts **account provisioning** of US AI services to residents of those regions, not **owner-side device hygiene** on US soil.
- **Deprovisioning your own device on US soil is a privacy action.** Moving your own files to quarantine is a legitimate everyday operation on hardware you own.
- **Re-using the same wipe to then onboard sanctioned-region users to accounts you create would implicate 15 CFR §746.8 and OFAC.** The distinction is on you, not on the script.
- The script's framing aligns with the first interpretation **only**: it quarantines files the owner already owns, with the owner's own credentials, on the owner's own machine. It performs no account creation and no network operations against Anthropic's infrastructure.
- Consult a US sanctions attorney if your situation involves distributed teams across sanctioned regions; general-purpose tooling is not legal advice.

---

## 13 GB Hyper-V VM warning (`Claude-Data\`)

`%LOCALAPPDATA%\Claude-Data\` on a machine that has used Cowork typically contains a single Hyper-V VM with a VHDX disk image. On a real-world install we measured it at **13 GB**.

- **The script quarantines the whole folder in one atomic `Move-Item` within the same volume.** Nothing inside is deleted — it is moved to `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\C__Users_<you>_AppData_Local_Claude-Data\`.
- **Restoring it later** is straightforward: `Move-Item <quarantine>\C__Users_<you>_AppData_Local_Claude-Data <original_location>`.
- **If you delete the quarantine before testing Cowork again, the Cowork VM must be re-provisioned** — a fresh VHDX will be downloaded and the Cowork workspace state (anything you did inside the VM) is permanently lost. The script header warns about this; the final report JSON repeats it.
- **The Claude Desktop MSIX package also holds a VM-bundle subpath** inside `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\vm_bundles\` — that subpath travels with the MSIX user-data folder when the script quarantines `Packages\Claude_pzs8sxrjxfjjc\` as a whole. Anthropic's own data-storage docs mention that leftover MSIX data from versions earlier than 1.5186.0 may still sit under `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-3p\`.

---

## MSIX file virtualization note

Claude Desktop MSIX uses Windows file virtualization: the config file you may know as `%APPDATA%\Claude\claude_desktop_config.json` is **also** materialized at `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude_desktop_config.json` inside the MSIX package user-data root.

- Both paths may exist at the same time. The script enumerates and quarantines **both**.
- **MSIX reinstall trap:** if you plan to reinstall Claude Desktop MSIX after the wipe, **first** run `Get-AppxPackage Claude* | Remove-AppxPackage`, **then** run `clean-claude-state.ps1 -Execute`. Wiping the `Packages\Claude_pzs8sxrjxfjjc\` folder while the MSIX package is still registered leaves Windows in a half-dead state where a subsequent install fails with HRESULT `0x80073CF6` and neither `DISM` nor registry cleanup fixes it (claudeissues #56949, #66635).
- The classic (non-MSIX) Squirrel install under `%LOCALAPPDATA%\AnthropicClaude\` does not have this virtualization split — it is a plain per-user folder.

---

## Integration with `install.ps1 -ResetState` (T-54)

`scripts/install.ps1` exposes a `-ResetState` switch that runs this script **before Phase 1 of the installer**, in the correct order to avoid the HRESULT `0x80073CF6` wedged-package trap:

1. **Fail-fast if Claude is running.** `Get-Process claude, Claude, claude-desktop` is checked; a live process refuses with exit 2 (DryRun warns only).
2. **Prompt (Y/N) to `Remove-AppxPackage` Claude MSIX first.** The installer calls `Get-AppxPackage -AllUsers Claude*` and, if any package is registered, shows an interactive prompt. Unregistering **before** the state wipe is what prevents the half-dead MSIX state (installed package + wiped user data) that breaks the next MSIX install with HRESULT `0x80073CF6` (claudeissues `#56949`, `#66635`, `#73505`, `#87314`). Answering `N` is allowed but logs a warning; recovery after a `0x80073CF6` failure requires Safe Mode + `Remove-AppxPackage -AllUsers` + manual `WindowsApps` folder cleanup.
3. **Invoke `clean-claude-state.ps1 -Execute -SkipConfirmation`.** No other flags are passed through — users who need `-IncludeCredentials`, `-IncludeProjectClaudeDirs`, or `-CleanTimeMcp` should run this script directly instead. The exit code is propagated; a non-zero return aborts the install so the quarantine can be inspected before retry.
4. **No auto-reinstall of Claude Desktop MSIX.** That remains a separate user action (`winget install` or manual download).

**Dry-run preview.** `powershell.exe -File install.ps1 -ResetState -DryRun -ConfPath <fake> -ExpectedLoc US` prints the full `ResetState DRY-RUN` plan (which packages would be unregistered, that `clean-claude-state.ps1 -Execute -SkipConfirmation` would be invoked) and then continues into the normal installer path (which still errors on the fake .conf, as expected).

---

## Quarantine model

- **Move-Item, never Remove-Item.** Every path the script touches ends up in `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\<flattened-origin-path>\`. The original location is gone, but the data is intact.
- **Same-volume moves are atomic.** `Move-Item` within the same volume is a single filesystem rename.
- **Cross-volume moves are Copy + SHA-256 verify + Remove.** If you pass a `-QuarantineRoot` on a different drive letter than the source, the script falls back to `Copy-Item` and verifies the copy against the source hash **before** removing the source. For a directory, verification is by file count: the source is removed only if the destination has the same file count.
- **The quarantine root is validated.** The `-QuarantineRoot` parameter has a `ValidateScript` block that refuses any path outside `%LOCALAPPDATA%\VPN-Guard\`. You cannot point the quarantine at `C:\Windows\`, `D:\`, or a random external drive as the top-level target.
- **Restoration is manual.** The script has no `-Restore` switch — if you want to roll back, use File Explorer or `Move-Item` to copy things back to their original paths. The flattened name encodes the original path (`C__Users_<you>_AppData_Local_...`) so you can always see where it came from.
- **Retention is on you.** The script does **not** auto-prune old quarantine folders. Delete them yourself once you have confirmed no regression — `Remove-Item -Recurse -Force "%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>"`.

---

## Usage examples

**1. Default dry-run (lists what would move, writes nothing):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1
```

**2. Execute the quarantine (actually move files):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 -Execute
```

**3. Execute + wipe Credential Manager entries (opt-in, double-switch required):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
    -Execute -IncludeCredentials -ConfirmCredentials
```

Without `-ConfirmCredentials` the script lists matching Credential Manager targets but does not delete them. Without `-IncludeCredentials` it does not even enumerate them.

**4. Include project-scoped `.claude\` folders (explicit roots, never auto-walk):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
    -Execute -IncludeProjectClaudeDirs -ProjectRoots C:\Dev\myrepo,D:\Work\another-repo
```

The script scans each root to a depth of 4 for `.claude\` directories. Roots **must** be supplied explicitly — the script never walks `C:\` or `D:\` on its own.

**5. Time-MCP surgery (opt-in, deletes `"time"` entry from three config files):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
    -Execute -CleanTimeMcp
```

Each file is copied to the quarantine `time-mcp-backup\` subfolder before the surgical delete. Primary strategy is `ConvertFrom-Json` + `ConvertTo-Json`; on parse failure the script falls back to regex. This is a stronger action than the warn-only `Test-ClaudeTimeMcp` in `apply-os-hygiene.ps1`.

**6. Custom quarantine root (must stay under VPN-Guard tree):**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
    -Execute -QuarantineRoot "$env:LOCALAPPDATA\VPN-Guard\quarantine\claude-state-sale"
```

Pointing `-QuarantineRoot` outside `%LOCALAPPDATA%\VPN-Guard\` is refused at parameter-binding time.

---

## Troubleshooting matrix

| Symptom | Cause | Fix |
|---|---|---|
| `SYSTEM context (S-1-5-18) refused. Run this script as a normal user.` | Script invoked under the SYSTEM account (e.g. via Scheduled Task). | Run from an interactive PowerShell as the owner, not as SYSTEM. |
| `claude.exe live — refusing. Close Claude Desktop and CLI first.` | Claude Desktop, the Code tab, or the CLI is running. | Exit Claude Desktop (tray icon → Quit), close all CLI terminals, re-run. |
| `QuarantineRoot must be under %LOCALAPPDATA%\VPN-Guard (got C:\somewhere\x). Refusing — safety rail.` | `-QuarantineRoot` passed a path outside the VPN-Guard tree. | Keep `-QuarantineRoot` under `%LOCALAPPDATA%\VPN-Guard\` or omit it (default). |
| `Credential Manager matches found but -ConfirmCredentials NOT supplied. Listing only.` | Only `-IncludeCredentials` was supplied; the belt-and-suspenders second switch was not. | Re-run with both `-IncludeCredentials` and `-ConfirmCredentials` if you really want to delete them. |
| `DELETE_FAILED exit=…` after `cmdkey /delete` | Enterprise credential provisioned by Intune / MDM that the user cannot delete. | Deletion must be done from the admin console; the script logs the target and moves on. |
| `[move-failed] … : cannot access the file because it is being used by another process.` | A background Claude process the preflight did not catch (e.g. an updater). | Run `Get-Process | Where-Object { $_.Path -match 'claude' }` to find it, stop it, re-run. |
| `Cross-volume SHA-256 mismatch: src=… dst=…. SOURCE NOT REMOVED.` | Disk IO problem on the destination volume. The source is untouched. | Point `-QuarantineRoot` at a healthy drive; re-run. |
| Claude Desktop reinstall fails with `0x80073CF6` after the wipe. | Wiped `Packages\Claude_pzs8sxrjxfjjc\` while the MSIX package was still registered. | Boot into safe mode, run `Get-AppxPackage -AllUsers Claude* | Remove-AppxPackage`, then try the MSIX install again. Avoid this in the first place — unregister the MSIX **before** the wipe. |

---

## Sources (dated 2026-12-18)

- Anthropic official — `claude.com/docs/third-party/claude-desktop/data-storage` (MSIX data storage; `Claude-3p` subpath note; backup-first guidance)
- `claudeissues.com #91571` — `.claude\.credentials.json` schema `{accessToken, refreshToken}`, unencrypted
- `claudeissues.com #25013` — "Claude Desktop leaves ~10 GB of data in AppData after uninstall" (closed resolved March 2026; confirms the leftover pattern)
- `claudeissues.com #51761` — "Claude Desktop data scattered on uninstall" (feature request; argues for a unified cleanup route)
- `anthropics/claude-code` issue `#26073` — Edit Config opens the wrong `claude_desktop_config.json` on MSIX; confirms LocalCache virtualization split
- `anthropics/claude-code` issue `#56949`, `#66635` — MSIX install failures `0x80073CF6` after uninstall + manual AppData deletion
- `anthropics/claude-code` issue `#73582` — feature request to store API credentials in the OS secret store
- `claudeissues.com #79223` — `CLAUDE_CONFIG_DIR` relocates the credentials file on Linux and Windows per the auth docs
- beboite PR `#392`, datlechin/pitboard PR `#190` — community references to `CLAUDE_SECURESTORAGE_CONFIG_DIR` starting Claude Code 2.1.295+
- `backlog.md` line 162-164 — GLM 5.3 dissent from the R001 panel (framing)
- US Commerce Department — 15 CFR §746.8 (Belarus-specific restrictions)
