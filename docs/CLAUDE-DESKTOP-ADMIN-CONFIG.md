# Claude Desktop managed-config (optional supply-chain hardening)

**Audience:** single-user and small-team Windows installations that run the Claude Desktop
app alongside this kit. Complements the kit's network-layer kill switch; does **not** replace
it. On a Team or Enterprise plan the same keys ship from Anthropic's Admin Console via MDM/GPO
— this document covers the same keys deployed locally through the Windows registry.

---

## Why

This kit's WFP rules close the network-egress leak: when the tunnel drops, an AI app's packets
are refused at the kernel. They do **not** stop malicious code that runs *inside* a trusted
Claude Desktop process after the user installed a compromised extension — the network traffic
from such code looks like legitimate Claude egress.

Two 2026 incidents against adjacent AI tooling show that layer is a real attack surface:

- **Cursor VS Code Extension Marketplace, 2026-10-29 (2:27 am – 1:35 pm PT).** Malicious
  versions `Anthropic.claude-code` 2.1.312 and 2.1.313 for Windows and macOS were served
  from Cursor's marketplace for about eleven hours. The payload attempted to install a
  persistent SSH backdoor. Cursor traced the breach to a stolen access key at a third-party
  AI provider (Fireworks AI); the genuine Anthropic extension was not compromised.
- **Vite dev server, CVE-2026-140097.** Every `vite` release from 4.0.0 until 6.4.6 / 7.3.8 /
  8.1.7 / 8.2.6 / 8.3.7 (fixes on npm 2026-11-09, CISA KEV 2026-12-11) accepts crafted
  unauthenticated HTTP requests to `/_sw_rpc` that read files or execute code in the Node.js
  process, when the server listens on the network (`--host` / `server.host`). Observed
  post-exploitation toolkits sweep for Claude Code, Codex, Antigravity and Gemini CLI
  credentials and plant Havoc implants or SSH keys on the host.

Pattern: a legitimate auto-update or plugin channel in a trusted developer tool becomes a
delivery lane for attacker code. Anthropic exposes **managed-config** registry keys that lock
down Claude Desktop's own equivalent channels (desktop extensions, plugin marketplaces, local
MCP servers). Setting them defends against the same class of attacks against Claude Desktop.

---

## Where the policy lives (Windows)

Per Anthropic's "Deploy with MDM" documentation, Windows settings sit **directly under**
one of two registry keys — not in any subkey:

- `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Claude` — machine-wide (requires Administrator).
- `HKEY_CURRENT_USER\SOFTWARE\Policies\Claude` — per-user (no Administrator required).

**The hives are not merged.** If **any** `REG_SZ`, `REG_EXPAND_SZ`, or `REG_DWORD` value sits
directly under `HKLM\SOFTWARE\Policies\Claude` (including the key's unnamed default and an
empty string), Claude Desktop ignores `HKCU\SOFTWARE\Policies\Claude` **entirely**. Pick one
hive per deployment.

**Avoid `REG_EXPAND_SZ`.** A single `REG_EXPAND_SZ` value directly under HKLM disables
user-hive policy without supplying any configuration. Stick to `REG_SZ` for strings and
`REG_DWORD` for booleans.

**macOS / Linux equivalents** (not Windows, listed for completeness):

- macOS: a configuration profile (`.mobileconfig`) deployed via MDM.
- Linux: `/etc/claude-desktop/managed-settings.json`.

See Anthropic's [Deploy with MDM](https://claude.com/docs/third-party/claude-desktop/mdm) for
the full table of hives, types, and precedence.

---

## Recommended minimal hardening (single-user HKCU)

The following `.reg` file disables desktop extensions entirely, disables user-added plugin
marketplaces, and explicitly whitelists an empty marketplace list. It requires no
Administrator rights and is reversible.

```reg
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\SOFTWARE\Policies\Claude]
"isDesktopExtensionEnabled"=dword:00000000
"userPluginMarketplacesEnabled"=dword:00000000
"allowedPluginMarketplaces"="[]"
```

What each key does (from Anthropic's "MCP, plugins, skills, and hooks" and "Set up a plugin
marketplace" docs):

| Key | Type | Value above | Effect |
|---|---|---|---|
| `isDesktopExtensionEnabled` | `REG_DWORD` | `0` (= `false`) | Installed `.dxt` / `.mcpb` desktop extensions do not load. Default changed from `true` to `false` on third-party deployments in Claude Desktop v1.40609.0; setting it explicitly is belt-and-suspenders. |
| `userPluginMarketplacesEnabled` | `REG_DWORD` | `0` (= `false`) | Users cannot add or use their own plugin marketplaces from the in-app Plugins page. |
| `allowedPluginMarketplaces` | `REG_SZ` | `[]` | JSON array of trusted marketplaces, encoded as a string. Empty array = no marketplace is trusted. |

For a machine-wide deployment on a shared workstation, switch the hive to
`HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Claude` and run `reg import` from an elevated prompt.

---

## Why this document does **not** recommend `isDesktopExtensionSignatureRequired=true`

Anthropic ships the managed-config key `isDesktopExtensionSignatureRequired`. Setting it to
`true` is intended to reject every unsigned `.mcpb` / `.dxt` extension while allowing signed
ones to load. **As of this writing, do not enable it on a production workstation.**

Upstream issue
[modelcontextprotocol/mcpb #305](https://github.com/modelcontextprotocol/mcpb/issues/305)
documents that Claude Desktop's shared `verifyMcpbFile` routine ships a PKCS#7 verification
stub which throws "not yet implemented" and the enclosing `try` / `catch` returns
`{ status: "unsigned" }` for **every** package — signed or not. With the policy on, Claude
Desktop therefore refuses every desktop extension in practice, including ones carrying a
valid Anthropic signature. The reporter notes the finding is derived from the shipped code,
not from running the policy on a device; the related upstream issues #260 / #276 / #277
remain open at the time of the Deep Research that fed this document.

When upstream fixes the verifier, revisit this guidance and layer
`isDesktopExtensionSignatureRequired=dword:00000001` on top of the three keys above.

---

## How to apply

1. Confirm Claude Desktop is installed:
   ```powershell
   Get-AppxPackage -Name AnthropicClaude* | Select-Object Name, Version, PackageFamilyName
   ```
   An empty result means the app is not installed and these keys have no effect.
2. Save the `.reg` snippet above to `claude-managed-config.reg` on a local disk.
3. Close Claude Desktop (tray icon → **Quit**). The app reads managed-config on launch.
4. Import the keys without admin rights (HKCU version):
   ```powershell
   reg import "$env:USERPROFILE\Downloads\claude-managed-config.reg"
   ```
   Or, for the HKLM version, open an elevated PowerShell first.
5. Launch Claude Desktop. The in-app Plugins page should now be read-only or absent for the
   affected sections.

---

## How to verify

- `reg query "HKCU\SOFTWARE\Policies\Claude"` lists the three values exactly as above.
  Replace `HKCU` with `HKLM` for a machine-wide deployment.
- Open Claude Desktop → **Settings** → **Plugins**. Claude Desktop writes the resolved
  managed-config into a `managed-config.txt` file in its diagnostic report; compare the
  three key names to catch typos (per Anthropic's plugin-marketplaces docs).
- Attempt to install a locally built `.mcpb` desktop extension — the install should be
  blocked by `isDesktopExtensionEnabled=false`.

---

## Trade-offs

- **Any legitimate `.mcpb` desktop extension stops loading.** If a workflow depends on a
  specific extension, leave `isDesktopExtensionEnabled` unset (or `=1`) and whitelist the
  trusted marketplace in `allowedPluginMarketplaces` instead. See Anthropic's plugin
  marketplace schema for entry fields.
- **These keys do not cover every supply-chain lane.** Nothing here prevents a user from
  pasting a malicious MCP server config into the app's own `configLibrary/` file or into
  Claude Code's local settings. See `allowedPluginMcpServers` and `isLocalDevMcpEnabled` in
  Anthropic's docs for the MCP-server-level counterparts.
- **The kit's network-layer rules still matter.** A fully disabled extension surface does
  not remove the risk of a compromised `.vsix` / `.exe` executing in the user's own
  profile. Keep the kill switch enabled.
- **Team / Enterprise plans deliver the same keys via Admin Console.** Setting them locally
  is for single-user Pro, Free, and standalone deployments; on a managed fleet, prefer the
  Admin Console path so the keys travel with user identity rather than per-device.

---

## References

- Anthropic — [Enterprise configuration for Claude Desktop](https://support.claude.com/en/articles/12622667-enterprise-configuration). Policy table, GPO/Intune deployment on Windows, HKLM/HKCU precedence.
- Anthropic — [MCP, plugins, skills, and hooks](https://claude.com/docs/third-party/claude-desktop/extensions). Semantics of `isDesktopExtensionEnabled`, `isDesktopExtensionSignatureRequired`, `userPluginMarketplacesEnabled`.
- Anthropic — [Set up a plugin marketplace](https://claude.com/docs/third-party/claude-desktop/plugin-marketplaces). `allowedPluginMarketplaces` entry schema and registry string encoding.
- Anthropic — [Deploy with MDM](https://claude.com/docs/third-party/claude-desktop/mdm). Registry paths, `REG_EXPAND_SZ` warning, hive precedence, Linux managed-settings.json.
- Anthropic — [Configuration changelog](https://claude.com/docs/third-party/claude-desktop/configuration-changelog). `isDxt*` → `isDesktopExtension*` key rename; default-value changes.
- Cursor — [Security notice: malicious Anthropic.claude-code 2.1.312 / 2.1.313](https://cursor.com/blog/claude-code-extension-security-notice). Timeline (2026-10-29, 2:27 am – 1:35 pm PT), VSIX SHA-256 indicators, SSH-backdoor payload, root-cause Fireworks AI credential theft.
- CVE — [CVE-2026-140097: Vite dev-server `/_sw_rpc` RCE](https://www.mend.io/blog/vite-cve-2026-140097-exposed-dev-servers/). Fix versions, CISA KEV 2026-12-11, post-exploitation credential sweep targets.
- Bug — [modelcontextprotocol/mcpb #305](https://github.com/modelcontextprotocol/mcpb/issues/305). `isDesktopExtensionSignatureRequired=true` currently refuses every extension including signed ones; follow for fix status before enabling.
