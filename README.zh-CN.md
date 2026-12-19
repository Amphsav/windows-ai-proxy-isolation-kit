> **English Summary:** App-scoped WireGuard and AmneziaWG kill switch (`Variant B`, v2.3) for Windows 10/11. Pins AI apps, CLIs, MCP runtimes, and your chosen AI browser strictly to the VPN tunnel without setting a global outbound block, prevents accidental launches of local-only browsers via IFEO `FilterFullPath`, and verifies `0` leaked packets with `pktmon`.

# Windows AI 代理与 VPN 出口隔离工具包 (`Variant B` · v2.3)

<p align="center">
  <a href="README.md">🇺🇸 English</a> &nbsp;|&nbsp;
  <a href="README.ru.md">🇷🇺 Русский</a> &nbsp;|&nbsp;
  <strong>🇨🇳 中文</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square&logo=windows" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square&logo=powershell" alt="PowerShell 5.1+" />
  <img src="https://img.shields.io/badge/Tunnel-AmneziaWG%20%7C%20WireGuard-88171A?style=flat-square" alt="AmneziaWG and WireGuard" />
  <img src="https://img.shields.io/badge/Release-v2.3-2EA043?style=flat-square" alt="Release v2.3" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

> **面向 Windows 10/11（含家庭版 Home）的一键应用级 Kill Switch（支持 AmneziaWG 3.x 与 WireGuard）。** 将 AI 客户端（Claude、ChatGPT/Codex、Gemini/Antigravity、OpenCode、Grok、Perplexity Comet）、MCP 工具链及指定 AI 浏览器严格锁定在隧道 IP 内（内置 `pktmon` 抓包证明 `0` 泄漏），在 VPN 开启时通过 Windows IFEO（`FilterFullPath`）阻止误开本地直连浏览器，彻底堵住 IPv6 / WebRTC / DNS / S0 待机唤醒 / 杀毒软件 HTTPS 劫持泄漏，并且**绝不会导致 Windows DNS、NLA 或 Wi-Fi 断网变砖**。

---

## 核心架构 (`Variant B` — 应用级 Kill Switch + IFEO 浏览器隔离)

```mermaid
flowchart TD
    A["Windows 10/11 工作站<br/>DefaultOutboundAction = Allow（系统与 Wi-Fi 永不断网）"] --> B{"VPN 隧道（AmneziaWG / WireGuard）<br/>已连接且出口国家验证通过？"}
    B -- "是（VPN ON）" --> C["AI 应用、CLI、MCP、AI 专用浏览器<br/>严格绑定隧道 IPv4 + loopback"]
    B -- "是（VPN ON）" --> D["本地直连浏览器（Firefox / Yandex 等）<br/>通过 IFEO FilterFullPath 禁止启动 + WFP LocalOnly 双层防护"]
    B -- "否（断线 / S0 休眠 / VPN OFF / 熔断）" --> E["持久化 WFP Action=Block（IPv4 + 7 个 IPv6 前缀）<br/>物理网卡 0 数据包泄漏"]
    B -- "否（VPN OFF / 紧急回滚）" --> F["秒级解除 IFEO → Edge 与本地浏览器<br/>恢复直连 Wi-Fi 正常上网"]
```

### 方案对比：全局防火墙阻断 vs `Variant B`（本工具包）vs 硬件路由器

| 维度 | 全局 `DefaultOutboundAction = Block` | **本工具包 (`Variant B` v2.3)** | 旁路 OpenWrt / GL.iNet 路由器 |
|---|---|---|---|
| **VPN 断线或 S0 休眠唤醒** | 极易导致 DNS / Wi-Fi 彻底断网 | AI 与专用浏览器 0 泄漏锁定；Edge 与系统正常在线 | 整个局域网断网，PC 系统无损 |
| **Windows IPv6 泄漏防护** | 容易漏掉 Happy Eyeballs 或破坏 `::1` | 每个进程 7 个 IPv6 前缀 + 物理网卡关闭 `ms_tcpip6`（保留 `::1`） | 网关层统一阻断 |
| **本地直连浏览器分离** | 一刀切 | `VPN ON` 时 IFEO 禁启 + WFP 拦截；`VPN OFF` 时秒解锁 | 需划分独立 VLAN/SSID |
| **紧急回滚** | 导入旧 `.wfw` 常损坏防火墙 | `rollback.ps1` 先于互斥锁解除 IFEO，仅清理 `VPN-Guard-*` 规则 | 拔线直连 |
| **部署门槛** | Windows Home 风险高 | 10 分钟 AI 提示词引导或 4 条 PowerShell 命令 | 需额外硬件设备 |

---

## 快速上手

### 方式一：使用任意 AI 编程助手 10 分钟全自动部署（推荐）
1. 下载或克隆本仓库（例如放到 `C:\Tools\windows-ai-proxy-isolation-kit`）。
2. **以管理员身份**启动你的 AI 助手（Claude Code、Grok CLI、Codex、OpenCode、Gemini CLI、Antigravity、Cursor）。
3. 打开 **[docs/AI-SETUP-MASTER-PROMPT-ZH.md](docs/AI-SETUP-MASTER-PROMPT-ZH.md)**，填写 6 行用户信息卡片并发送——AI 会先执行 **阶段 0a**（交互式确认你的多浏览器/单浏览器分工与杀毒软件 HTTPS 排除项），再安全推进 7 个分步验收阶段。

### 方式二：管理员 PowerShell 4 步手动部署
```powershell
# 第 1 步：无修改预检 .conf 文件（-DryRun）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai -DryRun

# 第 2 步：安装隧道服务、应用级 Kill Switch、守护进程与桌面安全 .lnk 快捷方式
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai

# 第 3 步：应用 Windows 10/11 系统防泄漏配置（出差/酒店/手机热点笔记本请加 -UseDhcpWifiDns）
# 注意：Windows GeoId（美国 244）与 Chrome countryid_at_install（美国 21843）编码不同！
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
  -All -Timezone "Eastern Standard Time" -GeoId 244

# 第 4 步：执行 pktmon 数据包级 0 泄漏实测（同时验证普通 Wi-Fi 保持可用）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
```

完成后请对照 **[docs/MANUAL-CHECKLIST-ZH.md](docs/MANUAL-CHECKLIST-ZH.md)** 进行 3 分钟人工复核。

---

## 常见问题 (FAQ)

### 为什么 WireGuard Windows 防火墙 Kill Switch 会导致断网？
传统教程通常启用全局 `DefaultOutboundAction = Block`、禁用系统内置 `CoreNet-*` 规则，或将计划任务绑定到防火墙事件 `EventID 2071/2073`。一旦 VPN 断开或从 S0 休眠唤醒，`Dnscache`/`NlaSvc` 无法解析域名，导致系统彻底断网。`Variant B` 始终保持 `DefaultOutboundAction = Allow`，仅针对 AI 客户端与指定浏览器做出口绑定。

### Windows IPv6 泄漏 VPN 怎么修且不破坏 localhost (`::1`)？
切勿在注册表设置全局 `DisabledComponents = 0xFF`，否则会破坏 `::1` 与本地 MCP 服务。本工具包仅在物理 Wi-Fi/以太网卡上取消 `ms_tcpip6` 绑定、禁用 Teredo/6to4/ISATAP，并在 WFP 中对每个 AI 进程封锁 7 个 IPv6 前缀（含 `::ffff:0:0/96` 与 `64:ff9b:1::/48`），完整保留 `::1`。

### Chrome 的 WebRTC 泄漏如何不用插件彻底关闭？
通过 Chromium/Edge 官方组策略写入 `WebRtcIPHandling = disable_non_proxied_udp`（Chrome）与 `WebRtcLocalhostIpHandling = disable_non_proxied_udp`（Edge），访问 `chrome://policy` 与 `https://browserleaks.com/webrtc` 确认 `No Leak`，无需安装会增加指纹特征的第三方插件。

### 应用级 Kill Switch 与全局防火墙的核心区别是什么？
应用级 Kill Switch 仅把目标可执行文件（`chrome.exe`、`claude.exe`、`codex.exe`、`node.exe`、`python.exe`、`comet.exe` 等）锁定到隧道 IP 与回环地址；在 `v2.3` 中还可将本地网银浏览器写入 `LocalOnlyBrowserPaths`，开启 VPN 时禁止启动，关闭 VPN 时秒解锁，兼顾安全与日常体验。

### 当手机运营商（白俄罗斯 A1 / МТС、俄罗斯部分地方运营商）在晚高峰阻断或限速 WireGuard UDP 握手时怎么办？
即便本工具包已支持的 AmneziaWG v3.1 混淆（T-41 / PR #4）也无法总是穿透最严厉的 DPI。此时请将传输切换到 **基于 TCP/443 的 VLESS + REALITY + XTLS-Vision**（通过 sing-box 1.14+）：它伪装为对主流 HTTPS 网站的真实 TLS-1.3 握手，是 2026 年俄罗斯与白俄罗斯 DPI 对抗的事实标准。看门狗、应用级 Kill Switch 与 `pktmon` 零泄漏证明在 sing-box 之上运行方式与在 AmneziaWG 之上完全一致——客户端分步配方（安装、`config.json` 模板、服务注册、与 `install.ps1 -TunnelClient SingBox` 集成）见 **[docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md)**。

### 如何在这台 Windows 设备上做设备退役清理（出售、转让、从 1P 迁移到 3P、MSIX 升级导致缓存损坏后的干净重装）？
先执行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1` 进入默认 dry-run 预览——脚本会列出将要被移动的路径；确认后再加上 `-Execute` 把这些路径隔离到 `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\`。脚本**从不**调用 `Remove-Item`——所有路径都通过 `Move-Item` 移入隔离区，任何时候都可以把文件 `Move-Item` 回原位做回滚。脚本枚举 10 处已知 Claude 路径（CLI 主目录 `.claude\`、两个配置文件、Desktop roaming、MSIX 用户数据及其中约 13 GB 的 Cowork Hyper-V VM `Claude-Data\`、经典 Squirrel 安装、3P 模式残留、CLI Node 数据），支持 `-IncludeCredentials` + `-ConfirmCredentials` 清理 Windows 凭据管理器、`-IncludeProjectClaudeDirs` + `-ProjectRoots` 清理项目级 `.claude\` 文件夹、以及 `-CleanTimeMcp` 对 `mcpServers` 中的 `"time"` 条目做外科式删除。使用前请先阅读 **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)**——里面涵盖了 15 CFR §746.8 / OFAC 说明、13 GB Hyper-V VM 警告、MSIX 重装陷阱（HRESULT `0x80073CF6`）与完整的隔离模型。

### 想要一条命令就完成干净重装——`install.ps1` 能否自动先擦状态再重装？
可以——给 `install.ps1` 加上 `-ResetState` 开关。它会在安装器 Phase 1 之前运行 `clean-claude-state.ps1 -Execute -SkipConfirmation`，并通过交互式 `Y/N` 提示先对 Claude MSIX 执行 `Remove-AppxPackage`（这一步正是避免「半死」状态的关键——否则下一次 MSIX 安装会以 HRESULT `0x80073CF6` 失败；claudeissues `#56949`、`#66635`、`#73505`、`#87314`）。`-DryRun` 可预览完整计划而不做任何改动。`clean-claude-state.ps1` 的其他开关不会透传——若需要 `-IncludeCredentials`、`-IncludeProjectClaudeDirs` 或 `-CleanTimeMcp`，请直接运行清理脚本。详见 [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md) 的「Integration with install.ps1 -ResetState」章节。

### 如何在点击 Claude 之前就确认隧道是活的、真实出口 IP 仍然是美国的——而不是等 watchdog 三分钟后再检查？
执行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-launch-ip-guard.ps1`。脚本 dot-source `VPNGuard-Common.ps1`，以 `$script:TunnelIp` 作为 `curl --interface` 的绑定地址调用 `Get-CfTrace`（隧道掉线时请求无法回落到物理网卡），将 Cloudflare trace 分类为一个判决（`PASS_STATIC_EXIT` / `PASS_LOC_EXIT` / `WARN_FALLBACK_EXIT_IP` / `FAIL_FALLBACK_EXIT_IP_DRIFT` / `FAIL_BLOCKED_ORIGIN` / `FAIL_UNBOUND` / `FAIL_UNREACHABLE`），通过 / 警告退出 `0`、IP 漂移（隧道在线但出口不对）退出 `2`、隧道不在线退出 `3`。只读、无需 Admin、不调用任何 `Set-*`/`Add-*`——只在 `%ProgramData%\VPN-Guard\` 下写一份 JSON 报告和一行日志。`-Mode Warn` 仅记录不阻拦；`-Mode Report` 作静默探测。填补了隧道掉线与下一个 `vpn-watchdog.ps1` 周期（约 3 分钟）之间的竞争窗口——watchdog 仍是周期扫描，而本脚本是**第一字节之前**的闸门。

---

### 有没有一键同时运行预启动守护并启动 Claude 的方式？
有——v2.3 在 `scripts\buttons\` 内附带两个 wrapper `.cmd` 文件（经 `install.ps1` 复制到 `%ProgramData%\VPN-Guard\`），以及两个桌面 `.lnk` 快捷方式：**Claude Code (Guarded)** 和 **Claude Desktop (Guarded)**。双击一次先运行 `pre-launch-ip-guard.ps1 -Mode Block -Quiet`；退出码 `0` 时启动 Claude，退出码 `2`/`3` 时打印一个带 log 和 JSON 路径的横幅并 `pause`，让你看清原因。计划任务 `VPN-Guard-PreLaunchIpGuard` 在登录以及每次 NetworkProfile 事件（ID 10000）时刷新 JSON 基线。完整接线说明（触发器、排错、如何禁用）见 [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md)。

---

### 直接双击 `claude.exe` 或在终端输入 `claude` 在 Guarded wrapper 启动之前就会泄漏真实 IP。工具包能否在操作系统层强制启用 wrapper？
可以——给 `install.ps1` 加 `-HardBlockClaude` 开关。它会为 `claude.exe` 写入 IFEO Debugger 键（每一次 `CreateProcessW` 对该 basename 的调用都会被重定向到 VPN-Guard wrapper——wrapper 先运行 sidecar，仅在退出码 `0` 时经 `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App` 启动 Claude；PSM 激活按 MITRE T1546.012 绕过 IFEO），并合并一条 AppLocker SCRIPT 规则禁止 `fnm_multishells` 下的 `claude.ps1`（`AppIDSvc` 置为 Automatic + Started）。回滚：`install.ps1 -RemoveHardBlock` 或 `remove-hardblock-policy.ps1 -Diagnostic`（只读状态快照）。取舍：若 wrapper 被删则有「变砖」风险；Microsoft Defender 可能将 IFEO 写入标记为 T1546.012 持久化（先给 `C:\ProgramData\VPN-Guard\` 添加 Defender 排除项）；Start Menu 磁贴和任务栏固定仍通过 PSM 绕过 IFEO——请取消固定。完整讨论见 [docs/HARD-BLOCK-WIRING.md](docs/HARD-BLOCK-WIRING.md)。

---

### 我想要架构级隔离——AI 在自己的 VM，VPN 在另一台 VM，宿主完全不动。本工具包支持吗？
支持——作为可选的 **Variant A** 配方，与默认的宿主级 **Variant B**（WFP + IFEO + 看门狗）并存。Variant A 使用一台位于私有虚拟交换机上的 OpenWrt 网关 VM，把 VPN 放在网关里（nftables fail-closed，`lan → wan` 无转发规则），再配一台只接私有 NIC 的 Windows 11 Pro 工作区 VM——任一 VM 宕机，工作区立刻物理离线。`apply-os-hygiene.ps1` 和 `pre-launch-ip-guard.ps1` 在工作区 VM 内运行方式与在裸宿主上完全一致。需要 Windows 11 Pro/Enterprise + 16 GB 内存 + 50 GB SSD，嵌套虚拟化额外 CPU 开销 ~5-10%。分步配方（6 个阶段、排错表、已知限制）见 **[docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md)**。

---

## 仓库结构

| 文件 | 说明 |
|---|---|
| [README.md](README.md) · [README.ru.md](README.ru.md) · [README.zh-CN.md](README.zh-CN.md) | 三语项目总览与 SEO FAQ（EN / RU / ZH）。 |
| [docs/AI-SETUP-MASTER-PROMPT-EN.md](docs/AI-SETUP-MASTER-PROMPT-EN.md) · [RU](docs/AI-SETUP-MASTER-PROMPT-RU.md) · [ZH](docs/AI-SETUP-MASTER-PROMPT-ZH.md) | 一键式 AI 助手部署提示词（Phase 0a 浏览器/杀软问询 + 7 个安全阶段）。 |
| [docs/MANUAL-CHECKLIST-EN.md](docs/MANUAL-CHECKLIST-EN.md) · [RU](docs/MANUAL-CHECKLIST-RU.md) · [ZH](docs/MANUAL-CHECKLIST-ZH.md) | 完整的人工核验清单（IPv6、DNS/DoH、Ping/RTT/MTU/JA4T、NTP/TZ/`countryid_at_install`、WebRTC、杀软 TLS MITM、Google 账号与移动网络）。 |
| [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) | 完整的 4 层技术指纹审计参考（俄语）。 |
| [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md) | 确定性 7 块只读 PowerShell 审计提示词（面向快速 Flash 级别模型）。 |
| [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md) | 5 个致命 Windows Kill Switch 反模式复盘与 `Variant B` 数学分析。 |
| [docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md](docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md) | 通过 Claude Desktop managed-config 注册表策略可选加固供应链（desktop extensions、plugin marketplaces、本地 MCP 服务器）。 |
| [docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md) | 可选的 DPI 抗阻断传输配方（sing-box 1.14+ 搭配 VLESS+REALITY+XTLS-Vision 承载于 TCP/443），适用于手机运营商阻断 WireGuard 握手的用户——工具包的看门狗、Kill Switch 与零泄漏证明在 sing-box 之上与在 AmneziaWG 之上完全相同地工作。 |
| [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md) | `clean-claude-state.ps1` 的设备退役配方——定位（设备退役清理，而非账户切换）、15 CFR §746.8 / OFAC 说明、`Claude-Data\` 中 13 GB Hyper-V VM 警告、MSIX 重装陷阱（HRESULT `0x80073CF6`）、`Move-Item` 隔离模型、6 个使用示例、故障排查表。 |
| [scripts/install.ps1](scripts/install.ps1) | 一键安装器（`-DryRun`、AmneziaWG/WireGuard 自动识别、`.conf` SID ACL 锁定、隧道干净重装、桌面 `.lnk` 快捷方式）。`-ResetState` 开关会在 Phase 1 之前以交互式 `Y/N` 先 `Remove-AppxPackage` MSIX、再运行 `clean-claude-state.ps1 -Execute -SkipConfirmation`，避免下一次 Claude Desktop 重装遇到 HRESULT `0x80073CF6`。 |
| [scripts/config.example.psd1](scripts/config.example.psd1) | 零机密配置模板（`AiBrowserPaths`、`LocalOnlyBrowserPaths`、`SingleBrowserMode`、`EnableLocalBrowserLaunchBlock`、`AvProduct`）。 |
| [scripts/VPNGuard-Common.ps1](scripts/VPNGuard-Common.ps1) | 核心库：IPv4 范围/CIDR 补码数学、7 个 IPv6 前缀、通过 CIM 的 WFP 增量下发、MSIX/CLI/Comet 发现、IFEO `FilterFullPath` 管理器。 |
| [scripts/apply-os-hygiene.ps1](scripts/apply-os-hygiene.ps1) | Windows 10/11 自动化防泄漏配置（IPv6、DNS/`-UseDhcpWifiDns`、SMHNR、TZ/`GeoId`、拒绝位置访问、S0 Disconnected、Chrome/Edge 策略、手动锁定 GoogleUpdater）。 |
| [scripts/vpn-toggle.ps1](scripts/vpn-toggle.ps1) | 安全的 `On` / `Off` / `BackupPIA` 处理器，支持过期握手自动重启、IFEO 生命周期管理、故障时保留 Wi-Fi。 |
| [scripts/vpn-watchdog.ps1](scripts/vpn-watchdog.ps1) | 智能 S0/启动守护进程，含防抖动 Circuit-Breaker 和 `SleepKill`（`PT0S`）。 |
| [scripts/test-zero-leak-pktmon.ps1](scripts/test-zero-leak-pktmon.ps1) | 数据包级 `pktmon` 零泄漏证明 + 正向 Wi-Fi 对照（JSON 结果）。 |
| [scripts/rollback.ps1](scripts/rollback.ps1) | 安全的紧急回滚（先于互斥锁释放 IFEO、关闭 AI 应用、仅清理 `VPN-Guard-*` 规则）。 |
| [scripts/clean-claude-state.ps1](scripts/clean-claude-state.ps1) | 所有者侧设备退役清理：以 `Move-Item`（永不 `Remove-Item`）将本机 Claude Code / Desktop 本地状态移入隔离区——默认 dry-run、SHA-256 清单、可选清理凭据管理器 + `mcpServers.time` 外科式删除、对 `-QuarantineRoot` 启用 `ValidateScript`，详见 **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)**。 |
| [scripts/pre-launch-ip-guard.ps1](scripts/pre-launch-ip-guard.ps1) | 启动前独立 IP 探测 sidecar——dot-source `VPNGuard-Common.ps1`、经 `$script:TunnelIp` 调用 `Get-CfTrace`、把 `Kind` 映射为 `PASS_*` / `WARN_*` / `FAIL_*` 判决，退出码 `0` / `2` / `3`；`Mode=Block|Warn|Report`；JSON 架构 `vpn-guard/pre-launch-ip-guard/v1` + 一行日志写到 `%ProgramData%\VPN-Guard\`；只读、无需 Admin，填补隧道掉线与下一个 `vpn-watchdog.ps1` 周期之间的竞争窗口。 |
| [scripts/buttons/claude-cli-guarded.cmd](scripts/buttons/claude-cli-guarded.cmd) | Claude Code CLI 的预启动守护 wrapper——运行 `pre-launch-ip-guard.ps1 -Mode Block -Quiet`，仅在退出码 `0` 时经新 `cmd.exe` 窗口启动 `claude`；非标准安装可通过环境变量 `CLAUDE_CLI_EXE` 覆盖。由 `install.ps1` 复制到 `%ProgramData%\VPN-Guard\`，桌面快捷方式名为 "Claude Code (Guarded)"。 |
| [scripts/buttons/claude-desktop-guarded.cmd](scripts/buttons/claude-desktop-guarded.cmd) | Claude Desktop (MSIX) 的预启动守护 wrapper——运行 `pre-launch-ip-guard.ps1 -Mode Block -Quiet`，仅在退出码 `0` 时调用注册的 `claude:` URI 处理器；回退路径 `shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`。由 `install.ps1` 复制到 `%ProgramData%\VPN-Guard\`，桌面快捷方式名为 "Claude Desktop (Guarded)"。 |
| [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md) | 预启动 IP 守护的接线指南——两个桌面快捷方式、计划任务 `VPN-Guard-PreLaunchIpGuard`（Logon + NetworkProfile 10000）、`vpn-watchdog.ps1` 基线刷新、排错矩阵、如何禁用、已知限制。 |
| [scripts/apply-hardblock-policy.ps1](scripts/apply-hardblock-policy.ps1) · [scripts/remove-hardblock-policy.ps1](scripts/remove-hardblock-policy.ps1) · [scripts/msix-rebuild-dispatcher.ps1](scripts/msix-rebuild-dispatcher.ps1) · [scripts/buttons/claude-ifeo-wrapper.cmd](scripts/buttons/claude-ifeo-wrapper.cmd) | T-12-III（R037）强制执行层——经 `install.ps1 -HardBlockClaude` 可选启用。`apply-hardblock-policy.ps1 -Mode Apply\|Refresh\|Remove` 写入 `claude.exe` 的 IFEO Debugger 键、将 AppIDSvc 置为 Automatic + Started、合并一条禁止 `fnm_multishells` 下 `claude.ps1` 的 AppLocker SCRIPT 规则，并生成 `hardblock-report.json`。`remove-hardblock-policy.ps1 -Diagnostic` 为只读状态快照。`msix-rebuild-dispatcher.ps1` 是 `VPN-Guard-MSIX-Rebuild` 任务的动作，依次调用 `firewall-policy -LockTunnel` 和 `apply-hardblock -Refresh`。`claude-ifeo-wrapper.cmd` 是 IFEO Debugger 目标，先运行 sidecar，再通过 `explorer.exe shell:AppsFolder\...!App` 启动 Claude（PSM 激活绕过 IFEO）。 |
| [docs/HARD-BLOCK-WIRING.md](docs/HARD-BLOCK-WIRING.md) | 强制执行预启动 IP 守护的接线指南——架构图、三层强制（IFEO、AppLocker SCRIPT、MSIX activation wrapper）、何时启用、取舍（变砖风险、Defender T1546.012 启发式、AppIDSvc 变更）、恢复流程、Defender 排除项配方、已知限制（Start Menu 磁贴绕过、PS 5.1 Constrained Language Mode、重命名二进制绕过、进程镂空、SAC 激活、与第三方 kill-switch 共存）、信息来源。 |
| [docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md) | 可选的 **Variant A** 架构级隔离配方——OpenWrt 网关 VM（私有虚拟交换机 + nftables fail-closed + VPN 位于网关内）+ Windows 11 Pro 工作区 Guest VM（Gen2、TPM 2.0、仅私有 NIC、en-US 区域），在工作区内部运行本工具包的 `apply-os-hygiene.ps1` 与 `pre-launch-ip-guard.ps1`。六个阶段、通过 qemu-img 转换、排错矩阵、已知限制（不支持 Windows Home、嵌套虚拟化 ~5-10% CPU 开销）。仅为文档——此预设不附带脚本。 |
| [scripts/firewall-policy.ps1](scripts/firewall-policy.ps1) | WFP 执行器，支持 `ProbeSyntax`、`LockTunnel`、`LockSetupPIA`、`AllowBackupPIA`、`Status`、`Remove`——由 `install.ps1` 第 7 阶段和计划任务守护进程调用。 |
| [scripts/register-tasks.ps1](scripts/register-tasks.ps1) | 通过 XML 注册三个计划任务（`VPN-Guard-Watchdog-Boot`、`-Watchdog`、`-SleepKill`），主体 `S-1-5-18`（SYSTEM），完整触发器覆盖（Kernel-Power 42/506/507、Power-Troubleshooter 1、NetworkProfile 10000、Boot+Logon）。 |
| [scripts/ai-guard.ps1](scripts/ai-guard.ps1) | `SleepKill` 动作——由 Kernel-Power 42/506 触发器调用，用于在系统休眠时关闭 AI 应用。 |
| [scripts/scrapers/](scripts/scrapers/) | `cloakbrowser` / `Scrapling` 的 fail-closed 二级代理包装模板。 |

---

## 免责声明与许可协议

本仓库仅用于自有 Windows 10/11 设备的**技术性网络出口隔离、泄漏诊断与流量路由控制**，不包含任何验证码绕过、支付欺诈或违规内容。基于 [MIT License](LICENSE) 开源。
