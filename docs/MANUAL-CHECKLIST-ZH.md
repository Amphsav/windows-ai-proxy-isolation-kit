# 登录 AI 平台前的 Windows 人工深度核查清单 (v2.5.1 — 通俗图文版)

> 🌐 **语言切换:** [🇺🇸 English](MANUAL-CHECKLIST-EN.md) | [🇷🇺 Русский](MANUAL-CHECKLIST-RU.md) | **🇨🇳 中文**
>
> **为什么要人工复核：** 脚本负责核验 Windows 底层配置，而以下 7 步让你在浏览器里**亲眼看到 Cloudflare、Claude、ChatGPT/Codex、Gemini 与 Grok 实际接收到的信号**。全程仅需 3–5 分钟，全部 **🟢 绿色** 即可安心使用。

---

## 第 1 步：IPv6 — 头号隐蔽泄漏源（30 秒）
即使 IPv4 已走隧道，Windows 和浏览器也会通过 *Happy Eyeballs* 在 50 毫秒内尝试直连家庭宽带 IPv6。

1. 按 **`Win + R`** → 输入 `ncpa.cpl` → 回车。
2. 右键点击**物理网卡**（**`WLAN / Wi-Fi`** 或 **`以太网`**，切勿动隧道网卡！）→ **属性**：
   - **Internet 协议版本 6 (TCP/IPv6)：** 必须**取消勾选**。*（切勿在注册表设置 `DisabledComponents=0xFF`，否则会破坏 `::1` localhost 和本地 MCP 服务！）*
3. 在 **AI 专用浏览器**中打开 `https://test-ipv6.com/` 与 `https://ipleak.net/`：
   - 🟢 **绿色：** `No IPv6 address detected` / `IPv6: Not detected`（0/10）。
   - 🔴 **红色：** 出现任何原生 IPv6 → 重新运行 `apply-os-hygiene.ps1 -All` 关闭物理网卡 `ms_tcpip6` 及 Teredo/6to4/ISATAP。

---

## 第 2 步：DNS、DoH 与 EDNS Client Subnet（45 秒）
浏览器内置 DoH 或 Windows 并行解析（SMHNR）会绕过隧道向家庭宽带 DNS 发查询。

1. 检查浏览器策略：
   - Chrome：`chrome://policy` → **`DnsOverHttpsMode = off`**、**`WebRtcIPHandling = disable_non_proxied_udp`**，且无残留 `ProxyMode = fixed_servers`（`127.0.0.1:xxxx`）。
   - Edge：`edge://policy` → **`DnsOverHttpsMode = off`**、**`WebRtcLocalhostIpHandling = disable_non_proxied_udp`**。
2. 打开 `https://ipleak.net/` 和 `https://dnsleaktest.com/`（**Extended test**）：
   - 🟢 **绿色：** 仅显示代理出口运营商 DNS 或 Cloudflare（`1.1.1.1`），且归属出口国家。
   - 🔴 **红色：** 出现家庭宽带运营商，或出现 `Google LLC`（`8.8.8.8` 会透传 EDNS Client Subnet，请改用隧道 DNS 或 `1.1.1.1`）。
3. *（出差/酒店/手机热点提示：在物理 Wi-Fi 上加 `-UseDhcpWifiDns` 保留自动 DHCP DNS，仅在隧道 `.conf` 中指定纯净 DNS，兼顾 Captive Portal 与零泄漏。）*

---

## 第 3 步：Ping、TCP RTT、抖动、MTU 1420、TTL 与 JA4T — 真风险 vs 误区

| 指标 | 真实风控信号还是误区？ | 人工检查方法 |
|---|---|---|
| **ICMP Ping（`ping 1.1.1.1`）** | ⚪ **误区** — AI 平台根本看不到你 ping 第三方服务器。 | 无需折腾或禁用 ping。 |
| **TCP RTT 与抖动** | 🟡 **弱信号** — 120–250ms 跨洲延迟本身不会封号；风控关注的是数据中心异常平滑特征。 | 选用**独享 1 对 1 住宅 ISP 静态出口 IP**，避免共享机房 IP。 |
| **MTU `1420` / MSS `~1380`** | 🟡 **次要特征** — WireGuard 标准封装开销 60 字节（`1500 − 60 = 1420`）。PMTU 黑洞只会导致页面卡死，不会单独触发地区封禁。 | 打开大型网页加载流畅不卡顿 → 🟢 **绿色**。 |
| **TTL / 跳数** | 🟡 **弱信号** — Windows 默认 TTL=128，人为篡改 TTL 反而成为异常指纹。 | 保持 Windows 默认 TTL。 |
| **QUIC / HTTP3（UDP/443）** | 🟢 在完整 **L3 隧道**（AmneziaWG/WireGuard）下，UDP/443 走隧道内——**保持开启 QUIC**！*（仅 HTTP/SOCKS5 代理才需要关闭 QUIC。）* | 保持默认。 |
| **JA4 / JA4T（TLS+TCP 指纹）** | 🔴 **强风控信号！** 杀毒软件 HTTPS 劫持与“防关联指纹插件”会直接破坏它。 | 原版 Chrome（无指纹魔改插件）+ 公共 CA 证书（第 6 步）→ 🟢 **绿色**。 |

---

## 第 4 步：时钟偏差（NTP）、时区、语言、`GeoId` 与定位（45 秒）
1. 在 AI 浏览器打开 `https://time.is/`：
   - 🟢 **绿色：** 时间误差 `< 2` 秒，且时区与代理出口地区一致（如美东 `America/New_York`）。
2. 检查 Windows（`Win + I` → **时间和语言** → **日期和时间**）：
   - *自动设置时区：* **关**（已禁用 `tzautoupdate`）。
   - *自动设置时间：* **开**（`W32Time` 运行中）。
   - **隐私和安全性 → 位置：** **关**（阻断 Wi-Fi BSSID 定位）。
3. 在 `chrome://settings/languages` 与 `https://httpbin.org/headers` 中确认首选语言与出口国家一致（如 `English (United States)` `en-US`）→ 🟢 **绿色**。*（Windows 同时保留中文输入法完全正常，不是封号标志。）*
   - **Chrome `DualLayerUserPrefStore` 陷阱（`v2.5.0+`）：** 登录 Google 账号后，云同步的 `account_values.intl.accept_languages` 可能静默覆盖本地 `Preferences.intl`！请直接在 `https://httpbin.org/headers` 核对实际发出的 `Accept-Language`，必要时用 `apply-os-hygiene.ps1 -ChromeAppLocale "en-US"` 锁定 `ApplicationLocaleValue`。
   - **WinINET `ProxyOverride`：** 确认注册表 `Internet Settings\ProxyOverride` 中无残留国内域名（`v2.5.1` 已在 `apply-os-hygiene.ps1 -All` 中自动清理）。

---

## 第 5 步：浏览器隐蔽持久化标记、WebRTC、Cookie 与本地浏览器锁定（1 分钟）
1. **WebRTC：** 打开 `https://browserleaks.com/webrtc` → 🟢 **绿色：** **`No Leak`**（Local/Public IP 均为空）。
2. **99% 的人都会漏掉的 Chromium 隐蔽国家标记（`Local State` + `Preferences`）：**
   - 只要 Chrome/Brave 曾经在原生 IP 下打开过，`User Data\Local State` 会永久残留 `variations_permanent_consistency_country = ["...", "<旧国家>"]`，且 `Preferences` 会记录 `countryid_at_install`（两字母 ASCII 整数：`US = 21843`、`DE = 17477`、`NL = 20044`、`GB = 18242`、`CA = 17217`、`PL = 20556` —— 与 Windows `GeoId` 编码不同！）。
   - 🟢 **绿色：** 要么在 `loc=<EXIT>` 状态下新建纯净 `--user-data-dir` 快捷方式，要么精准清理 `Local State` + `countryid_at_install` + 仅限 AI 域名（`claude.ai`、`anthropic.com`、`chatgpt.com`、`openai.com`、`grok.com`、`x.ai`）的 Cookie/IndexedDB，**100% 保留 `Login Data` 密码和邮箱/GitHub 登录态**！
   - **单浏览器用户：** 登录 AI 前务必完成上述清理。
3. **本地直连浏览器启动锁（IFEO）验证：**
   - VPN 开启时双击已配置的本地浏览器（如 Firefox/Yandex）→ 🟢 **绿色：** 弹出“Proxy ON”友好提示且进程不启动；点击 `VPN OFF` 后秒开。

---

## 第 6 步：杀毒软件 HTTPS MITM 检测 — TLS 证书锁（30 秒）
开启 HTTPS 扫描的杀毒软件会用自有根证书替换网站证书，导致 Cloudflare 立即识别异常 `JA4` 指纹！

1. 在 AI 浏览器打开 `https://claude.ai`（无需登录）→ 点击地址栏左侧**锁/站点设置图标** → **连接安全** → **证书有效** → 查看 **颁发者（Issued By）**：
   - 🟢 **绿色：** 公共根证书 — **`Let's Encrypt`**、**`Google Trust Services`**、**`Cloudflare`**、**`DigiCert`**、**`Sectigo`**。
   - 🔴 **红色：** 杀毒软件根证书（`Kaspersky`、`ESET`、`Avast`、`AVG`、`Bitdefender`、`Dr.Web`、`Norton`、`AdGuard`）！
2. **若为红色：** 请在对应杀软的官方设置界面，将 AI 浏览器及 AI 域名（`claude.ai`、`anthropic.com`、`chatgpt.com`、`openai.com`、`gemini.google.com`、`x.ai`、`grok.com`）加入**加密连接/HTTPS 扫描排除列表**（Kaspersky 同时取消勾选“向网页流量注入脚本”）。Windows Defender 不会劫持 HTTPS。
3. **CLI 工具（Claude Code / Node）：** 为当前用户设置环境变量 `CLAUDE_CODE_CERT_STORE=bundled`，并确保未开启 `NODE_USE_SYSTEM_CA=1`。

---

## 第 7 步：Google 账号地区、手机端与 Tier 4 边界（30 秒）
1. 打开 `https://policies.google.com/terms` → 🟢 **绿色：** 顶部 **Country version** 与出口国家一致（对 Gemini / Antigravity 至关重要）。
2. **手机端与 Chrome Sync：** 切勿在同一时间让手机连家庭 Wi-Fi 登录同一个 Claude/ChatGPT 会话，也不要让 AI 专用浏览器开启跨设备 Chrome Sync。
3. **诚实的 Tier 4 边界：** 网络层隔离无法改变支付卡归属地、历史账号记录或 KYC 验证。重度 CLI 开发建议直接使用官方云端 API（AWS Bedrock / Google Vertex AI）。
