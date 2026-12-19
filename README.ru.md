> **English Summary:** App-scoped WireGuard and AmneziaWG kill switch (`Variant B`, v2.3) for Windows 10/11. Pins AI apps, CLIs, MCP runtimes, and your chosen AI browser strictly to the VPN tunnel without setting a global outbound block, prevents accidental launches of local-only browsers via IFEO `FilterFullPath`, and verifies `0` leaked packets with `pktmon`.

# Windows AI Proxy & VPN Egress Isolation Kit (`Variant B` · v2.3)

<p align="center">
  <a href="README.md">🇺🇸 English</a> &nbsp;|&nbsp;
  <strong>🇷🇺 Русский</strong> &nbsp;|&nbsp;
  <a href="README.zh-CN.md">🇨🇳 中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?style=flat-square&logo=windows" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square&logo=powershell" alt="PowerShell 5.1+" />
  <img src="https://img.shields.io/badge/Tunnel-AmneziaWG%20%7C%20WireGuard-88171A?style=flat-square" alt="AmneziaWG and WireGuard" />
  <img src="https://img.shields.io/badge/Release-v2.3-2EA043?style=flat-square" alt="Release v2.3" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
</p>

> **Готовый отказоустойчивый App-Scoped Kill Switch для Windows 10/11 (включая Windows 11 Home) поверх AmneziaWG 3.x и WireGuard.** Привязывает ИИ-клиенты (Claude, ChatGPT/Codex, Gemini/Antigravity, OpenCode, Grok, Perplexity Comet), MCP-рантаймы и выбранный ИИ-браузер строго к туннелю (`0` пакетов утечки по `pktmon`), **запрещает случайный запуск локальных браузеров (Firefox / Яндекс)** при включённом прокси через IFEO `FilterFullPath`, закрывает утечки IPv6 / WebRTC / DNS / сна S0 / антивирусного HTTPS MITM и **никогда не «окирпичивает» Wi-Fi и DNS Windows**.

---

## Что нового в `v2.3`
1. **Запрет ЗАПУСКА локальных браузеров (Firefox, Яндекс и др.) при включённом прокси (Windows 11 Home!):** обратимый механизм `IFEO UseFilter=1 + FilterFullPath` (маркер `VPNGuardRb=1` в 64-bit и `WOW6432Node`, с понятным окном-подсказкой) + второй слой WFP `VPN-Guard-LocalOnly`. При нажатии **`VPN OFF`**, срабатывании Circuit-Breaker или **`ROLLBACK`** (ещё до mutex!) запуск локальных браузеров мгновенно разблокируется — вечный локаут исключён.
2. **Универсальность для любых браузеров и антивирусов:** в `config.psd1` и **Фазе 0a** мастер-промпта ИИ сам находит все браузеры (Chrome, Brave, Edge, Arc, Opera, Vivaldi, Comet, Firefox, Яндекс), спрашивает распределение ролей, поддерживает **режим одного браузера** (`SingleBrowserMode = $true` с безопасной чисткой AI-кук + `Local State` + `countryid_at_install` при 100% сохранении паролей и почт) и даёт точные шаги для любого антивируса (Kaspersky, ESET, Avast, AVG, Bitdefender, Dr.Web, Norton, AdGuard, Windows Defender).
3. **Расширенное покрытие:** 7-й префикс IPv6 `64:ff9b:1::/48` (NAT64 RFC 8215), `Perplexity Comet` (`comet.exe`), `OpenAI.CodexPrimaryRuntime*` (сетевые бинари без лишних утилит), `private_browsing.exe` / `desktop-launcher.exe` Firefox и версионный `service_update.exe` Яндекса.
4. **Мультиязычность и обновлённый ручной чек-лист:** полные версии на **EN / RU / ZH**, включая честный разбор IPv6, DNS/DoH/ECS, пинга/RTT/MTU 1420/TTL/JA4T, `countryid_at_install` и антивирусного HTTPS MITM ([docs/MANUAL-CHECKLIST-RU.md](docs/MANUAL-CHECKLIST-RU.md)).

---

## Архитектура Variant B

```mermaid
flowchart TD
    A["Windows 10/11 ПК<br/>DefaultOutboundAction = Allow (ОС и Wi-Fi не сломаются)"] --> B{"VPN-туннель (AmneziaWG / WireGuard)<br/>поднят и страна подтверждена?"}
    B -- "ДА (Прокси ВКЛ)" --> C["ИИ-приложения, CLI, MCP, ИИ-браузер<br/>→ выходят СТРОГО через Tunnel IPv4"]
    B -- "ДА (Прокси ВКЛ)" --> D["Локальные браузеры (Firefox / Яндекс)<br/>→ запуск закрыт через IFEO FilterFullPath + WFP LocalOnly"]
    B -- "НЕТ (сбой / сон S0 / VPN OFF / Circuit-Breaker)" --> E["Персистентные WFP Action=Block (IPv4 + 7 префиксов IPv6)<br/>→ 0 пакетов от ИИ/Chrome на физ. Wi-Fi"]
    B -- "НЕТ (VPN OFF / Rollback)" --> F["IFEO снят мгновенно → Edge и локальные браузеры<br/>работают напрямую без поломки сети"]
```

### Сравнение подходов

| Критерий | Глобальный `DefaultOutboundAction = Block` | **Этот комплект (`Variant B` v2.3)** | Роутер OpenWrt / GL.iNet перед ПК |
|---|---|---|---|
| **При падении VPN / после сна S0** | Часто ломает DNS, NLA и Wi-Fi намертво | ИИ и Chrome заперты (`0` пакетов), Edge и Wi-Fi живы | Останавливает весь LAN, ПК цел |
| **Защита от IPv6** | Часто ломает `::1` или забывает префиксы | 7 префиксов IPv6 на каждый exe + снятие `ms_tcpip6` с физ. NIC (`::1` жив!) | Закрыто на границе LAN |
| **Локальные банки (Firefox/Яндекс)** | Либо всё через VPN, либо ручные правки | При `ON` запуск закрыт (IFEO + WFP); при `OFF` открываются за 1 секунду | Нужен отдельный VLAN/Wi-Fi |
| **Аварийный откат** | Импорт `.wfw` часто доламывает Брандмауэр | `rollback.ps1` снимает IFEO до mutex и удаляет только `VPN-Guard-*` | Переключить кабель |
| **Сложность** | Высокий риск окирпичить Windows Home | 10 мин с ИИ-мастер-промптом или 4 команды PowerShell | Отдельное железо |

---

## Быстрый старт

### Вариант 1: С ИИ-ассистентом за 10 минут (рекомендуется)
1. Скачай репозиторий (например, в `C:\Tools\windows-ai-proxy-isolation-kit`).
2. Запусти своего ИИ-ассистента (Claude Code, Grok CLI, Codex, OpenCode, Gemini CLI, Antigravity, Cursor) **от имени Администратора**.
3. Открой **[docs/AI-SETUP-MASTER-PROMPT-RU.md](docs/AI-SETUP-MASTER-PROMPT-RU.md)**, заполни 6 строк и отправь ИИ — он проведёт **Фазу 0a** (подбор ролей браузеров и антивируса) и 7 безопасных фаз с подтверждением каждого шага.

### Вариант 2: Ручная установка за 4 шага (PowerShell от Администратора)
```powershell
# 1. Сухая проверка .conf без изменений в ОС
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai -DryRun

# 2. Установка туннеля, Kill Switch, сторожа и безопасных .lnk-кнопок на Рабочий стол
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai

# 3. Системная гигиена Windows 10/11 (для ноутбука в поездках/отелях добавь -UseDhcpWifiDns)
# Важно: Windows GeoId (244 для US) НЕ равен Chrome countryid_at_install (21843 для US)!
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
  -All -Timezone "Eastern Standard Time" -GeoId 244

# 4. Пакетное доказательство 0 утечек (pktmon) при живом Wi-Fi
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
```

После установки пройди **[docs/MANUAL-CHECKLIST-RU.md](docs/MANUAL-CHECKLIST-RU.md)** (3–5 минут глазами в браузере).

---

## Частые вопросы (FAQ)

### Почему kill switch WireGuard на Windows ломает интернет и DNS?
Классические инструкции включают глобальный `DefaultOutboundAction = Block`, отключают системные правила `CoreNet-*` или вешают Планировщик на события Брандмауэра `EventID 2071/2073`. При обрыве VPN службы `Dnscache`/`NlaSvc` теряют сеть, а сам WireGuard вызывает бесконечный цикл перезапусков. `Variant B` сохраняет `DefaultOutboundAction = Allow` и блокирует только конкретные ИИ-бинари и рабочий браузер вне IP туннеля.

### Как отключить IPv6 только на Wi-Fi в Windows 11 и не сломать localhost (`::1`)?
Нельзя прописывать `DisabledComponents = 0xFF` в реестре — это ломает `::1` и локальные MCP/Node-серверы. Наш скрипт `apply-os-hygiene.ps1` снимает привязку `ms_tcpip6` только с физических Wi-Fi/Ethernet-адаптеров, отключает Teredo/6to4/ISATAP и ставит 7 точечных IPv6-префиксов WFP (включая `::ffff:0:0/96` и `64:ff9b:1::/48`), не затрагивая `::1`.

### Как закрыть утечку WebRTC в Chrome при VPN без лишних расширений?
Через официальную политику реестра: `WebRtcIPHandling = disable_non_proxied_udp` для Chrome и `WebRtcLocalhostIpHandling = disable_non_proxied_udp` для Edge (применяется автоматически в `apply-os-hygiene.ps1`), проверка — `chrome://policy` и `https://browserleaks.com/webrtc` (`No Leak`). Сторонние расширения-подменщики только ухудшают цифровой отпечаток.

### Почему AmneziaWG файрвол Windows не блокирует весь исходящий трафик и зачем IFEO на Firefox/Яндекс?
Потому что глобальный запрет ломает саму Windows, а правила на `chrome.exe` не мешают случайно открыть Firefox или Яндекс Браузер на рабочем US IP. В `v2.3` локальные браузеры из `LocalOnlyBrowserPaths` при включённом прокси закрываются от запуска через IFEO `FilterFullPath` (с безопасным снятием при `VPN OFF` и `rollback.ps1`) и дублируются правилами WFP `LocalOnly`.

### Что делать, если мобильный оператор (А1 / МТС в Беларуси, ряд региональных операторов в России) режет UDP-рукопожатия WireGuard вечером?
Даже обфускация AmneziaWG v3.1, которую комплект уже поддерживает (T-41 / PR #4), не всегда пробивает самый тяжёлый DPI. В этом случае переключай транспорт на **VLESS + REALITY + XTLS-Vision поверх TCP/443** через sing-box 1.14+: он имитирует настоящее TLS-1.3 рукопожатие к популярному HTTPS-сайту и является актуальным «золотым стандартом» обхода DPI и в России, и в Беларуси. Сторож, App-Scoped Kill Switch и доказательство `0` утечек `pktmon` работают поверх sing-box так же, как поверх AmneziaWG — пошаговый клиентский рецепт (установка, шаблон `config.json`, регистрация службы, интеграция с `install.ps1 -TunnelClient SingBox`) смотри в **[docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md)**.

### Как вычистить следы Claude с этого Windows-ноутбука (продажа, передача другому, миграция 1P→3P, чистая переустановка после сломанного MSIX-апдейта)?
Запусти `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1` сначала в dry-run — скрипт покажет какие ровно пути переместил бы; потом добавь `-Execute` и файлы уедут в карантин под `%LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\`. Скрипт никогда не вызывает `Remove-Item` — всё перемещается через `Move-Item`, откат всегда возможен обратным `Move-Item` из карантина. Он перечисляет десять известных путей Claude (CLI-домашняя `.claude\`, два конфига, Desktop roaming, MSIX user data включая 13 GB Hyper-V VM под `Claude-Data\` для Cowork, классический Squirrel, следы 3P-режима, CLI Node), поддерживает `-IncludeCredentials` + `-ConfirmCredentials` для чистки Windows Credential Manager, `-IncludeProjectClaudeDirs` + `-ProjectRoots` для проектных `.claude\`, и `-CleanTimeMcp` для хирургического удаления записи `"time"` в `mcpServers`. Сначала прочти **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)** — там дисклеймер по 15 CFR §746.8 / OFAC, предупреждение про 13 GB VM Cowork, ловушка переустановки MSIX (HRESULT `0x80073CF6`) и полная модель карантина.

### Хочу чистую переустановку одной командой — может ли `install.ps1` сам стереть состояние и поставить заново?
Да — добавь к `install.ps1` ключ `-ResetState`. Он запустит `clean-claude-state.ps1 -Execute -SkipConfirmation` ДО Phase 1 инсталлятора, с интерактивным вопросом `Y/N` чтобы сначала сделать `Remove-AppxPackage` над Claude MSIX (именно это и предотвращает «половинчатое» состояние, когда очередная переустановка MSIX падает с HRESULT `0x80073CF6`; claudeissues `#56949`, `#66635`, `#73505`, `#87314`). `-DryRun` покажет полный план, ничего не трогая. Прочие ключи `clean-claude-state.ps1` не пробрасываются — если нужны `-IncludeCredentials`, `-IncludeProjectClaudeDirs` или `-CleanTimeMcp`, запускай скрипт чистки напрямую. Подробнее — секция «Integration with install.ps1 -ResetState» в [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md).

### Как проверить что туннель жив и US exit IP правильный ДО запуска Claude, а не через три минуты когда отработает watchdog?
Запусти `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\pre-launch-ip-guard.ps1`. Он дёргает `Get-CfTrace` через `$script:TunnelIp` (curl `--interface` к адресу туннеля — на упавшем туннеле обращение не может «сорваться» на физическую NIC), классифицирует Cloudflare trace в один вердикт (`PASS_STATIC_EXIT` / `PASS_LOC_EXIT` / `WARN_FALLBACK_EXIT_IP` / `FAIL_FALLBACK_EXIT_IP_DRIFT` / `FAIL_BLOCKED_ORIGIN` / `FAIL_UNBOUND` / `FAIL_UNREACHABLE`) и выходит с `0` при pass/warn, `2` при drift (туннель поднят, но exit не тот), `3` при упавшем туннеле. Read-only, без Admin, никаких `Set-*`/`Add-*` — только одна JSON-сводка плюс одна log-строка в `%ProgramData%\VPN-Guard\`. `-Mode Warn` логирует drift без блока; `-Mode Report` — тихий probe. Закрывает окно между падением туннеля и следующим циклом `vpn-watchdog.ps1` (~3 мин) — watchdog остаётся периодическим sweep-ом, а это gate ПЕРЕД первым байтом.

---

### Можно ли одним кликом запустить и pre-launch guard, И сам Claude?
Да — v2.3 поставляет два wrapper `.cmd` файла в `scripts\buttons\` (копируются в `%ProgramData%\VPN-Guard\` через `install.ps1`) и два Desktop `.lnk` ярлыка: **Claude Code (Guarded)** и **Claude Desktop (Guarded)**. Один двойной клик запускает `pre-launch-ip-guard.ps1 -Mode Block -Quiet`; при exit `0` — запускается Claude, при exit `2`/`3` — банер с путями к log и JSON плюс `pause`, чтобы ты увидел причину. Scheduled Task `VPN-Guard-PreLaunchIpGuard` обновляет JSON baseline при логине и на каждом событии NetworkProfile (ID 10000). Полное описание (триггеры, troubleshooting, как отключить) — в [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md).

---

### Прямой двойной клик по `claude.exe` или ввод `claude` в терминале светит реальный IP ДО того как отработает Guarded-враппер. Может ли комплект принудительно включить враппер на уровне ОС?
Да — добавь `install.ps1 -HardBlockClaude`. Он пишет IFEO Debugger key на `claude.exe` (каждый `CreateProcessW` с этим basename редиректится в VPN-Guard враппер — тот запускает sidecar и только при exit `0` стартует `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`; PSM-активация обходит IFEO по MITRE T1546.012) и мёрджит AppLocker SCRIPT rule, запрещающий `claude.ps1` под `fnm_multishells` (`AppIDSvc` переводится в Automatic + Started). Откат: `install.ps1 -RemoveHardBlock` или `remove-hardblock-policy.ps1 -Diagnostic` для read-only снимка. Trade-offs: риск «кирпича», если враппер удалён; Microsoft Defender может помечать запись IFEO как T1546.012 persistence (добавь исключение на `C:\ProgramData\VPN-Guard\` до применения); плитка Start Menu и pin на таскбаре всё равно обходят IFEO через PSM — открепи их. Полное обсуждение — в [docs/HARD-BLOCK-WIRING.md](docs/HARD-BLOCK-WIRING.md).

---

### Я хочу архитектурную изоляцию — AI в своей VM, VPN в отдельной VM, хост нетронут. Поддерживается?
Да — как опциональный рецепт **Variant A** в дополнение к дефолтному хостовому **Variant B** (WFP + IFEO + сторож). Variant A — это OpenWrt gateway VM на Private Virtual Switch с VPN внутри неё (nftables fail-closed, нет forwarding `lan → wan`) и Windows 11 Pro Workspace VM с ТОЛЬКО Private NIC — если любая VM падает, Workspace физически оффлайн. `apply-os-hygiene.ps1` и `pre-launch-ip-guard.ps1` работают внутри Workspace так же, как на голом хосте. Требования: Windows 11 Pro/Enterprise + 16 GB RAM + 50 GB SSD + накладной расход вложенной виртуализации ~5-10% CPU. Пошаговый рецепт (6 фаз, troubleshooting matrix, известные ограничения) — в **[docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md)**.

---

## Карта репозитория

| Файл | Описание |
|---|---|
| [README.md](README.md) · [README.ru.md](README.ru.md) · [README.zh-CN.md](README.zh-CN.md) | Трёхъязычный обзор проекта и SEO FAQ (EN / RU / ZH). |
| [docs/AI-SETUP-MASTER-PROMPT-EN.md](docs/AI-SETUP-MASTER-PROMPT-EN.md) · [RU](docs/AI-SETUP-MASTER-PROMPT-RU.md) · [ZH](docs/AI-SETUP-MASTER-PROMPT-ZH.md) | Промпт для ИИ-ассистента «под ключ» (Phase 0a опрос браузер/антивирус + 7 безопасных фаз). |
| [docs/MANUAL-CHECKLIST-EN.md](docs/MANUAL-CHECKLIST-EN.md) · [RU](docs/MANUAL-CHECKLIST-RU.md) · [ZH](docs/MANUAL-CHECKLIST-ZH.md) | Полный чек-лист ручной проверки обычным языком (IPv6, DNS/DoH, Ping/RTT/MTU/JA4T, NTP/TZ/`countryid_at_install`, WebRTC, AV TLS MITM, Google-аккаунт и мобильная сеть). |
| [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) | Полный 4-уровневый технический справочник аудита маркеров (русский). |
| [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md) | Детерминированный 7-блочный read-only PowerShell-промпт аудита для быстрых Flash-моделей. |
| [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md) | Постмортем 5 фатальных антипаттернов Windows Kill Switch и математика `Variant B`. |
| [docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md](docs/CLAUDE-DESKTOP-ADMIN-CONFIG.md) | Опциональная защита от supply-chain атак через managed-config реестр-политики Claude Desktop (desktop extensions, plugin marketplaces, локальные MCP-серверы). |
| [docs/VLESS-REALITY-TRANSPORT-RECIPE.md](docs/VLESS-REALITY-TRANSPORT-RECIPE.md) | Опциональный рецепт DPI-устойчивого транспорта (sing-box 1.14+ с VLESS+REALITY+XTLS-Vision поверх TCP/443) для пользователей, у которых мобильный оператор режет рукопожатия WireGuard — сторож, Kill Switch и доказательство `0` утечек работают поверх sing-box так же, как поверх AmneziaWG. |
| [docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md) | Рецепт device deprovisioning для `clean-claude-state.ps1` — framing (чистка своего устройства, НЕ смена аккаунта), дисклеймер 15 CFR §746.8 / OFAC, предупреждение про 13 GB Hyper-V VM Cowork в `Claude-Data\`, ловушка переустановки MSIX (HRESULT `0x80073CF6`), модель карантина `Move-Item`, 6 примеров использования, таблица troubleshooting. |
| [scripts/install.ps1](scripts/install.ps1) | Инсталлятор «под ключ» (`-DryRun`, автоопределение AmneziaWG/WireGuard, SID ACL-блокировка `.conf`, чистая переустановка туннеля, ярлыки `.lnk` на Рабочий стол). Ключ `-ResetState` перед первой фазой запускает `clean-claude-state.ps1 -Execute -SkipConfirmation` с интерактивным `Y/N` на `Remove-AppxPackage` MSIX (чтобы не поймать HRESULT `0x80073CF6` при следующей переустановке Claude Desktop). |
| [scripts/config.example.psd1](scripts/config.example.psd1) | Шаблон конфигурации без секретов (`AiBrowserPaths`, `LocalOnlyBrowserPaths`, `SingleBrowserMode`, `EnableLocalBrowserLaunchBlock`, `AvProduct`). |
| [scripts/VPNGuard-Common.ps1](scripts/VPNGuard-Common.ps1) | Основная библиотека: математика IPv4 range/CIDR complement, 7 IPv6-префиксов, инкрементальное применение WFP через CIM, обнаружение MSIX/CLI/Comet, менеджер IFEO `FilterFullPath`. |
| [scripts/apply-os-hygiene.ps1](scripts/apply-os-hygiene.ps1) | Автоматизация гигиены Windows 10/11 (IPv6, DNS/`-UseDhcpWifiDns`, SMHNR, TZ/`GeoId`, запрет доступа к геолокации, S0 Disconnected, политики Chrome/Edge, ручная блокировка GoogleUpdater). |
| [scripts/vpn-toggle.ps1](scripts/vpn-toggle.ps1) | Безопасный обработчик `On` / `Off` / `BackupPIA` с авто-рестартом по stale handshake, жизненным циклом IFEO и сохранением Wi-Fi при сбое. |
| [scripts/vpn-watchdog.ps1](scripts/vpn-watchdog.ps1) | Умный сторож S0/boot с anti-flapping Circuit-Breaker и `SleepKill` (`PT0S`). |
| [scripts/test-zero-leak-pktmon.ps1](scripts/test-zero-leak-pktmon.ps1) | Доказательство 0 утечек пакетным `pktmon` + positive Wi-Fi control (JSON-verdict). |
| [scripts/rollback.ps1](scripts/rollback.ps1) | Безопасный аварийный откат (освобождает IFEO до mutex, закрывает ИИ-приложения, удаляет только правила `VPN-Guard-*`). |
| [scripts/clean-claude-state.ps1](scripts/clean-claude-state.ps1) | Device deprovisioning владельцем: карантинит (`Move-Item`, никогда `Remove-Item`) локальное состояние Claude Code / Desktop на этой машине — dry-run по умолчанию, SHA-256 manifest, opt-in чистка Credential Manager + хирургия `mcpServers.time`, `ValidateScript` на `-QuarantineRoot`, см. **[docs/CLIENT-STATE-CLEANUP.md](docs/CLIENT-STATE-CLEANUP.md)**. |
| [scripts/pre-launch-ip-guard.ps1](scripts/pre-launch-ip-guard.ps1) | Pre-launch sidecar для проверки реального exit IP перед стартом Claude — dot-source `VPNGuard-Common.ps1`, вызов `Get-CfTrace` через `$script:TunnelIp`, маппинг `Kind` в `PASS_*` / `WARN_*` / `FAIL_*` вердикт, exit `0` / `2` / `3`; `Mode=Block|Warn|Report`; JSON схема `vpn-guard/pre-launch-ip-guard/v1` + log-строка в `%ProgramData%\VPN-Guard\`; read-only, без Admin, закрывает гонку между падением туннеля и следующим циклом `vpn-watchdog.ps1`. |
| [scripts/buttons/claude-cli-guarded.cmd](scripts/buttons/claude-cli-guarded.cmd) | Wrapper для Claude Code CLI — запускает `pre-launch-ip-guard.ps1 -Mode Block -Quiet` и при exit `0` стартует `claude` в новом `cmd.exe` окне; для нестандартной установки — env `CLAUDE_CLI_EXE`. Копируется `install.ps1` в `%ProgramData%\VPN-Guard\`, Desktop `.lnk` — "Claude Code (Guarded)". |
| [scripts/buttons/claude-desktop-guarded.cmd](scripts/buttons/claude-desktop-guarded.cmd) | Wrapper для Claude Desktop (MSIX) — запускает `pre-launch-ip-guard.ps1 -Mode Block -Quiet` и при exit `0` дёргает зарегистрированный `claude:` URI handler; fallback — `shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`. Копируется `install.ps1` в `%ProgramData%\VPN-Guard\`, Desktop `.lnk` — "Claude Desktop (Guarded)". |
| [docs/PRE-LAUNCH-GUARD-WIRING.md](docs/PRE-LAUNCH-GUARD-WIRING.md) | Инструкция по wiring pre-launch IP guard — два Desktop shortcut, Scheduled Task `VPN-Guard-PreLaunchIpGuard` (Logon + NetworkProfile 10000), refresh baseline через `vpn-watchdog.ps1`, troubleshooting matrix, как отключить, известные ограничения. |
| [scripts/apply-hardblock-policy.ps1](scripts/apply-hardblock-policy.ps1) · [scripts/remove-hardblock-policy.ps1](scripts/remove-hardblock-policy.ps1) · [scripts/msix-rebuild-dispatcher.ps1](scripts/msix-rebuild-dispatcher.ps1) · [scripts/buttons/claude-ifeo-wrapper.cmd](scripts/buttons/claude-ifeo-wrapper.cmd) | T-12-III (R037) слой жёсткого enforcement — opt-in через `install.ps1 -HardBlockClaude`. `apply-hardblock-policy.ps1 -Mode Apply\|Refresh\|Remove` пишет IFEO Debugger ключ для `claude.exe`, ставит AppIDSvc Automatic + Started, мёрджит AppLocker SCRIPT rule с запретом `claude.ps1` под `fnm_multishells`, пишет `hardblock-report.json`. `remove-hardblock-policy.ps1 -Diagnostic` — read-only снимок состояния. `msix-rebuild-dispatcher.ps1` — action задачи `VPN-Guard-MSIX-Rebuild`, цепляет `firewall-policy -LockTunnel` с `apply-hardblock -Refresh`. `claude-ifeo-wrapper.cmd` — IFEO Debugger target, запускает sidecar и стартует Claude через `explorer.exe shell:AppsFolder\...!App` (PSM обходит IFEO). |
| [docs/HARD-BLOCK-WIRING.md](docs/HARD-BLOCK-WIRING.md) | Руководство по hard-enforcement pre-launch IP guard — схема архитектуры, три поверхности enforcement (IFEO, AppLocker SCRIPT, MSIX activation wrapper), когда включать, trade-offs (brick risk, эвристика Defender T1546.012, смена AppIDSvc), процедура восстановления, рецепт исключения Defender, известные ограничения (bypass через плитку Start Menu, PS 5.1 Constrained Language Mode, bypass переименованием бинарника, process hollowing, активация SAC, сосуществование с чужими kill-switch), источники. |
| [docs/HYPER-V-GATEWAY-PRESET.md](docs/HYPER-V-GATEWAY-PRESET.md) | Опциональный рецепт **Variant A** архитектурной изоляции — OpenWrt gateway VM (Private Virtual Switch + nftables fail-closed + VPN внутри gateway) + Windows 11 Pro Workspace Guest VM (Gen2, TPM 2.0, только Private NIC, локаль en-US) запускают внутри `apply-os-hygiene.ps1` и `pre-launch-ip-guard.ps1`. Шесть фаз, конвертация через qemu-img, troubleshooting matrix, известные ограничения (Windows Home не поддерживается, ~5-10% накладной расход вложенной виртуализации). Только docs — скриптов в этом пресете нет. |
| [scripts/firewall-policy.ps1](scripts/firewall-policy.ps1) | Исполнитель WFP для `ProbeSyntax`, `LockTunnel`, `LockSetupPIA`, `AllowBackupPIA`, `Status`, `Remove` — вызывается `install.ps1` фаза 7 и запланированным сторожем. |
| [scripts/register-tasks.ps1](scripts/register-tasks.ps1) | Регистрирует три задачи Планировщика через XML (`VPN-Guard-Watchdog-Boot`, `-Watchdog`, `-SleepKill`), principal `S-1-5-18` (SYSTEM), полное покрытие триггеров (Kernel-Power 42/506/507, Power-Troubleshooter 1, NetworkProfile 10000, Boot+Logon). |
| [scripts/ai-guard.ps1](scripts/ai-guard.ps1) | Действие `SleepKill` — вызывается триггером Kernel-Power 42/506 для закрытия ИИ-приложений при переходе в сон. |
| [scripts/scrapers/](scripts/scrapers/) | Шаблоны fail-closed secondary proxy wrapper для `cloakbrowser` / `Scrapling`. |

---

## Дисклеймер и лицензия

Репозиторий предназначен исключительно для **технической сетевой изоляции, диагностики утечек и контроля маршрутизации трафика** на собственном оборудовании под Windows 10/11. Лицензия: [MIT](LICENSE).
