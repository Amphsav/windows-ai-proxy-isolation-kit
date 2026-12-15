# Windows AI Proxy & VPN Egress Isolation Kit (`Variant B`)

> **Turnkey, non-bricking App-Scoped Kill Switch (WireGuard & AmneziaWG), automated Windows 10/11 OS hygiene, packet-level `pktmon` zero-leak proof, AI Setup Master Prompt, and two-layer audit checklists for workstations running AI platforms (Claude, ChatGPT/Codex, Gemini, OpenCode, Grok).**

[Быстрый старт с ИИ (10 мин)](#путь-1-настроить-всё-с-ии-ассистентом-за-10-минут-рекомендуется) | [Ручной старт (4 шага)](#путь-2-ручная-настройка-за-4-шага-powershell-от-администратора) | [Архитектура Variant B](#архитектура-variant-b-почему-не-глобальный-block) | [Все файлы](#структура-репозитория) | [English Summary](#english-summary)

---

## О проекте

Когда VPN или прокси установлен **напрямую на Windows 10/11 ПК** (а не на аппаратном роутере), стандартные советы из интернета часто приводят к одной из двух крайностей:
1. **Слишком мягкая защита** — утечки родного IP через IPv6 Happy Eyeballs, UDP/443 QUIC, WebRTC, параллельный DNS Windows (SMHNR), Google DNS (`8.8.8.8` с EDNS Client Subnet), Modern Standby S0, фоновые CLI/MCP-процессы (`.local\bin\claude.exe`, MSIX `OpenAI.Codex`, `opencode.exe`) или антивирусный HTTPS MITM.
2. **Слишком агрессивный глобальный Kill Switch** (`DefaultOutboundAction = Block` + отключение встроенных правил `CoreNet-*` + триггеры на события Брандмауэра `EventID 2071/2073`) — **на практике ломает DNS/NLA и «окирпичивает» сеть Windows** вплоть до переустановки ОС.

Этот проект решает обе проблемы сразу через проверенную архитектуру **App-Scoped Kill Switch (`Variant B`)**:
- **Ноль утечек для ИИ-приложений, рабочего Chrome и MCP-рантаймов:** персистентные правила Windows Firewall `Action = Block` привязывают конкретные бинарники к внутреннему IP виртуального туннеля (плюс loopback `127.0.0.0/8` и `::1`). При падении туннеля, холодном старте, выходе из сна или нажатии **`VPN OFF`** пакеты ИИ и Chrome мгновенно режутся ядром ОС с `WinError 10013` / `EACCES` (**0 пакетов на физическом адаптере**, проверяется встроенным `scripts/test-zero-leak-pktmon.ps1`).
- **Windows и обычный интернет физически не могут сломаться:** `DefaultOutboundAction` всегда остаётся в штатном `Allow`, ни одно встроенное правило `CoreNet-*` не отключается. При нажатии **`VPN OFF`** (или срабатывании Circuit-Breaker сторожа при падении VPN-сервера) ИИ-процессы и рабочий Chrome автоматически закрываются и остаются запертыми, а обычный браузер (Microsoft Edge для локальных банков) и системные службы (`Dnscache`, `Dhcp`, `NlaSvc`) работают без перебоев.
- **Универсальность:** поддерживает **как AmneziaWG 3.x**, так и **обычный WireGuard**, любую страну выхода (`US`, `DE`, `NL`, `GB`, `CA`, `PL` и др.) и любые пользовательские пути к `.exe` через `config.psd1`.
- **Изоляция скраперов (fail-closed):** готовые шаблоны обёрток (`scripts/scrapers/`) для изоляции автоматизированных браузеров/скраперов (`cloakbrowser`, `Scrapling`) на отдельный вторичный прокси, чтобы скрапинг не портил репутацию основного чистого резидентского IP.
- **Устойчивость v2.2.1 (без зависаний Mutex и с умным Circuit-Breaker при смене Wi-Fi):** инкрементальное обновление правил Брандмауэра одной CIM-сессией (`Set-NetFirewallAddressFilter` — секунды вместо 9 минут), полная проверка всех правил в `Test-AiBlockLockedToIp` (с учётом режима `ranges`/`cidr`), умный сторож с анти-флаппинг сбросом 15-минутной паузы при подключении к новой стабильной сети и исправленным `CalendarTrigger` (без `StopAtDurationEnd`), авто-рестарт «зависшего» туннеля после сна S0, `SleepKill` без задержки (`PT0S`, `StopOnIdleEnd=false`), чистая переустановка службы в `install.ps1` при смене `.conf`, покрытие платформенных бинарей OpenCode CLI + `GoogleUpdater`, и защита от автозапуска/тихих обновлений браузеров (`RestartApps=0`, `DisableAutomaticRestartSignOn=1`, `BackgroundModeEnabled=0`, `UpdateDefault=2`, `-UseDhcpWifiDns`).

---

## Что нужно перед стартом
1. ПК на **Windows 10 / 11** с правами Администратора.
2. Готовый файл конфигурации **`.conf`** (AmneziaWG или WireGuard — крайне желательно **выделенный 1-к-1 резидентский IP**, а не массовый датацентр).
3. Установленный клиент [AmneziaWG 3.x](https://github.com/amnezia-vpn/amneziawg-windows-client/releases) *(если в `.conf` есть параметры обфускации `Jc/S1/S2/H1..H4` — строго AmneziaWG)* или официальный [WireGuard for Windows](https://www.wireguard.com/install/).

---

## Путь 1: Настроить всё с ИИ-ассистентом за 10 минут (рекомендуется)

Если у тебя уже есть любой ИИ-ассистент с доступом к терминалу (Claude Code, Grok CLI, Codex CLI, OpenCode, Gemini CLI, Antigravity, Cursor):
1. Скачай этот репозиторий на ПК (например, в `C:\Tools\windows-ai-proxy-isolation-kit`).
2. Запусти своего ИИ-ассистента **от имени Администратора**.
3. Открой **[docs/AI-SETUP-MASTER-PROMPT-RU.md](docs/AI-SETUP-MASTER-PROMPT-RU.md)**, заполни **4 строчки** вверху (путь к твоему `.conf`, страну/часовой пояс из готовой таблицы, имя рабочего профиля Chrome) и отправь промпт ИИ.
4. ИИ пройдёт **7 безопасных фаз с подтверждением после каждого шага**: проверит `.conf` в `-DryRun` → поднимет туннель и Kill Switch (`install.ps1`) → закроет все системные утечки Windows (`apply-os-hygiene.ps1`) → докажет нулевую утечку пакетов (`test-zero-leak-pktmon.ps1`) → прогонит Read-Only аудит → выдаст тебе 3-минутную ручную проверку в браузере.

---

## Путь 2: Ручная настройка за 4 шага (PowerShell от Администратора)

Открой **PowerShell от имени Администратора** в папке скачанного репозитория:

### Шаг 1. Проверь `.conf` без изменений в системе (`-DryRun`)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai -DryRun
```

### Шаг 2. Установи туннель, App-Scoped Kill Switch, сторожа и безопасные кнопки на Рабочий стол
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
  -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai
```
*(Подставь свою страну выхода вместо `US`, например `DE`, `NL`, `GB`, `CA`. Установщик сам определит AmneziaWG/WireGuard, скопирует скрипты в защищённую от записи `C:\ProgramData\VPN-Guard\`, закроет `.conf` через `icacls` строго на `SYSTEM` + `Администраторы`, поднимет службу туннеля, проверит живой выход `loc=US`, применит правила `LockTunnel` и создаст 3 ярлыка на Рабочем столе.)*

### Шаг 3. Примени системную гигиену Windows 10/11 и докажи `0` утечек (`pktmon`)
```powershell
# 3a. Предпросмотр (-DryRun) и применение гигиены ОС (подбери -Timezone и -GeoId под страну своего прокси!):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
  -All -Timezone "Eastern Standard Time" -GeoId 244

# 3b. Пакетное доказательство нулевой утечки при выключенном туннеле (Wi-Fi/Edge остаётся живым!):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
```

### Шаг 4. Проверь глазами в браузере ДО входа в аккаунты ИИ (3 минуты)
- Пройди 6 простых пунктов из **[docs/MANUAL-VERIFICATION-GUIDE-RU.md](docs/MANUAL-VERIFICATION-GUIDE-RU.md)** (IPv6, время, очистка старых кук `claude.ai`/`chatgpt.com`, `ipleak.net`, `browserleaks.com/webrtc`, `policies.google.com/terms`, замок TLS без антивирусного MITM).
- При желании прогони глубокий независимый Read-Only аудит через быструю модель по **[docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md)**.

---

## Архитектура Variant B (почему не глобальный `Block`)

```mermaid
flowchart TD
    A["Windows 10/11 ПК<br/>DefaultOutboundAction = Allow (ОС не сломается)"] --> B{"VPN-туннель (AmneziaWG / WireGuard)<br/>поднят и проверен?"}
    B -- "ДА (Tunnel IP активен)" --> C["ИИ-клиенты, рабочий Chrome, Node/Python/MCP<br/>→ выходят СТРОГО через туннель"]
    B -- "ДА (вторичный контур)" --> D["Скраперы (fail-closed)<br/>→ только через отдельный прокси"]
    B -- "НЕТ (сбой / сон S0 / VPN OFF)" --> E["Персистентные правила Action=Block (IPv4 + 6 префиксов IPv6)<br/>→ 0 пакетов от ИИ/Chrome на физ. адаптере"]
    B -- "НЕТ (VPN OFF)" --> F["Microsoft Edge / локальные банки / службы ОС<br/>→ работают на прямом IP без поломки сети"]
```

### 5 критических антипаттернов Windows, которых мы избегаем (из реального постмортема)
Подробный разбор см. в [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md):
1. Никогда не ставить глобальный `DefaultOutboundAction = Block` и не отключать встроенные правила `CoreNet-*`.
2. Никогда не вешать триггер Планировщика на события Брандмауэра (`EventID 2071/2073`) — сам WireGuard/AmneziaWG генерирует `2071`, вызывая бесконечный шторм рестартов.
3. Никогда не пинить динамический FQDN-эндпоинт в `hosts` под блоком DNS.
4. Всегда использовать общий `Mutex` (`Global\VPNGuardLock`), хранить `.cmd`-кнопки в защищённой от записи `C:\ProgramData\VPN-Guard\` (а на Рабочий стол выносить только `.lnk`-ярлыки — защита от локального EoP) и закрывать `.conf` через `icacls` по SID (`*S-1-5-18`, `*S-1-5-32-544`).
5. В аварийном откате (`rollback.ps1`) сначала ставить `manual_off.flag`, отключать задачи, брать `Mutex`, **закрывать ИИ + Chrome**, и только потом удалять правила со своим префиксом `VPN-Guard-*` (без `netsh advfirewall import`).

---

## Структура репозитория

| Путь | Назначение |
|---|---|
| [docs/AI-SETUP-MASTER-PROMPT-RU.md](docs/AI-SETUP-MASTER-PROMPT-RU.md) | **Главный мастер-промпт для ИИ:** пошаговая настройка с нуля по одному `.conf` (7 фаз, таблица часовых поясов/GeoId, все запреты). |
| [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) | Полная сводная инструкция и универсальный чек-лист маркеров (Уровни 1–4: сеть, ОС, TLS/MITM, браузер, границы Tier 4) простым языком. |
| [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md) | Готовый детерминированный Read-Only промпт (7 блоков PowerShell + Шаг 8 `MANUAL`) для аудита ПК через быстрые ИИ-агенты (Flash-класс). |
| [docs/MANUAL-VERIFICATION-GUIDE-RU.md](docs/MANUAL-VERIFICATION-GUIDE-RU.md) | Пошаговая памятка для человека на 3 минуты без жаргона: как глазами проверить IPv6, время, куки, DNS, WebRTC и замок TLS. |
| [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md) | Разбор 5 фатальных ошибок софтового Kill Switch на Windows 10/11 и математика Variant B. |
| [scripts/install.ps1](scripts/install.ps1) | **Установщик «под ключ»:** валидация `.conf` (`-DryRun`), автоопределение AmneziaWG/WireGuard, ACL-защита ключа, служба, проверка выхода, WFP, задачи, ярлыки. |
| [scripts/apply-os-hygiene.ps1](scripts/apply-os-hygiene.ps1) | **Гигиена Windows 10/11 (`-DryRun` / `-All`):** IPv6 OFF, DNS `1.1.1.1/1.0.0.1`, `SMHNR=1`, Timezone/GeoId, Location=`Deny`, Modern Standby S0 Disconnected (`SUB_NONE`), политики Chrome & Edge. |
| [scripts/test-zero-leak-pktmon.ps1](scripts/test-zero-leak-pktmon.ps1) | **Пакетный тест `pktmon`:** доказывает `0` пакетов утечки на физ. NIC при остановленном туннеле и живой Wi-Fi (позитивный контроль), возвращает JSON-отчёт. |
| [scripts/config.example.psd1](scripts/config.example.psd1) | Шаблон конфигурации параметров (`TunnelClient`, `TunnelAdapter`, `ExpectedLoc`, `BlockedCountries`, `ExtraBlockedExePaths` — без секретов!). |
| [scripts/VPNGuard-Common.ps1](scripts/VPNGuard-Common.ps1) | Общая config-driven библиотека: математика IPv4-диапазонов для любого `TunnelIp`, 6 префиксов IPv6, поиск всех ИИ/MSIX/CLI бинарников, `Mutex`, безопасное закрытие ИИ. |
| [scripts/firewall-policy.ps1](scripts/firewall-policy.ps1) | Управление App-Scoped правилами `Action=Block` (`LockTunnel`, `Status`, `Remove`, `ListTargets`, `ProbeSyntax`, `EnsureOutboundAllow`). |
| [scripts/vpn-toggle.ps1](scripts/vpn-toggle.ps1) | Безопасный обработчик кнопок `On` / `Off` / `BackupPIA` с подтверждением `loc == ExpectedLoc`, сбросом DNS-кэша и защитой Wi-Fi при сбое. |
| [scripts/vpn-watchdog.ps1](scripts/vpn-watchdog.ps1) | Сторож после сна и перезагрузки с `Circuit-Breaker` (3 попытки → пауза 15 мин с остановкой зависшего туннеля, чтобы не вешать Wi-Fi). |
| [scripts/register-tasks.ps1](scripts/register-tasks.ps1) | Регистрация задач Планировщика (`Boot`, `Watchdog`, `SleepKill`) с `-KeepDisabled` или `-Enable` (без опасных триггеров `2071/2073`). |
| [scripts/rollback.ps1](scripts/rollback.ps1) | Аварийный безопасный откат (сначала закрывает ИИ+Chrome, затем удаляет только правила `VPN-Guard-*`). |
| [scripts/ai-guard.ps1](scripts/ai-guard.ps1) | Утилита безопасного закрытия ИИ-процессов и Chrome (`-WhatIf` / `-ConfirmKill`, никогда не трогает `msedge.exe`). |
| [scripts/buttons/](scripts/buttons/) | `.cmd`-обёртки с автоповышением UAC (`vpn-on.cmd`, `vpn-off.cmd`, `vpn-rollback-emergency.cmd`) — устанавливаются в `C:\ProgramData\VPN-Guard\`. |
| [scripts/scrapers/](scripts/scrapers/) | Примеры fail-closed прокси-обёрток (`scraper_proxy_config.example.py`, `cloak-proxy-launch.example.py`) для изоляции скраперов от основного IP. |

---

## Честные ограничения софтового решения на одном ПК (что важно знать заранее)
1. **Обновление путей `.exe`:** после крупного автообновления ИИ-клиента (Electron / MSIX), если сменилась папка версии, повторно выполни `powershell.exe -File "C:\ProgramData\VPN-Guard\firewall-policy.ps1" -Action LockTunnel` (от Администратора).
2. **Обычный WireGuard vs обфусцированный AmneziaWG (`Jc/S1/S2/H1..H4`):** если в твоём `.conf` нет параметров обфускации, ИИ-платформы этого не видят, но жёсткий DPI домашнего провайдера может распознавать и резать сам протокол WireGuard (`install.ps1` честно предупреждает об этом при запуске).
3. **Окно pre-BFE и WSL2/Docker:** до старта службы `Base Filtering Engine` (1–2 с при загрузке Windows) софтовый файрвол ещё не активен (убери ИИ и рабочий Chrome из автозагрузки Windows), а виртуальные сети WSL2/Docker идут в обход exe-правил. Единственный уровень выше софтового Kill Switch — **аппаратный роутер OpenWrt / GL.iNet с AmneziaWG перед ПК по Ethernet**.
4. **Граница Tier 4:** технические меры (Уровни 1–3) не закрывают платёжные/биллинговые следы, прежнюю историю аккаунта и проверки личности (Persona KYC). Для тяжёлых CLI-нагрузок надёжнее использовать официальные облачные API (AWS Bedrock / Google Vertex AI).

---

## English Summary

**Windows AI Proxy & VPN Egress Isolation Kit (`Variant B`)** is a turnkey, non-bricking network isolation toolkit for Windows 10/11 workstations:
- **One-Command Turnkey Setup (`scripts/install.ps1`):** Works with any **AmneziaWG 3.x** or **WireGuard** `.conf` file and any exit country (`ExpectedLoc`). Locks `.conf` ACLs to `SYSTEM`/`Administrators`, verifies live exit before arming, applies persistent App-Scoped `Action = Block` rules (keeping Windows Firewall `DefaultOutboundAction = Allow` so DNS/NLA/Wi-Fi never brick), enables `Boot`/`Watchdog`/`SleepKill` tasks without firewall EventID `2071/2073` storms, and creates non-EoP Desktop shortcuts.
- **Automated OS Hygiene (`scripts/apply-os-hygiene.ps1`):** Disables IPv6 on physical NICs + Teredo/6to4/ISATAP, sets Cloudflare DNS `1.1.1.1/1.0.0.1`, enables `DisableSmartNameResolution=1` (SMHNR), matches Timezone & `GeoId`, disables Windows Location (`lfsvc` + 4 ConsentStore roots), sets Modern Standby S0 to Disconnected (`SUB_NONE CONNECTIVITYINSTANDBY=0`), and applies Chrome/Edge DoH & WebRTC policies.
- **Packet-Level Zero-Leak Proof (`scripts/test-zero-leak-pktmon.ps1`):** Captures on the physical NIC while stopping the tunnel to verify `0` leaked packets from blocked AI runtimes while unblocked OS traffic stays alive.
- **AI Setup Master Prompt & Checklists (`docs/`):** Ready-to-paste 7-phase setup prompt for AI coding assistants (`AI-SETUP-MASTER-PROMPT-RU.md`), deterministic Read-Only Flash audit prompt, and 3-minute human verification guide.

## Disclaimer / Отказ от ответственности

Этот репозиторий предназначен исключительно для **технической сетевой изоляции, диагностики утечек и контроля маршрутизации трафика** на собственном оборудовании под управлением Windows 10/11. Материалы не содержат инструкций по обходу CAPTCHA, подделке документов, мошенничеству с платежами или нарушению законов.

## License

[MIT](LICENSE)
