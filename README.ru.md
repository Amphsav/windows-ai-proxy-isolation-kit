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

---

## Дисклеймер и лицензия

Репозиторий предназначен исключительно для **технической сетевой изоляции, диагностики утечек и контроля маршрутизации трафика** на собственном оборудовании под Windows 10/11. Лицензия: [MIT](LICENSE).
