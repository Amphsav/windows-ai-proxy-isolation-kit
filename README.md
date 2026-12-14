# Windows AI Proxy & VPN Egress Isolation Kit (`Variant B`)

> **Production-grade, non-bricking App-Scoped Kill Switch, OS hygiene guide, and two-layer verification checklists for Windows 10/11 workstations running AI platforms (Claude, ChatGPT/Codex, Gemini, OpenCode, Grok) behind a host-level VPN or proxy.**

[English Overview](#english-summary) | [Русская документация](#о-проекте) | [Быстрый старт](#быстрый-старт) | [Архитектура Variant B](#архитектура-variant-b-почему-не-глобальный-block) | [Документы и чек-листы](#структура-репозитория)

---

## О проекте

Когда VPN или прокси установлен **напрямую на Windows 10/11 ПК** (а не на аппаратном роутере), стандартные советы из интернета часто приводят к одной из двух крайностей:
1. **Слишком мягкая защита** — утечки родного IP через IPv6 Happy Eyeballs, UDP/443 QUIC, WebRTC, Google DNS (`8.8.8.8` с EDNS Client Subnet), Modern Standby S0, фоновые CLI/MCP-процессы или антивирусный HTTPS MITM.
2. **Слишком агрессивный глобальный Kill Switch** (`DefaultOutboundAction = Block` + отключение встроенных правил `CoreNet-*` + триггеры на события Брандмауэра `EventID 2071/2073`) — **на практике ломает DNS/NLA и «окирпичивает» сеть Windows** вплоть до переустановки ОС.

Этот проект решает обе проблемы сразу через проверенную архитектуру **App-Scoped Kill Switch (`Variant B`)**:
- **Ноль утечек для ИИ-приложений, рабочего браузера и MCP-рантаймов:** персистентные правила Windows Firewall `Action = Block` привязывают конкретные бинарники к IP виртуального туннельного адаптера (плюс loopback `127.0.0.0/8` и `::1`). При падении туннеля, холодном старте, выходе из сна или нажатии **`VPN OFF`** пакеты ИИ и браузера мгновенно режутся с `WinError 10013` / `EACCES` (**0 пакетов на физическом адаптере**, подтверждено `pktmon`).
- **Windows и обычный интернет физически не могут сломаться:** `DefaultOutboundAction` остаётся в штатном `Allow`, ни одно встроенное правило `CoreNet-*` не отключается. При нажатии **`VPN OFF`** (или срабатывании Circuit-Breaker при падении VPN-сервера) ИИ-процессы и рабочий Chrome автоматически закрываются и остаются запертыми, а обычный браузер (например, Microsoft Edge для локальных банков) и системные службы Windows (`Dnscache`, `Dhcp`, `NlaSvc`) работают без перебоев.
- **Изоляция скраперов (fail-closed):** отдельный шаблон обёрток (`scripts/scrapers/`) для изоляции автоматизированных браузеров/скраперов (например, `cloakbrowser` / `Scrapling`) на отдельный вторичный прокси, чтобы автоматизация не портила репутацию основного чистого IP.

---

## Архитектура Variant B (почему не глобальный `Block`)

```mermaid
flowchart TD
    A["Windows 10/11 ПК<br/>DefaultOutboundAction = Allow"] --> B{"VPN-туннель (WireGuard / AmneziaWG)<br/>поднят и проверен?"}
    B -- "ДА (Tunnel IP активен)" --> C["ИИ-клиенты, Chrome, Node/Python/MCP<br/>→ выходят СТРОГО через туннель"]
    B -- "ДА (вторичный контур)" --> D["Скраперы (fail-closed)<br/>→ только через отдельный прокси"]
    B -- "НЕТ (сбой / сон S0 / VPN OFF)" --> E["300+ правил Action=Block (IPv4 + 6 префиксов IPv6)<br/>→ 0 пакетов от ИИ/Chrome на физ. адаптере"]
    B -- "НЕТ (VPN OFF)" --> F["Edge / локальные сервисы / ОС<br/>→ работают на прямом IP без поломки сети"]
```

### 5 критических антипаттернов Windows, которых мы избегаем (из реального постмортема)
Подробный разбор см. в [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md):
1. Никогда не ставить глобальный `DefaultOutboundAction = Block` и не отключать встроенные правила `CoreNet-*`.
2. Никогда не вешать триггер Планировщика на события Брандмауэра (`EventID 2071/2073`) — сам WireGuard/AmneziaWG генерирует `2071`, вызывая бесконечный шторм рестартов.
3. Никогда не пинить динамический FQDN-эндпоинт в `hosts` под блоком DNS.
4. Всегда использовать общий `Mutex` (`Global\VPNGuardLock`), валидировать параметры `.cmd`-кнопок и проверять запись в лог.
5. В аварийном откате (`rollback.ps1`) первыми шагами ставить `manual_off.flag`, отключать задачи Планировщика и брать `Mutex`, удаляя **только** правила со своим префиксом (без `netsh advfirewall import`).

---

## Структура репозитория

| Путь | Назначение |
|---|---|
| [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) | Главная сводная инструкция и универсальный чек-лист маркеров (Уровни 1–4: сеть, ОС, TLS/MITM, браузер, границы Tier 4) простым языком. |
| [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md) | Готовый детерминированный Read-Only промпт (7 блоков PowerShell + Шаг 8 `MANUAL`) для аудита ПК через быстрые ИИ-агенты (Flash-класс). |
| [docs/MANUAL-VERIFICATION-GUIDE-RU.md](docs/MANUAL-VERIFICATION-GUIDE-RU.md) | Пошаговая памятка для человека на 3 минуты без жаргона: как глазами проверить IPv6, время, язык, DNS, WebRTC и сертификат TLS. |
| [docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md](docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md) | Разбор 5 фатальных ошибок софтового Kill Switch на Windows 10/11 и инженерное обоснование Variant B. |
| [scripts/config.example.psd1](scripts/config.example.psd1) | Шаблон конфигурации параметров (имя туннеля, ожидаемый код страны/colo, пути — без секретов!). |
| [scripts/VPNGuard-Common.ps1](scripts/VPNGuard-Common.ps1) | Общая библиотека: математика диапазонов IPv4 (исключающая Tunnel IP и `127.0.0.0/8`), 6 префиксов IPv6, `Mutex`, безопасное закрытие ИИ-процессов. |
| [scripts/firewall-policy.ps1](scripts/firewall-policy.ps1) | Управление персистентными App-Scoped правилами `Action=Block` (`LockTunnel`, `Remove`, `ProbeSyntax`). |
| [scripts/vpn-toggle.ps1](scripts/vpn-toggle.ps1) | Безопасный обработчик кнопок `On` / `Off` с подтверждением выхода и защитой Wi-Fi при сбое. |
| [scripts/vpn-watchdog.ps1](scripts/vpn-watchdog.ps1) | Сторож после сна и перезагрузки с `Circuit-Breaker` (3 попытки → пауза 15 мин с остановкой зависшего туннеля). |
| [scripts/register-tasks.ps1](scripts/register-tasks.ps1) | Регистрация задач Планировщика (`Boot`, `Watchdog`, `SleepKill`) без опасных триггеров Брандмауэра. |
| [scripts/rollback.ps1](scripts/rollback.ps1) | Аварийный безопасный откат (удаляет только правила с префиксом `VPN-Guard-*`). |
| [scripts/buttons/](scripts/buttons/) | Шаблоны `.cmd`-кнопок для Рабочего стола (`vpn-on.cmd`, `vpn-off.cmd`, `vpn-rollback-emergency.cmd`) с автоповышением UAC. |
| [scripts/scrapers/](scripts/scrapers/) | Примеры fail-closed прокси-обёрток (`scraper_proxy_config.example.py`, `cloak-proxy-launch.example.py`) для изоляции скраперов от основного IP. |

---

## Быстрый старт

1. **Изучи базу:** пробеги [docs/CHECKLIST-HUMAN-AND-AI-RU.md](docs/CHECKLIST-HUMAN-AND-AI-RU.md) (Раздел 1 — словарь за 2 минуты).
2. **Настрой туннель:** установи WireGuard / AmneziaWG 3.x и импортируй свой конфиг (`AllowedIPs = 0.0.0.0/0, ::/0`).
3. **Настрой параметры:** скопируй `scripts/config.example.psd1` → `C:\ProgramData\VPN-Guard\config.psd1` и укажи имя своей службы туннеля, ожидаемую страну выхода (например, `US`) и внутренний IP туннеля (или оставь авточтение из `.conf`).
4. **Примени App-Scoped Kill Switch (от Администратора):**
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\firewall-policy.ps1" -Action LockTunnel
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\register-tasks.ps1"
   ```
5. **Проверь себя до входа в аккаунты:**
   - Прогони автоматический Read-Only аудит из [docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md](docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md).
   - Пройди 3-минутную ручную проверку в браузере по [docs/MANUAL-VERIFICATION-GUIDE-RU.md](docs/MANUAL-VERIFICATION-GUIDE-RU.md).

---

## English Summary

**Windows AI Proxy & VPN Egress Isolation Kit (`Variant B`)** provides a resilient, non-bricking network isolation blueprint for Windows 10/11 workstations:
- **App-Scoped Persistent Kill Switch:** Keeps Windows Firewall `DefaultOutboundAction = Allow` (preventing DNS/NLA/Wi-Fi lockouts) while applying persistent `Action = Block` outbound rules on non-tunnel local IPv4 ranges and 6 IPv6 prefixes (`2000::/3`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, `64:ff9b::/96`, `100::/64`) strictly to AI clients, browsers, and MCP runtimes.
- **Fail-Safe Controls:** Mutex-serialized `VPN ON` / `VPN OFF` scripts, `SleepKill` task for Modern Standby S0, and a Circuit-Breaker watchdog that stops dead tunnels instead of wedging host networking.
- **Two-Layer Checklists:** Plain-language human verification guide + deterministic Read-Only PowerShell audit protocol for AI agents.

## Disclaimer / Отказ от ответственности

Этот репозиторий предназначен исключительно для **технической сетевой изоляции, диагностики утечек и контроля маршрутизации трафика** на собственном оборудовании под управлением Windows 10/11. Материалы не содержат инструкций по обходу CAPTCHA, подделке документов, мошенничеству с платежами или нарушению законов. Технические меры (Уровни 1–3) не отменяют правила платформ и проверки личности (Tier 4 / KYC).

## License

[MIT](LICENSE)
