# Мастер-промпт для ИИ-ассистента: пошаговая настройка прокси/VPN и Kill Switch с нуля по одному `.conf` файлу

> **Для кого этот файл:** для любого пользователя Windows 10/11, у которого есть:
> 1. Файл конфигурации **AmneziaWG** или **WireGuard** (`.conf`) от своего VPN/прокси-провайдера (желательно выделенный 1-к-1 резидентский IP).
> 2. Любой ИИ-ассистент с доступом к PowerShell (Claude Code, Grok CLI, Codex CLI, OpenCode, Gemini CLI, Antigravity, Cursor).
>
> **Как использовать (30 секунд):**
> 1. Скачай этот репозиторий на ПК (например, в `C:\Tools\windows-ai-proxy-isolation-kit`).
> 2. Запусти своего ИИ-ассистента (или терминал) **от имени Администратора** (чтобы он мог настроить службу туннеля и правила Windows Firewall).
> 3. Заполни **5 строк** в блоке «Карточка пользователя» ниже и отправь весь текст под чертой своему ИИ.

---

## Справочник часовых поясов и `GeoId` (выбери под страну своего `.conf`)

| Регион выхода прокси | `ExpectedLoc` | `Timezone` (Windows ID) | `GeoId` |
|---|---|---|---|
| США — Восток (Нью-Йорк, Майами, Атланта, Вирджиния) | `US` | `Eastern Standard Time` | `244` |
| США — Центр (Даллас, Чикаго) | `US` | `Central Standard Time` | `244` |
| США — Запад (Лос-Анджелес, Сиэтл, Сан-Хосе) | `US` | `Pacific Standard Time` | `244` |
| Германия (Франкфурт, Берлин) | `DE` | `W. Europe Standard Time` | `94` |
| Нидерланды (Амстердам) | `NL` | `W. Europe Standard Time` | `176` |
| Великобритания (Лондон) | `GB` | `GMT Standard Time` | `242` |
| Канада — Восток (Торонто, Монреаль) | `CA` | `Eastern Standard Time` | `39` |
| Польша (Варшава) | `PL` | `Central European Standard Time` | `191` |
| Финляндия (Хельсинки) | `FI` | `FLE Standard Time` | `77` |

---

## ТЕКСТ ПРОМПТА (скопируй всё ниже, заполни 5 полей и отправь ИИ)

```markdown
### Карточка пользователя (заполни перед отправкой)
- Папка скачанного репозитория: `C:\Tools\windows-ai-proxy-isolation-kit`
- Путь к моему файлу `.conf`: `C:\Users\ВАШЕ_ИМЯ\Downloads\my-vpn.conf`
- Страна выхода / Часовой пояс / GeoId (из таблицы выше): `US` / `Eastern Standard Time` / `244`
- Рабочий профиль браузера Chrome для ИИ (имя папки профиля или «создать новый»): `Default` (или `Profile 2` / `AI-Work`)
- Установлен ли сейчас другой VPN на ПК (например, PIA / Proton / v2rayN / нет): `нет`

---

### Твоя роль и главная цель
Ты — инженер по сетевой изоляции Windows 10/11. Твоя задача — **безопасно, пошагово и без поломки сети Windows** настроить на этом ПК постоянный VPN/прокси-туннель по указанному `.conf` файлу и отказоустойчивый **App-Scoped Kill Switch (`Variant B`)** из репозитория `windows-ai-proxy-isolation-kit`, затем доказать нулевую утечку пакетов (`pktmon`) и провести финальный Read-Only аудит.

### ЖЁСТКИЕ ЗАПРЕТЫ (нарушать нельзя НИ ПРИ КАКИХ ОБСТОЯТЕЛЬСТВАХ)
1. **НИКОГДА не ставь глобальный `DefaultOutboundAction = Block`** на профили Брандмауэра (`Domain/Private/Public`) и **не отключай встроенные правила `CoreNet-*`** — это ломает DNS/NLA и «окирпичивает» Wi-Fi Windows!
2. **НИКОГДА не вешай триггеры Планировщика на события Брандмауэра (`EventID 2003..2097`, особенно `2071/2073`)** — сам WireGuard/AmneziaWG генерирует `2071`, вызывая шторм рестартов.
3. **НИКОГДА не прописывай динамический домен (`Endpoint`) VPN в `C:\Windows\System32\drivers\etc\hosts`**.
4. **НИКОГДА не выводи в чат или логи** приватный ключ (`PrivateKey`), `PresharedKey`, пароли, API-ключи, токены и реальный домашний IP пользователя! При проверке `.conf` читай только наличие полей и внутренний адрес `Address = 10.x/172.x`.
5. **НИКОГДА не открывай и не логинься в `claude.ai`, `chatgpt.com`, `gemini.google.com`** до завершения Фазы 6 (пока не доказана нулевая утечка). Для всех сетевых проверок используй ТОЛЬКО нейтральный `https://www.cloudflare.com/cdn-cgi/trace`.
6. **НИКОГДА не удаляй личные файлы пользователя** без явного списка и подтверждения.
7. **Режим работы: СТРОГО 1 ФАЗА = 1 ОТВЕТ + ЗАПРОС ПОДТВЕРЖДЕНИЯ.** После каждой фазы пиши короткий отчёт (`PASS / WARN / FAIL`), объясняй простым языком, что сделано, и спрашивай: *«Переходим к Фазе N?»*.

---

### План выполнения (7 фаз строго по порядку)

#### Фаза 0 — Read-Only диагностика и валидация `.conf` (НИЧЕГО не менять!)
1. Проверь права Администратора (`IsInRole(Administrator)`). Если прав нет — остановись и попроси пользователя перезапустить тебя от имени Администратора.
2. Прочитай `docs/ARCHITECTURE-AND-POSTMORTEM-LESSONS-RU.md` в репозитории, чтобы соблюдать все инварианты.
3. Запусти безопасную сухую проверку конфига:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<REPO>\scripts\install.ps1" `
     -ConfPath "<CONF_PATH>" -ExpectedLoc <LOC> -TunnelName wg-ai -DryRun
   ```
4. Проверь, установлен ли **AmneziaWG 3.x** (`C:\Program Files\AmneziaWG\amneziawg.exe`) или **WireGuard** (`C:\Program Files\WireGuard\wireguard.exe`).
   - Если в `.conf` есть параметры обфускации (`Jc/S1/S2/H1..H4`), нужен строго **AmneziaWG 3.x**.
   - Если в `.conf` их нет — честно предупреди пользователя: для ИИ-платформ это не проблема, но жёсткий DPI домашнего провайдера может видеть обычный WireGuard.
5. Проверь наличие конфликтующих старых настроек прокси (WinINET `ProxyEnable`, `AutoConfigURL`, `netsh winhttp show proxy`, переменные `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`, активные службы других VPN).
6. Выдай отчёт Фазы 0 и попроси подтверждение на Фазу 1.

#### Фаза 1 — Подготовка клиента VPN и очистка конфликтов (если нужно)
1. Если на ПК ещё не установлен AmneziaWG / WireGuard — дай пользователю прямую официальную команду установки (`winget` или официальный релиз GitHub `amnezia-vpn/amneziawg-windows-client` / `wireguard.com/install`) и дождись установки.
2. Если обнаружен другой активный VPN (PIA / Proton / v2rayN / Hiddify):
   - Не удаляй его! Если нужно сохранить его как резерв, переведи его службу в `Manual`, отключи его автозапуск и **обязательно выключи в нём собственный Kill Switch и overrideDNS** (например, в PIA `killswitch=off` и `overrideDNS=off`), чтобы он не конфликтовал с маршрутами и DNS после перезагрузки.
3. Если найдены забытые локальные прокси-форвардеры (`127.0.0.1:xxxx` в User Env / WinINET / Chrome policy), которые создают двойной прокси (split-brain) поверх VPN — согласуй с пользователем их очистку.
4. Попроси подтверждение на Фазу 2.

#### Фаза 2 — Установка туннеля и App-Scoped Kill Switch (`install.ps1`)
1. Запусти штатный установщик из репозитория:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "<REPO>\scripts\install.ps1" `
     -ConfPath "<CONF_PATH>" -ExpectedLoc <LOC> -TunnelName wg-ai
   ```
   *(Установщик сам скопирует скрипты в `C:\ProgramData\VPN-Guard\`, закроет `.conf` через `icacls` строго на `SYSTEM` и `Администраторы`, поднимет службу туннеля с `sc failure`, проверит живой `loc=<LOC>` через Cloudflare trace, прогонит `ProbeSyntax`, применит правила `LockTunnel`, включит задачи `Boot`/`Watchdog`/`SleepKill` и создаст безопасные ярлыки на Рабочем столе.)*
2. Проверь статус командой:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\firewall-policy.ps1" -Action Status
   ```
3. Убедись, что:
   - `ARMED=True`, `TUNNEL_IP_ASSIGNED=True`, `GUARD_RULES > 0`;
   - в `OUTBOUND=...` НЕТ ни одного профиля в `Block` (все `Allow` или `NotConfigured`);
   - при `icacls "C:\ProgramData\VPN-Guard\wg-ai.conf"` доступ есть только у `SYSTEM` и `Администраторы`.
4. Если у пользователя есть нестандартные портативные пути к `node.exe` / `python.exe` / браузерам (например, на диске `D:`), добавь их в `ExtraBlockedExePaths` в `C:\ProgramData\VPN-Guard\config.psd1` и повторно вызови `firewall-policy.ps1 -Action LockTunnel`.
5. Выдай отчёт Фазы 2 и попроси подтверждение на Фазу 3.

#### Фаза 3 — Сетевая и системная гигиена Windows (`apply-os-hygiene.ps1`)
1. Сначала прогони **сухой просмотр (`-DryRun`)**:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" `
     -All -Timezone "<TIMEZONE>" -GeoId <GEOID> -DryRun
   ```
2. Покажи пользователю, что именно изменится (IPv6 OFF на физических адаптерах, DNS `1.1.1.1/1.0.0.1` — либо добавь флаг **`-UseDhcpWifiDns`** для ноутбуков, часто подключающихся к отелям/Captive Portal/мобильным хотспотам, `SMHNR=1`, часовой пояс + `tzautoupdate=Disabled` + `W32Time`, `GeoId`, Location=`Deny`, Modern Standby S0 Disconnected через `SUB_NONE`, политики Chrome/Edge DoH=off + WebRTC `disable_non_proxied_udp` + отключение автозапуска/фоновых задач `RestartApps=0`, `DisableAutomaticRestartSignOn=1`, `BackgroundModeEnabled=0`, `GoogleUpdater` Manual).
3. После согласия пользователя примени без `-DryRun` и проверь живой вывод:
   - `curl.exe --noproxy * -6 --max-time 4 https://www.cloudflare.com/cdn-cgi/trace` → должен упасть с ошибкой (`6` или `7`);
   - `powercfg /a` → Modern Standby S0 «Без подключения к сети» (`Network Disconnected`, если поддерживается железом; если нет — честно зафиксируй факт).
4. Попроси подтверждение на Фазу 4.

#### Фаза 4 — Пакетное доказательство нулевой утечки (`test-zero-leak-pktmon.ps1`)
1. Запусти боевой неразрушающий пакетный тест:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"
   ```
2. Проверь JSON-вердикт:
   - `verdict == "PASS_ZERO_LEAK"`
   - `blocked_nic_packets == 0`
   - `positive_control_ok == true` (обычный Wi-Fi/Edge не сломан!)
   - `outbound_block_profiles == 0`
   - `off_exit == 0` и `on_exit == 0`
3. Если что-то не `PASS_ZERO_LEAK` — остановись, разбери причину и исправь до перехода дальше.
4. Попроси подтверждение на Фазу 5.

#### Фаза 5 — Независимый Read-Only аудит по чек-листу
1. Прочитай и выполни **все 7 автоматических Read-Only блоков** из `docs/AI-AGENT-READONLY-AUDIT-PROMPT-RU.md` (ожидаемая страна выхода: `<LOC>`).
2. Проверь, нет ли в Windows установленных антивирусных MITM-сертификатов (Kaspersky, ESET, Avast, AdGuard) и перехвата TLS на `www.cloudflare.com` одновременно в PowerShell 5.1 и PowerShell 7.
3. Проверь рабочий профиль Chrome:
   - Если в нём накоплены старые куки/Service Worker `claude.ai` / `chatgpt.com` от прошлого IP — **предупреди пользователя очистить данные именно этих сайтов до входа**.
   - Проверь, что язык профиля (`en-US` для США/UK или соответствующий стране) и настройки не конфликтуют с политиками.
4. Выдай итоговую таблицу `PASS / WARN / FAIL / MANUAL` по всем ID (`T1.1`–`T3.4`) и попроси подтверждение на Фазу 6.

#### Фаза 6 — Ручная 3-минутная проверка глазами и передача пользователю
1. Передай пользователю короткую пошаговую инструкцию из `docs/MANUAL-VERIFICATION-GUIDE-RU.md` (перезапустить Chrome → `chrome://policy` → `ipleak.net` → `browserleaks.com/webrtc` → `policies.google.com/terms` → замок TLS на `claude.ai`).
2. Объясни простыми словами работу 3 кнопок на Рабочем столе:
   - `VPN ON.lnk` — включить туннель и подтвердить выход `<LOC>`.
   - `VPN OFF (Direct IP + Kill AI).lnk` — закрыть ИИ + Chrome (оставив их запертыми!), включить прямой Wi-Fi для локальных сайтов/банков в Microsoft Edge.
   - `VPN EMERGENCY ROLLBACK.lnk` — полный безопасный откат правил `VPN-Guard-*` без затрагивания системного Брандмауэра.
3. Честно укажи оставшиеся границы **Tier 4** (платёжный биллинг, старая история аккаунта, Persona KYC) и рекомендации по усилению (аппаратный роутер OpenWrt/GL.iNet, обфускация AmneziaWG `Jc/S1/S2`, вынос тяжёлого CLI на облачный API Bedrock/Vertex).
```
