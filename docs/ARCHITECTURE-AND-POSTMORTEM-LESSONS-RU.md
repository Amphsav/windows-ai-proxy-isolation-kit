# Архитектура Variant B и 6 фатальных уроков Windows Kill Switch (из реального постмортема)

> Этот документ объясняет, **почему классические «жёсткие» инструкции по Kill Switch на Windows 10/11 часто убивают сеть вплоть до переустановки ОС**, и как архитектура **App-Scoped Kill Switch (`Variant B`)** устраняет эти отказы на уровне дизайна. Урок **#6** добавлен в v2.4 после реального кейса третьей стороны: «интернет не работает вообще» при живом Wi-Fi.

---

## 1. Шесть антипаттернов, которые «окирпичивают» Windows

| № | Популярный совет (Антипаттерн) | Что реально происходит в Windows 10/11 | Как решено в `Variant B` |
|---|---|---|---|
| **1** | Поставить глобальный `DefaultOutboundAction = Block` на профили `Domain/Private/Public` и отключить все встроенные правила `CoreNet-*`, `WSD`, `NCSI`, `CDPSvc` | Любой сбой VPN-службы при загрузке мгновенно отрезает системные службы `Dnscache`, `Dhcp`, `NlaSvc`, а также сам клиент VPN от резолва домена сервера. Состояние NLA и DNS-стека может деградировать до полной потери сети. | `DefaultOutboundAction` **всегда остаётся `Allow`**. Ни одно встроенное системное правило Windows не отключается. Блокируются только конкретные ИИ-приложения, рабочий браузер и MCP-рантаймы правилами `Action = Block` (которые в Windows Firewall всегда имеют приоритет над `Allow`). |
| **2** | Повесить `EventTrigger` Планировщика задач на события Брандмауэра (`EventID 2003, 2004–2008, 2071, 2073, 2097`) с перезапуском VPN | Сам WireGuard / AmneziaWG при запуске регистрирует динамические WFP-фильтры и генерирует `EventID 2071` → триггер срабатывает каждые 5–6 секунд → **бесконечный шторм из тысяч рестартов** и постоянный обрыв сети. | **Ноль подписок на события Брандмауэра.** Сторож слушает только `Boot/Logon`, выход из сна (`Kernel-Power 507`, `Power-Troubleshooter 1`), смену сети (`NetworkProfile 10000`) и 3-минутный таймер. |
| **3** | Навечно зашить IP-адрес динамического FQDN-эндпоинта в `C:\Windows\System32\drivers\etc\hosts` под блоком DNS | Как только провайдер VPN меняет IP-адрес шлюза, `hosts` ведёт в пустоту, а глобальный блок DNS не даёт перерезолвить домен — вечный дедлок. | `hosts` остаётся пустым (чистым). При `DefaultOutboundAction = Allow` служба VPN всегда свободно резолвит актуальный домен через штатный DNS (`1.1.1.1`). |
| **4** | Не проверять передачу аргументов `.cmd` → `.ps1` и не использовать `Mutex` между кнопками, сторожем, `firewall-policy.ps1` и откатом | Кнопка может падать с `ParameterBindingException` ещё до записи в лог, а одновременный запуск `rollback.ps1`, `VPN-Guard-MSIX-Rebuild` (`firewall-policy.ps1 -Action LockTunnel`) и `vpn-watchdog.ps1` вызывает гонку `advfirewall` и взаимное удаление правил. | Все мутирующие скрипты (`vpn-toggle.ps1`, `vpn-watchdog.ps1`, `firewall-policy.ps1` с `v2.5.1` и `rollback.ps1`) сериализованы именованным системным `Mutex` (`Global\VPNGuardLock`), а параметры кнопок валидируются строгим `[ValidateSet('On','Off','BackupPIA')]` с обязательной записью в `logs\vpn-toggle.log`. |
| **5** | Делать `netsh advfirewall import` в `rollback.ps1` и удалять `manual_off.flag` в конце отката | Если сторож не был отключён первым шагом, он тут же просыпается после удаления флага и восстанавливает блокировку поверх отката. | `rollback.ps1` строго соблюдает порядок: (1) создать `manual_off.flag`, (2) отключить все задачи `VPN-Guard*`, (3) взять `Mutex` (v2.4: 5 с, при таймауте убить зависшие workers и продолжить), (4) удалить **только** правила с префиксом `VPN-Guard-*` (не трогая системный брандмауэр!) и **оставить** `manual_off.flag` на месте. |
| **6** | Считать `HasInternet=$false` от `NlaSvc` доказательством «Wi-Fi мёртв» и **пропускать fail-count / Circuit-Breaker**, плюс зашивать `1.1.1.1` на физические NIC и отвязывать `ms_tcpip6` без паузы | Мёртвый AmneziaWG/WireGuard с `AllowedIPs = 0.0.0.0/0` оставляет kernel WFP-подслой `PermitInterface+BlockAll` и default route metric 0, пока служба туннеля `Running`. `NlaSvc` не достучится до `msftconnecttest.com` → `IPv4Connectivity = LocalNetwork` → сторож логирует `no-physical-internet skip-failcount` и **никогда не останавливает туннель**. Ребут не спасает (`sc start= auto`). Параллельно hardcoded `1.1.1.1` на Wi-Fi ломает captive portal и ISP, которые режут UDP/53 до Cloudflare, а отвязка `ms_tcpip6` на мгновение роняет живой NIC и срывает handshake → тот же дедлок. | **v2.4 Zero-Brick:** (1) `Get-PhysicalNetworkState` игнорирует виртуальные/туннельные адаптеры. (2) Сторож **не** гейтит fail-count по `HasInternet`, пока туннель живой и handshake мёртв: нет физического шлюза → стоп туннеля + снятие IFEO, AIBlock остаётся; есть шлюз → fail-count 1..2 рестарт, 3-й = Circuit-Breaker (стоп туннеля, 15 мин пауза, Wi-Fi жив, ИИ заперт). `HasInternet` учитывается только когда туннель уже остановлен (`pause-until.txt`). (3) `-All` гигиены сохраняет DNS физического Wi-Fi (DHCP по умолчанию); `-SetDnsCloudflare` только явно. (4) После `ms_tcpip6` — ожидание возврата физического шлюза (до 15 с + 2 с), flush DNS и привязанная к IP туннеля (`--interface`) проверка связности с рестартом только если туннель завис (`v2.5.1`). (5) Шаг 0: точка восстановления Windows + снимок + ярлык **EMERGENCY RESTORE INTERNET** до любых правок брандмауэра. (6) Автономный `emergency-restore-internet.ps1` без Common/config/mutex. |

### Урок #6 подробно (v2.4)

Цепочка, которая на третьей стороне дала **полный отказ интернета** при `DefaultOutboundAction = Allow` и живых `CoreNet-*`:

1. AmneziaWG / WireGuard с `AllowedIPs = 0.0.0.0/0` ставит WFP-подслой kill-switch и default route metric 0, пока служба `AmneziaWGTunnel$<name>` в статусе `Running`.
2. Handshake умирает (DPI, каптив-портал, сон, отвязка IPv6). Служба остаётся `Running` → весь трафик Windows, включая Edge и `NlaSvc`, уходит в чёрную дыру.
3. `Get-PhysicalNetworkState` видит `HasInternet = $false` (NLA не проходит `msftconnecttest.com`).
4. Сторож v2.3 на строках «нет интернета → skip-failcount → return 0» **никогда не инкрементирует** `fail-count.txt` и **не останавливает** туннель. `sc start= auto` поднимает ту же дыру после ребута.
5. `apply-os-hygiene.ps1 -All` дополнительно прописывал `1.1.1.1` на физический Wi-Fi (ломает отельный каптив и ISP без UDP/53 до Cloudflare) и отвязывал `ms_tcpip6` без паузы (bounce NIC срывал живой handshake → шаг 2).

Как это снято в v2.4:

- Fail-count гейтится только на **физический шлюз**, не на `HasInternet` мёртвого туннеля.
- Нет шлюза (самолётный режим) → стоп мёртвого туннеля, снятие IFEO, AIBlock на месте, fail-count не жжётся.
- Есть шлюз → 1–2 рестарта, 3-й = Circuit-Breaker (стоп туннеля + 15 мин + flush DNS).
- DHCP DNS на физическом NIC по умолчанию; снимок гигиены; пауза 3 с после IPv6.
- Шаг 0 + автономный `EMERGENCY-RESTORE-INTERNET.cmd` как запасной путь, если сторож или rollback не сработали.

*(В `v2.5.1` ожидание после снятия `ms_tcpip6` доведено до динамического ожидания возврата шлюза до 15 с + 2 с, а проверка Cloudflare привязана строго к `--interface <TunnelIp>`, чтобы физический Wi-Fi не маскировал зависший туннель.)*

Полная лестница для человека: [EMERGENCY-RECOVERY-GUIDE-RU.md](EMERGENCY-RECOVERY-GUIDE-RU.md).

---

## 2. Математика App-Scoped Kill Switch (`Variant B`)

Вместо блокировки всей ОС мы блокируем **каждый целевой `.exe`** (ИИ-клиенты, рабочий Chrome, `node.exe`, `python.exe`, `uv.exe` и дочерние MCP-серверы) правилом `Direction = Outbound`, `Action = Block`, `Profile = Any` со списком **локальных адресов источника**, покрывающим всё адресное пространство **кроме ровно двух исключений**:
1. Внутренний IPv4-адрес виртуального туннеля (например, `10.99.0.2`);
2. Локальная петля `127.0.0.0/8` (чтобы работали локальные MCP-серверы и отладка).

Для `10.99.0.2` три диапазона IPv4-блокировки выглядят так:
- `0.0.0.0-10.99.0.1`
- `10.99.0.3-126.255.255.255`
- `128.0.0.0-255.255.255.255`

Для IPv6 блокируются **6 префиксов**, оставляя открытым только loopback `::1`:
- `2000::/3` (глобальный IPv6)
- `fc00::/7` (ULA)
- `fe80::/10` (link-local)
- `::ffff:0:0/96` (IPv4-mapped IPv6)
- `64:ff9b::/96` (NAT64)
- `100::/64` (discard / переходные)

### Что происходит на практике (подтверждено захватом `pktmon`)
- **Туннель поднят:** сокет целевой программы привязывается к `10.99.0.2` → не попадает в диапазоны `Block` → свободно уходит в зашифрованный туннель.
- **Туннель упал / холодный старт / выход из сна / нажата кнопка `VPN OFF`:** интерфейс с `10.99.0.2` исчезает → ОС пытается привязать сокет к физическому Wi-Fi (`192.168.x.x`) → пакет мгновенно попадает в диапазон `128.0.0.0-255.255.255.255` и рубится ядром Windows с `WinError 10013` / `EACCES` (**0 пакетов на физическом адаптере**!).
- **Обычный браузер (Edge) и службы ОС:** не входят в список `VPN-Guard-AIBlock-*`, поэтому при нажатии `VPN OFF` обычный интернет для локальных банков и системных служб работает мгновенно, а при отказе внешнего VPN-сервера **Circuit-Breaker** сторожа (после 3 попыток) сам останавливает зависший туннель, чтобы WFP-подслой VPN не заморозил Wi-Fi — при этом ИИ и рабочий Chrome остаются намертво заперты правилами `Block`!

---

## 3. Честные границы софтового Kill Switch на Windows

Даже идеальный `Variant B` на одном ПК имеет 3 объективных ограничения (о них важно знать заранее):
1. **Обновление путей `.exe`:** если ИИ-приложение обновилось и переехало в новую версионную папку с другим полным путём, до следующего пересканирования (`firewall-policy.ps1 -Action LockTunnel`) новый `.exe` не будет покрыт правилом. Решение: запускать `LockTunnel` после крупных обновлений клиентов.
2. **Окно pre-BFE (1–2 секунды при холодном старте):** до запуска службы `Base Filtering Engine` ни один софтовый файрвол Windows ещё не активен. Решение: убрать все ИИ-приложения и рабочий браузер из автозагрузки Windows.
3. **WSL2 / Docker Desktop:** используют отдельный сетевой стек (`vEthernet`), на который не действуют обычные exe-правила Windows Firewall. Если они используются для ИИ-агентов, единственная 100%-ная защита — **аппаратный роутер (OpenWrt / GL.iNet) перед ПК**.

---

## Постмортем v2.4.4 (боевые инциденты при установке на чистом ПК через ИИ-агента)

| Инцидент | Что произошло на практике | Как закрыто в v2.4.4 |
|---|---|---|
| **Самоубийство ИИ-агента на тесте кнопки `VPN OFF`** | ИИ-агент (`opencode`/`node`/`python`) запустил `vpn-off.cmd` без `-SkipKillProcesses`; `Stop-AiProcesses` мгновенно убил самого агента до вызова `vpn-on.cmd`, оставив пользователя в `manual-off` с выключенным туннелем и заблокированным ИИ. | В жёсткие инварианты мастер-промпта (RU/EN/ZH) добавлен запрет `#11`: тест реальных кнопок `VPN OFF`/`VPN ON` кликает только человек руками; скриптовый тест — только с `-SkipKillProcesses` в `try/finally`. |
| **Общий `.conf` + сдвиг UTC-часов → многочасовая блокировка по WireGuard `TAI64N`** | Второй ПК установил копию уже используемого `.conf` после `Set-TimeZone`, но без синхронизации NTP; системные часы оказались на несколько часов впереди UTC, сервер WireGuard запомнил будущую метку `TAI64N` и часами молча дропал handshake первого ПК. | В `apply-os-hygiene.ps1` добавлен `w32tm.exe /resync /rediscover /nowait` + проверка расхождения UTC по заголовку `Date:` (`DateTimeOffset`, `> 15` с → `CLOCK_SKEW_DETECTED`); в мастер-промпт добавлен инвариант `#12` (1 `.conf` = 1 устройство + NTP). |
| **Падения `test-zero-leak-pktmon.ps1` и снимка `apply-os-hygiene.ps1` в Windows PowerShell 5.1** | При `$ErrorActionPreference = 'Stop'` в PS 5.1 stderr от `pktmon.exe stop` и ожидаемый `WinError 10013` от `python.exe`/`node.exe` превращались в фатальный `NativeCommandError`, а `List[object]` без `.ToArray()` валил `ConvertTo-Json` (`Типы аргумента не совпадают`). Также поиск MSIX смотрел в `AppData\Local\Packages` вместо `WindowsApps`. | В `test-zero-leak-pktmon.ps1` добавлена обёртка `Invoke-NativeSafe` + `Get-AppxPackage` `InstallLocation` + `$warnings.ToArray()`; в `apply-os-hygiene.ps1` — `.ToArray()` для `Nics` и `Services`. |

---

## Постмортем v2.5.0–v2.5.3 (боевой аудит Claude Desktop 20.x, Chrome DualLayer и гонок WFP)

| Инцидент / находка | Что происходило на практике | Как закрыто в v2.5.0 / v2.5.1 |
|---|---|---|
| **Обход WFP через NTFS-junction / симлинки** | CLI-инструменты, вынесенные через NTFS-junction (например, с `C:` на `D:`), регистрировались в WFP по пути junction, а ядро Windows сопоставляло фильтр по каноническому пути тома → правило не срабатывало. | В `VPNGuard-Common.ps1` добавлен `Resolve-CanonicalFilePath` через Win32 `GetFinalPathNameByHandleW` (`FILE_NAME_NORMALIZED`) + логирование сбоев компиляции/вызова (`v2.5.1`). |
| **Ловушка `New-NetFirewallRule -Package` на MSIX Claude Desktop 20.x и окно автообновления** | `Claude 20.x` объявляет `Windows.FullTrustApplication` / `uap10:TrustLevel="mediumIL"` (`runFullTrust`), а `-Package` (`FWPM_CONDITION_ALE_PACKAGE_ID`) матчит только UWP AppContainer SID. При этом встроенный `claude-code` лежит в `AppData\Local\Claude-Data\...\claude.exe` и не шлёт AppX-событий. | Вместо нерабочего `-Package`: `VPN-Guard-MSIX-Rebuild` переведён на `PT0S` + `MultipleInstancesPolicy=Queue` (не роняет финальные `EventID 854/855`), добавлено сканирование `Claude-Data`/`Roaming\Claude`/`.local\share\claude` (включая `cowork-svc.exe`) и авто-докрытие в `vpn-watchdog.ps1`. |
| **Гонка без mutex в `firewall-policy.ps1` + немой сбой `Anthropic-CIDR` и формат масок Windows** | `LockTunnel` (вызываемый задачей `MSIX-Rebuild` при `PT0S+Queue`) и `AllowBackupPIA` работали без `Global\VPNGuardLock` и могли конкурировать с `vpn-watchdog.ps1`. Также `Invoke-ApplyAnthropicCidrBlock` глотал ошибки без read-back, а `Get-NetFirewallAddressFilter` на Windows возвращает IPv4 CIDR в формате маски (`IP/255.255.x.0`). | В `v2.5.1` все мутирующие действия `firewall-policy.ps1` обёрнуты в `Enter-GuardMutex`, а `Invoke-ApplyAnthropicCidrBlock` стал fail-loud; в `v2.5.2`/`v2.5.3` добавлен `Convert-V4CidrToMaskForm` в read-back `Anthropic-CIDR` и per-exe `Test-AiBlockLockedToIp` (`cidr`-режим), строгая проверка `InterfaceAlias=Any` и канонизация путей в `vpn-watchdog.ps1`. |
| **Скрытая утечка языка Chrome `DualLayerUserPrefStore` (`account_values.intl`) и старый `ProxyOverride`** | Даже при локальном `Preferences.intl = en-US,en` залогиненный в Google Chrome отдавал `Accept-Language: ru,...` из облачного узла `account_values.intl`. Плюс в `HKCU\...\Internet Settings\ProxyOverride` при `ProxyEnable=0` годами лежали старые домашние домены. | В `apply-os-hygiene.ps1` добавлен `Test-ChromeAccountValuesLang` (все профили пользователей, `.NET JavaScriptSerializer` + балансный парсер), флаг `-ChromeAppLocale "en-US"` (`ApplicationLocaleValue`) и `-CleanWinInetProxyOverride` (включён в `-All` в `v2.5.1`). |
