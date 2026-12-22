# Аварийное восстановление интернета (RU) — VPN-Guard v2.4

Если после установки или работы комплекта **пропал интернет вообще**, идите по лестнице **сверху вниз**. В большинстве случаев хватает одного клика. Сохраните эту страницу (или фото блока Уровня 2) в телефоне.

Связанные файлы: [`EMERGENCY-RESTORE-INTERNET.cmd`](../EMERGENCY-RESTORE-INTERNET.cmd), [`scripts/create-restore-point.ps1`](../scripts/create-restore-point.ps1), [`scripts/emergency-restore-internet.ps1`](../scripts/emergency-restore-internet.ps1). Английская версия: [EMERGENCY-RECOVERY-GUIDE-EN.md](EMERGENCY-RECOVERY-GUIDE-EN.md).

---

## ОБЯЗАТЕЛЬНЫЙ ШАГ 0 (до установки)

Сделайте это **до** того, как `install.ps1` тронет туннель, брандмауэр или службы.

### Автоматически (рекомендуется)

В **PowerShell от Администратора** в папке репозитория:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\create-restore-point.ps1
```

`install.ps1` сам запускает это как Шаг 0, если вы не передали `-SkipRestorePoint`. Должна появиться строка `RESTORE_POINT_OK` (или `RESTORE_POINT_WARN` и папка снимка, если на ВМ отключено Восстановление системы).

### Вручную за 30 секунд

1. **Win+R** → `sysdm.cpl` → Enter.
2. Вкладка **«Защита системы»**.
3. Выберите системный диск (обычно `C:`) → **«Настроить»**.
4. **«Включить защиту системы»**, выделите 5–10% диска → **ОК**.
5. **«Создать»** → имя вроде `VPN-Guard до установки` → **«Создать»**.

Держите под рукой `EMERGENCY-RESTORE-INTERNET.cmd` (или ярлык **EMERGENCY RESTORE INTERNET** на Рабочем столе). `install.ps1` копирует его в `%ProgramData%\VPN-Guard\` и на Рабочий стол **до** включения любых правил брандмауэра.

> **Важно про BitLocker и SmartScreen (Windows 11):**
> - Если на вашем ноутбуке включено шифрование диска (**BitLocker / Шифрование устройства**), при запуске Восстановления системы из WinRE Windows может запросить **48-значный ключ восстановления BitLocker**. Сохраните его заранее: `https://aka.ms/myrecoverykey` (или на флешку/бумагу).
> - При первом запуске скачанного `EMERGENCY-RESTORE-INTERNET.cmd` Windows SmartScreen может показать синее предупреждение — нажмите **«Подробнее» → «Выполнить в любом случае»**.

---

## Запасной путь — 4 уровня восстановления, если пропал интернет

### Уровень 1 (5 секунд, 1 клик)

Дважды щёлкните ярлык **EMERGENCY RESTORE INTERNET** на Рабочем столе.

Если ярлыка нет — запустите `EMERGENCY-RESTORE-INTERNET.cmd` из папки репозитория, с флешки или из `C:\ProgramData\VPN-Guard\emergency-restore-internet.cmd`.

Подтвердите запрос Администратора. Дождитесь строки `EMERGENCY_RESTORE_OK`. Проверьте интернет в Microsoft Edge.

Что делает скрипт: глушит сторож, снимает зависшие PowerShell установщика/сторожа, отключает задачи Планировщика VPN-Guard, закрывает ИИ-приложения и Chrome **до** снятия правил брандмауэра (чтобы они не утекли с домашним IP), снимает IFEO-запрет запуска, удаляет правила `VPN-Guard-*`, сбрасывает застрявший `DefaultOutboundAction = Block`, останавливает службы туннеля AmneziaWG / WireGuard / sing-box и ставит им запуск **Вручную** (перезагрузка больше не поднимает мёртвый туннель), возвращает DNS физических Wi-Fi/Ethernet на автоматический DHCP и проверяет системные сетевые службы Windows.

### Уровень 2 (офлайн, если ярлык потерялся)

Сфотографируйте этот блок. Откройте **Windows PowerShell от имени Администратора** (Win+X) и вставьте:

```powershell
New-Item -ItemType Directory -Path 'C:\ProgramData\VPN-Guard' -Force | Out-Null
Set-Content -Path 'C:\ProgramData\VPN-Guard\manual_off.flag' -Value 'manual_off' -Encoding ASCII
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*VPN-Guard*' } | Disable-ScheduledTask -ErrorAction SilentlyContinue
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*VPN-Guard*' -or $_.DisplayName -like '*VPN-Guard*' -or $_.Group -like '*VPN-Guard*' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
foreach ($n in @('Domain','Private','Public')) {
  $p = Get-NetFirewallProfile -Name $n
  if ([string]$p.DefaultOutboundAction -eq 'Block') { Set-NetFirewallProfile -Name $n -DefaultOutboundAction Allow }
}
Get-Service | Where-Object { $_.Name -like 'AmneziaWGTunnel$*' -or $_.Name -like 'WireGuardTunnel$*' -or $_.Name -eq 'sing-box' } | ForEach-Object {
  sc.exe config $_.Name start= disabled | Out-Null
  sc.exe failure $_.Name reset= 0 actions= "" | Out-Null
  Stop-Service -Name $_.Name -Force -NoWait -ErrorAction SilentlyContinue
}
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }
sc.exe control Dnscache paramchange | Out-Null
Clear-DnsClientCache -ErrorAction SilentlyContinue
ipconfig /flushdns
Get-Service BFE,mpssvc,Dnscache,Dhcp,NlaSvc,nsi | Where-Object { $_.Status -ne 'Running' } | Start-Service -ErrorAction SilentlyContinue
Write-Output 'LEVEL2_RESTORE_DONE'
```

Затем откройте Edge. Если DNS всё ещё мёртв — выключите и включите Wi-Fi или режим полёта один раз.

### Уровень 3 (полный откат Windows)

Используйте точку восстановления из Шага 0:

1. **Win+R** → `rstrui.exe` → выберите **VPN-Guard Pre-Install Snapshot** (или имя, которое вы задали) → «Далее» → «Готово».
2. Если Windows не загружается: удерживайте **Shift** при нажатии **«Перезагрузка»** → **«Поиск и устранение неисправностей»** → **«Дополнительные параметры»** → **«Восстановление системы»**.

Откатываются службы, драйверы и реестр. Личные файлы не трогаются.

### Уровень 4 (частое недоразумение, а не сломанный интернет)

После нажатия **VPN OFF** Microsoft Edge открывает сайты, а Chrome / Claude / Cursor / ChatGPT «без интернета». Это **не** поломка сети: это защита от утечки домашнего IP. Эти приложения привязаны к туннелю. Edge оставлен запасным браузером для банков и локальных сайтов.

Чтобы снова пользоваться ИИ: нажмите **VPN ON** и дождитесь проверки туннеля. Чтобы полностью разблокировать всё как на обычном ПК: Уровень 1 **EMERGENCY RESTORE INTERNET** или `rollback.ps1`.

---

## Что уже чинит v2.4

- Мёртвый туннель AmneziaWG/WireGuard с `0.0.0.0/0` больше не остаётся Running навсегда, пока сторож думает «Wi-Fi нет» и не включает Circuit-Breaker, а при остановке/VPN OFF/аварийном сбросе служба туннеля переводится в `disabled` со снятием `sc failure` (перезагрузка больше не воскрешает мёртвый туннель!).
- `apply-os-hygiene.ps1 -All` по умолчанию **сохраняет рабочий DNS** физического Wi-Fi/Ethernet (и не отключает IPv6 на IPv6-only/DS-Lite сетях без IPv4-шлюза). `-SetDnsCloudflare` предварительно проверяет доступность `1.1.1.1:53`.
- `rollback.ps1` и `emergency-restore-internet.ps1` сначала останавливают и отключают задачи Планировщика, снимают зависшие процессы VPN-Guard, запускают системные службы (`BFE/mpssvc/Dnscache/Dhcp/NlaSvc/nsi`), проверяют `ActiveStore` и политику NRPT (`sc control Dnscache paramchange`) и честно возвращают ненулевой код, если реальная проверка HTTP 200 `Microsoft Connect Test` не прошла.

Если Уровни 1–3 не помогли, причина вне комплекта (драйвер NIC, авария провайдера, режим полёта, другой VPN). Откройте Edge, проверьте значок Wi-Fi и точку восстановления через `rstrui.exe`.
