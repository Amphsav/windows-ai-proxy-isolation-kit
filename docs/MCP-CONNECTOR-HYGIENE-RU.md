# Гигиена MCP-коннекторов без следов VPN/прокси (v2.4.3)

> Языки: [English](MCP-CONNECTOR-HYGIENE-EN.md) | **Русский**

Этот слой не даёт дочерним MCP-процессам Claude Desktop / Claude Code утекать путями VPN-клиента, локалью ОС, именами crash-loop файлов и полями транспорта в `mcp-server-*.log` и телеметрию ошибок вендора.

---

## 1. Почему MCP-коннекторы светят VPN и локаль

### Machine PATH из MSI AmneziaWG / WireGuard

Официальный инсталлятор (`wireguard.wxs`, `Part="last"`) дописывает `C:\Program Files\AmneziaWG\` и/или `C:\Program Files\WireGuard\` в **Machine** `PATH`:

`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path`

Claude Desktop логирует весь массив `PATH` при **каждом** запуске MCP (`with path: { metadata: { paths: [...] } }` в `mcp-server-*.log`). Claude Code и дочерние MCP-процессы наследуют тот же массив в вывод инструментов и отчёты об ошибках.

Удалять эти две папки из Machine PATH для этого набора безопасно:

- скрипты используют абсолютные `$script:TunnelGui` / `$script:TunnelCli`
- у службы туннеля `ImagePath` — полный путь в кавычках
- `wintun.dll` лежит в папке приложения (Windows SafeDllSearchMode грузит её первой)

**Оговорка:** обновления MSI снова дописывают папку. После каждого апдейта AmneziaWG / WireGuard снова запускайте `-StripVpnFromPath`.

### Имена файлов в crash-loop (`shared-pool`)

Лаунчер, в имени которого есть `proxy`, печатает это имя в каждом traceback Python. В Scrapling 0.5.1+ сломали сигнатуру `ScraplingMCPServer.serve()`: старый вызов падает, а `shared-pool` Claude Desktop заливает имя лаунчера в телеметрию ошибок бесконечным циклом.

### Нередактированные поля сессии

`_session_settings` и `list_sessions` в Scrapling могут вернуть `proxy`, `proxies`, `proxy_auth`, `proxy_rotator` и `cdp_url`. Эти ключи нужно затирать **в процессе** до сериализации ответа MCP.

### Кириллица и не-ASCII в PATH

Любой не-ASCII путь инструмента в Machine или User PATH (например `D:\Инструменты\nodejs`) копируется в каждый лог старта MCP и выдаёт язык/локаль ОС.

---

## 2. Ловушка «фейк-фикса» MSIX

Выставить `PATH` внутри `.cmd`-обёртки и затем сделать `start claude:` **не меняет** `PATH` у MSIX `Claude.exe`. Активация через DCOM / Explorer стартует новый процесс с machine + package окружением и игнорирует env родительского `.cmd`.

Три слоя, которые **работают**:

### Слой 1 — чистка Machine PATH (безопасно для `REG_EXPAND_SZ`)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\apply-os-hygiene.ps1" -StripVpnFromPath
```

Входит в `-All` по умолчанию. Скрипт:

1. Читает Machine `Path` через `GetValue(..., 'DoNotExpandEnvironmentNames')`, чтобы `%SystemRoot%` остался `REG_EXPAND_SZ` (никогда не переписывается в развёрнутый `REG_SZ`).
2. Пишет бэкап в `%ProgramData%\VPN-Guard\backups\pre-path-strip-<timestamp>.txt`.
3. Выкидывает записи по `(?i)\\(AmneziaWG|WireGuard)\\?$`, дедуплицирует без учёта регистра, сохраняет порядок.
4. Записывает `RegistryValueKind.ExpandString` и шлёт `WM_SETTINGCHANGE` / `"Environment"` (`SendMessageTimeoutW` на `HWND_BROADCAST`, 3000 мс, ошибка не фатальна).

Повторите после MSI-апгрейда AmneziaWG / WireGuard. Полностью **закройте** Claude Desktop (включая трей) и откройте снова, чтобы MSIX унаследовал чистый Machine PATH.

### Слой 2 — чистый блок `env` на каждый MCP в `claude_desktop_config.json`

Виртуализация MSIX может выкинуть унаследованные переменные. В каждом `env` MCP нужен очищенный `PATH` **и** базовые переменные запуска Windows (`PATHEXT`, `SystemRoot`, `WINDIR`, `COMSPEC`, `USERPROFILE`), иначе Python / Node не стартуют:

```json
{
  "mcpServers": {
    "cloak": {
      "command": "python",
      "args": ["C:\\Tools\\windows-ai-proxy-isolation-kit\\scripts\\scrapers\\cloak-runner.py"],
      "env": {
        "PATH": "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0;C:\\Program Files\\Python311;C:\\Program Files\\Python311\\Scripts;C:\\Program Files\\nodejs",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.MSC",
        "SystemRoot": "C:\\Windows",
        "WINDIR": "C:\\Windows",
        "COMSPEC": "C:\\Windows\\System32\\cmd.exe",
        "USERPROFILE": "C:\\Users\\YOUR_USER",
        "NET_ROUTE_URL": "http://127.0.0.1:18080"
      }
    }
  }
}
```

Скопируйте `*.example.py` в то же имя без `.example`, прежде чем прописывать путь в MCP. `NET_ROUTE_URL` — fail-closed: раннер не стартует, если переменная пустая, кривая или TCP-порт мёртв. Никогда не коммитьте учётные данные.

### Слой 3 — нейтральные раннеры без `proxy` в имени

| Файл | Роль |
|---|---|
| [`scripts/scrapers/net_route_cfg.example.py`](../scripts/scrapers/net_route_cfg.example.py) | загрузчик `NET_ROUTE_URL`, `sanitize_child_path()`, fail-closed TCP-проверка |
| [`scripts/scrapers/cloak-runner.example.py`](../scripts/scrapers/cloak-runner.example.py) | лаунчер cloakbrowser-mcp, флаги Chromium, чистка lock-файлов, `--self-test` |
| [`scripts/scrapers/scrapling-runner.example.py`](../scripts/scrapers/scrapling-runner.example.py) | фикс Scrapling 0.5.1+ `serve(http=False, host="127.0.0.1", port=8000)` через `inspect.signature`, `_redact_obj`, патчи конструкторов/инструментов, `sanitize_child_path()` |

`sanitize_child_path()` — третий пояс: даже если MSI снова испачкал Machine PATH, дочерний PATH чистится до старта `npx` / Scrapling.

---

## 3. Кириллица в PATH и чистка логов

### ASCII NTFS junction

Оставьте инструменты там, где они уже лежат. Выставьте ASCII-связку и в User PATH кладите **её**:

```bat
mklink /J D:\tools-node "D:\полный\не-ascii\путь\к\nodejs"
```

В User PATH тогда будет `D:\tools-node`, а не кириллическая папка.

### Дедупликация User PATH

`-StripVpnFromPath` дедуплицирует **Machine** PATH. User PATH правят инсталляторы отдельно. Уберите дубликаты (без учёта регистра, с сохранением порядка) в `HKCU\Environment\Path` тем же правилом `DoNotExpandEnvironmentNames` + `REG_EXPAND_SZ`. Дубль кириллического пути удваивает утечку в каждой строке лога.

### Ротация старых MCP-логов

После того как crash-loop остановлен:

1. Полностью закройте Claude Desktop (**не** выходите из аккаунта Anthropic).
2. Заархивируйте и удалите старые логи:
   - `%APPDATA%\Claude\logs\mcp-server-*.log`
   - `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\logs\mcp-server-*.log`
3. Запустите Desktop снова и убедитесь, что в новых логах нет `AmneziaWG`, `WireGuard` и имён лаунчеров `*-proxy-*` в `paths` / stack traces.

---

## Быстрая проверка

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-os-hygiene.ps1 -StripVpnFromPath -DryRun
python .\scripts\scrapers\net_route_cfg.example.py --self-test-offline
python .\scripts\scrapers\cloak-runner.example.py --self-test-offline
python .\scripts\scrapers\scrapling-runner.example.py --self-test-offline
```
