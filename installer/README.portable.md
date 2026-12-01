# Portable-пакет AdaptiveDPI

> `UNSIGNED DEVELOPMENT BUILD.` Пакет не подписан, не проверен криптографически
> и не предназначен для публикации или production-эксплуатации. Скрипт упаковки
> не создаёт службу, не загружает WinDivert и не меняет маршруты, DNS, драйверы
> или чужие компоненты. При этом `adpi-cli.exe` из пакета умеет устанавливать,
> запускать, останавливать и удалять только службу AdaptiveDPI: локальный SCM и
> собственные файлы. Эти действия требуют прав администратора и отдельного
> разрешения владельца.

## Состав

Пакет создаётся в `dist/portable`:

```text
dist/portable/
  AdaptiveDPI/
    adpi-cli.exe
    adpi-service.exe
    service.toml
    domains.toml
    strategies.toml
    README.md
    LICENSE
    checksums.txt
  AdaptiveDPI-portable.zip
```

ZIP содержит ту же папку `AdaptiveDPI`. `README.md` внутри пакета — копия этого
файла; каталог `docs/` в ZIP не входит, поэтому ссылки на документы ниже даны
абсолютными URL репозитория и работают также из распакованного пакета. Все они
указывают на aggregate-ветку `feature/control-plane-mvp`: перечисленные
документы существуют в ней, но ещё не в `main`; после слияния ссылки можно
перевести на `main`.
`checksums.txt` содержит по одной строке
`<sha256>  <имя файла>` на каждый файл каталога, кроме самого
`checksums.txt`. Драйверных файлов, DLL и WinDivert в пакете нет: копируются
только перечисленные выше имена. `scripts/verify-windivert-package.ps1` в ZIP тоже не входит: он сознательно исключён вместе с WinDivert. `install` работает и без WinDivert: драйверные файлы копируются только при заданном проверенном локальном ZIP (`ADPI_WINDIVERT_PACKAGE`); без него последующий `start` завершится ошибкой старта службы.

## Сборка

Из корня репозитория на Windows 10/11 x64 с PowerShell 5.1+:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package-portable.ps1 -Configuration Release
```

Без `-SkipBuild` скрипт собирает `adpi-cli.exe` и `adpi-service.exe` в Release
для `x86_64-pc-windows-gnu` и упаковывает именно собранные бинарники. Параметры
`-SkipBuild -BinaryDir <path>` нужны только для фикстурных тестов; они не
выполняют сборку. Дополнительный `-OutputDir <path>` задаёт другой каталог
вывода. Переменная `CARGO_TARGET_DIR` учитывается: при её наличии бинарники
берутся из неё (относительный путь — от корня репозитория), иначе из `target/`.
Никакие артефакты не публикуются.

Проверка целостности после распаковки. Команды выполняются из каталога
`dist/portable`, в котором лежит папка `AdaptiveDPI`; внутри `checksums.txt`
имена файлов относительные:

```powershell
Set-Location AdaptiveDPI
Get-Content -LiteralPath .\checksums.txt | ForEach-Object {
    $hash, $name = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath (Join-Path . $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $hash) { throw "checksum mismatch: $name" }
}
```

Эта проверка подтверждает только совпадение файлов с `checksums.txt` внутри
пакета. Подписи, pinned-ключа и внешнего источника доверия нет.

## Команды управления

Команды выполняются из распакованного каталога `AdaptiveDPI`. `install`,
`start`, `stop` и `uninstall` — локальные SCM-команды, IPC для них не
используется. `install` берёт исходные файлы из каталога исполняемого
`adpi-cli.exe`: рядом должны лежать `adpi-service.exe`, `service.toml`,
`domains.toml` и `strategies.toml`. `start`/`stop` работают только с SCM.
`uninstall` соседние файлы не читает: он работает по `install.json` и
записанным путям. Назначение — `%ProgramFiles%\AdaptiveDPI` (бинарь) и
`%ProgramData%\AdaptiveDPI` (конфигурация, `owner.sid`, `install.json`);
существующие чужие каталоги не перехватываются. `install` не копирует
WinDivert: без opt-in ZIP с `WinDivert.dll`/`WinDivert64.sys` в install root
последующий `start` завершится ошибкой старта.

| Действие | Точная команда | Фактический результат в этой сборке |
|---|---|---|
| help | `.\adpi-cli.exe --help` | список команд, exit 0 |
| install | `.\adpi-cli.exe install` | требует администратора; копирует только свои файлы, регистрирует demand-start службу AdaptiveDPI (LocalSystem), пишет `owner.sid` и `install.json`, регистрирует Event Log source; exit 0, в отчёте `install_root`, `data_root`, `state: stopped`. Служба не запускается. Ошибки exit 1: `admin_required`, `already_installed`, `invalid_config`, `io`, `scm` |
| start | `.\adpi-cli.exe start` | локальный SCM, требует администратора; ждёт `running`, exit 0, `service state: running`. Без установки — `not_installed`; из `paused` — `invalid_state` с подсказкой `adpi resume`; при таймауте — `start_timeout` |
| status | `.\adpi-cli.exe status` | требует работающего сервиса и доверенного owner SID; без сервиса — `transport_closed` (`IPC transport is closed`), exit 1. Ошибка SID даёт `owner_sid` ещё до подключения. При успешном старте data path — `pipeline=attached`, `windivert=loaded`, `driver_composition=true`; `applied=true` только при совпадении `config.version`/`pipeline_version`, пустом `skipped_rules` и отсутствии maintenance/paused. Без data path — `not_attached`/`not_loaded` |
| doctor | `.\adpi-cli.exe doctor --local` | локальные read-only пробы, без сервиса; exit 0 только при `healthy`. Warning `fail_open` (`AdapterNotRunning`/`Unknown`) даёт `degraded` и exit 1 |
| doctor через IPC | `.\adpi-cli.exe doctor` | читает `DoctorReport` у сервиса; нужен работающий сервис |
| config validate | `.\adpi-cli.exe config validate .` | локальная проверка трёх TOML, exit 0; предупреждения идут в stderr |
| config apply | `.\adpi-cli.exe config apply .` | CLI локально проверяет TOML до IPC: неверный кандидат даёт exit 2 и `invalid_config`, не доходя до службы. Корректный кандидат служба применяет через FileConfigStore, атомарно публикует policy snapshot и возвращает `scope=control_plane`, `pipeline_attached`, `old_version`, `new_version`, `warnings`; `applied=true` только после установки snapshot. Требует администратора и работающего сервиса; без сервиса — `transport_closed`. Отказ службы (`invalid_config`, `config_unreadable`) относится к кандидату, дошедшему до IPC, и сохраняет активный снимок |
| stop | `.\adpi-cli.exe stop` | локальный SCM, требует администратора; ждёт `stopped`, exit 0, `service state: stopped`. `sc.exe stop AdaptiveDPI` — альтернатива; `shutdown` — терминальная IPC-команда администратора, а не синоним stop |
| uninstall | `.\adpi-cli.exe uninstall` | требует администратора; останавливает службу, удаляет её, Event Log source с маркером этой установки, записанные файлы AdaptiveDPI и WinDivert-файлы из `windivert.json`: DLL/SYS/LICENSE сверяются с pinned anchor, авторские NOTICE/SOURCE-OFFER — с hash/size записи; чужие/изменённые файлы сохраняются в `preserved_files`. Без `install.json` — `install_record`. WinDivert-компоненты, не записанные этой установкой, zapret/routes/DNS не трогаются |
| update | `.\adpi-cli.exe update --check` | exit 1, `update_unavailable`: update dispatch не подключён, `PINNED_RELEASE_PUBLIC_KEY` равен `None` (transport и verifier подготовлены) |

Owner SID разрешается как `ADPI_OWNER_SID` → доверенный
`%ProgramData%\AdaptiveDPI\owner.sid` → SID текущего процесса; токен процесса
используется только когда не задан ни переменная, ни файл, а присутствующий, но
недоверенный `owner.sid` — это ошибка, а не повод откатиться на токен.

Код выхода: `0` — успех, `1` — ошибка выполнения, `2` — ошибка аргументов.
Флаг `--json` даёт один JSON-документ на запуск; ошибка сохраняет код в поле
`code`. Подробности и ограничения — в [control-plane.md](https://github.com/RomaFka28/AdaptiveDPI/blob/feature/control-plane-mvp/docs/testing/control-plane.md).

## Ограничение: live driver window

Служба содержит production data path и при старте ищет `WinDivert.dll` и
`WinDivert64.sys` в своём install root (`%ProgramFiles%\AdaptiveDPI`). Без
`ADPI_WINDIVERT_PACKAGE` установщик эти файлы не копирует; с заданным
проверенным локальным opt-in WinDivert ZIP (Task 15) он копирует DLL/SYS/
LICENSE/NOTICE/SOURCE-OFFER в install root. Поэтому `install` + `start` без этих файлов
завершается ошибкой старта службы, а `status` не показывает `attached`/`loaded`.
При успешном старте `status` отдаёт `pipeline=attached`, `windivert=loaded`,
`driver_composition=true`; `applied=true` только когда версия store совпадает с
версией активного policy snapshot, `skipped_rules` пуст и сервис не находится в
maintenance/paused. Реальный driver-level
прогон на этой машине не выполнялся: driver window/soak остаются
**NOT RUN / BLOCKED**.

У `doctor` полей `pipeline`/`windivert` нет: его `DoctorReport` состоит из
проверок `service`, `driver`, `config`, `conflicts`, `fail_open` и добавленного
CLI `verdict`. Отсутствие драйвера видно в проверке `driver`, а непроверенный
fail-open — в `fail_open`.
`config apply` атомарно публикует и устанавливает новый policy snapshot;
`applied=true` означает, что packet thread уже переключил трафик на него. `domains add/remove` на установленной службе отклоняются кодом
`config_store_authoritative`: правила задаются TOML и применяются через
`config apply`. `probe` возвращает `probe_unavailable`; `update` заблокирован, пока dispatch
не подключён и не закреплён production release public key (`PINNED_RELEASE_PUBLIC_KEY = None`);
transport и verifier подготовлены.

## Rollback

До `install` откат — удаление распакованного каталога `AdaptiveDPI` и ZIP:
системного состояния пакет не создаёт. После `install` откат —
`.\adpi-cli.exe uninstall`: он удаляет только службу, Event Log source с маркером
этой установки, файлы из `install.json` и записанные WinDivert-файлы из
`windivert.json`: DLL/SYS/LICENSE после сверки с pinned anchor, авторские
NOTICE/SOURCE-OFFER — после сверки с hash/size записи; чужие/изменённые файлы
сохраняются и перечисляются в `preserved_files`. WinDivert-компоненты, не
записанные этой установкой, zapret/winws, маршруты и DNS не трогаются. Когда
updater перестанет быть заблокирован, откат обновления выполняется по
[docs/rollback.md](https://github.com/RomaFka28/AdaptiveDPI/blob/feature/control-plane-mvp/docs/rollback.md) и
`scripts/rollback-restore.ps1` (сначала с `-DryRun`). Аварийный порядок при
живом прогоне описан в
[maintenance-window.md](https://github.com/RomaFka28/AdaptiveDPI/blob/feature/control-plane-mvp/docs/testing/maintenance-window.md): сначала
остановить службу и тестовый процесс, восстановить zapret и проверить сеть;
только потом разбирать причины.

## Безопасный live-test порядок

1. Только read-only проверки: `doctor --local`, `config validate .`,
   повторная проверка `checksums.txt`, `--help`.
2. Локальные mock/replay-тесты из репозитория; драйвер и сеть не используются.
3. Live-шаги с драйвером выполняются только после явного approval владельца по
   [maintenance-window.md](https://github.com/RomaFka28/AdaptiveDPI/blob/feature/control-plane-mvp/docs/testing/maintenance-window.md) и
   [live-runbook.md](https://github.com/RomaFka28/AdaptiveDPI/blob/feature/control-plane-mvp/docs/testing/live-runbook.md):
   pre-check сети, пауза zapret, контроль сети, по отдельному разрешению install
   и start службы, `status`/`doctor`, синтетический loopback-тест, stop/uninstall,
   повторный контроль сети, восстановление zapret, post-check.
4. При любом срабатывании порога остановки выполняется rollback немедленно, без
   дополнительных вопросов.

Пока окно не согласовано и реальные SCM-действия не разрешены владельцем, все
driver-level шаги остаются **NOT RUN / BLOCKED**, а не «пройдены».
