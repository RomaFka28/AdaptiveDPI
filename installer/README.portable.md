# Portable-пакет AdaptiveDPI

> `UNSIGNED DEVELOPMENT BUILD.` Пакет не подписан, не проверен криптографически
> и не предназначен для публикации или production-эксплуатации. Это не
> установщик: скрипт не создаёт службу, не загружает WinDivert и не меняет
> маршруты, DNS, драйверы или чужие компоненты.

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

ZIP содержит ту же папку `AdaptiveDPI`. `checksums.txt` содержит по одной строке
`<sha256>  <имя файла>` на каждый файл каталога, кроме самого
`checksums.txt`. Драйверных файлов, DLL и WinDivert в пакете нет: копируются
только перечисленные выше имена.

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

Команды выполняются из распакованного каталога `AdaptiveDPI`.

| Действие | Точная команда | Фактический результат в этой сборке |
|---|---|---|
| help | `.\adpi-cli.exe --help` | список команд, exit 0 |
| install | `.\adpi-cli.exe install` | только безопасный план, exit 1, `install_unavailable`; SCM не меняется |
| start | `sc.exe start AdaptiveDPI` | только после реального установщика; сейчас службы нет, команда завершается ошибкой. `adpi-service.exe`, запущенный из консоли, тоже завершается кодом 1 и просит запуск через SCM |
| status | `.\adpi-cli.exe status` | требует работающего сервиса и доверенного owner SID; без сервиса — IPC-ошибка, exit 1 |
| doctor | `.\adpi-cli.exe doctor --local` | локальные read-only пробы, без сервиса; exit 0 только при `healthy` |
| doctor через IPC | `.\adpi-cli.exe doctor` | читает `DoctorReport` у сервиса; нужен работающий сервис |
| config validate | `.\adpi-cli.exe config validate .` | локальная проверка трёх TOML, exit 0; предупреждения идут в stderr |
| config apply | `.\adpi-cli.exe config apply .` | exit 1; при работающем сервисе `config_apply_unavailable`, без сервиса — IPC-ошибка `IPC transport is closed`. Требуется администратор, конфигурация не применяется |
| stop | `.\adpi-cli.exe shutdown` или `sc.exe stop AdaptiveDPI` | shutdown — мутирующая IPC-команда для администратора; `sc.exe stop` возможен только после установки службы. Отдельной CLI-команды `stop` нет |
| uninstall | `.\adpi-cli.exe uninstall` | только безопасный план, exit 1, `uninstall_unavailable` |

Код выхода: `0` — успех, `1` — ошибка выполнения, `2` — ошибка аргументов.
Флаг `--json` даёт один JSON-документ на запуск; ошибка сохраняет код в поле
`code`. Подробности и ограничения — в [control-plane.md](../docs/testing/control-plane.md).

## Ограничение: packet pipeline отсутствует

Эта сборка не подключает packet pipeline и не загружает WinDivert. Поля
`pipeline=not_attached`, `windivert=not_loaded` и `applied=false` есть в ответе
`status`. У `doctor` таких полей нет: его `DoctorReport` состоит из проверок
`service`, `driver`, `config`, `conflicts`, `fail_open` и добавленного CLI
`verdict`. Отсутствие драйвера видно в проверке `driver`, а непроверенный
fail-open — в `fail_open`.
`config apply` и `probe` возвращают явный `unavailable`, `domains add/remove`
меняют только in-memory правила сервиса (`applied=false`,
`storage=memory_only`) и не влияют на трафик. `update` заблокирован до pinned
release transport и verifier. Любой результат, похожий на применённое сетевое
правило, в этой сборке был бы ложным.

## Rollback

Для portable-пакета откат — это удаление распакованного каталога `AdaptiveDPI` и
ZIP. Системного состояния пакет не создаёт; удалять WinDivert, zapret/winws,
изменять маршруты или DNS запрещено. Если позже появится настоящий установщик,
откат обновления выполняется по [docs/rollback.md](../docs/rollback.md) и
`scripts/rollback-restore.ps1` (сначала с `-DryRun`). Аварийный порядок при
живом прогоне описан в
[maintenance-window.md](../docs/testing/maintenance-window.md): сначала
остановить службу и тестовый процесс, восстановить zapret и проверить сеть;
только потом разбирать причины.

## Безопасный live-test порядок

1. Только read-only проверки: `doctor --local`, `config validate .`,
   повторная проверка `checksums.txt`, `--help`.
2. Локальные mock/replay-тесты из репозитория; драйвер и сеть не используются.
3. Live-шаги с драйвером выполняются только после явного approval владельца по
   [maintenance-window.md](../docs/testing/maintenance-window.md) и
   [live-runbook.md](../docs/testing/live-runbook.md): pre-check сети, пауза
   zapret, контроль сети, старт службы, `status`/`doctor`, синтетический
   loopback-тест, stop/kill, повторный контроль сети, восстановление zapret,
   post-check.
4. При любом срабатывании порога остановки выполняется rollback немедленно, без
   дополнительных вопросов.

Пока окно не согласовано и установщика нет, все driver-level шаги остаются
**NOT RUN / BLOCKED**, а не «пройдены».
