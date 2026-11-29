# Rollback инструкция

Ниже — реальные пути текущего updater (Task 15). Все команды выполняются в
PowerShell от администратора на машине с установленным AdaptiveDPI.

## Пути состояния

- Install root: каталог из переменной ADPI_INSTALL_ROOT (обязателен для
  adpi-cli update; без него update не угадывает установку).
- INSTALL_STATE_FILE: <install root>/install.json, JSON { "version": "X.Y.Z",
  "channel": "stable" }.
- UPDATE_BACKUP_DIR: <install root>/.update-backup/<target-version>/. Там лежат
  копии только тех собственных файлов, которые существовали до замены.
- Staging: <install root>/.update-staging/ (или ADPI_STAGING_DIR внутри root),
  содержит staged.json — недоверенные resume-метаданные.
- Lock: <install root>/.update.lock — один updater на install root.

Собственные файлы, которые может заменить updater: adpi-cli.exe, adpi-service.exe,
service.toml, domains.toml, strategies.toml (плоско, без config/).

## До публикации

- Не публиковать, если release checklist не пройден.
- Подписать assets только после approval владельца.
- До обновления записать текущую версию: она понадобится для install.json.

    $InstallRoot = $env:ADPI_INSTALL_ROOT
    (Get-Content -LiteralPath (Join-Path $InstallRoot 'install.json') -Raw | ConvertFrom-Json).version

## Откат установленного обновления

Когда: update вернул RolledBack/RollbackFailed, self-test новой версии упал или
после запуска потеряна связь.

1. Убедиться, что updater не работает: файла .update.lock нет. Если он есть,
   проверить pid внутри и не удалять lock, пока процесс жив.
2. Остановить службу AdaptiveDPI штатной командой. Не трогать WinDivert, zapret,
   маршруты и DNS.
3. Восстановить файлы и install.json скриптом ниже. Previous version взять из
   update report (previous_version) или из записи, сделанной до обновления.
4. Запустить службу, выполнить status/doctor.
5. Проверить четыре целевых сайта и отсутствие UDP-мутаций. При любой потере
   связи остановиться и восстановить резервную копию.

    $ErrorActionPreference = 'Stop'
    $InstallRoot = $env:ADPI_INSTALL_ROOT
    if (-not $InstallRoot) { throw 'ADPI_INSTALL_ROOT is not set' }

    $statePath = Join-Path $InstallRoot 'install.json'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        throw "install.json not found: $statePath"
    }
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $target = $state.version
    $backup = Join-Path (Join-Path $InstallRoot '.update-backup') $target
    if (-not (Test-Path -LiteralPath $backup -PathType Container)) {
        throw "No rollback backup for $target at $backup"
    }
    if (Test-Path -LiteralPath (Join-Path $InstallRoot '.update.lock')) {
        throw 'Update lock present: confirm no updater is running before rollback'
    }

    $ownNames = @('adpi-cli.exe', 'adpi-service.exe', 'service.toml', 'domains.toml', 'strategies.toml')
    foreach ($name in $ownNames) {
        $saved = Join-Path $backup $name
        $live = Join-Path $InstallRoot $name
        if (Test-Path -LiteralPath $saved -PathType Leaf) {
            Copy-Item -LiteralPath $saved -Destination $live -Force
        }
        elseif (Test-Path -LiteralPath $live -PathType Leaf) {
            Remove-Item -LiteralPath $live -Force
        }
    }

    $previous = Read-Host 'Previous version from the update report (X.Y.Z)'
    if ($previous -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid version: $previous" }
    $json = [ordered]@{ version = $previous; channel = 'stable' } | ConvertTo-Json
    [System.IO.File]::WriteAllText(
        $statePath,
        $json,
        [System.Text.UTF8Encoding]::new($false))

    Write-Output "Restored own files from $backup and set install.json to $previous"

Удаляются только перечисленные собственные файлы. Чужие DLL/SYS, службы, WinDivert
и настройки сети не затрагиваются.

## Откат GitHub Release

1. В GitHub нет состояния withdrawn. Используйте draft, pre-release или удаление
   релиза; отдельно проверьте, не остался ли он «latest».
2. Не удалять чужие WinDivert/zapret компоненты.
3. Опубликовать исправленную версию только после повторного прохождения gates.

WinDivert обновляется только установщиком вручную и не откатывается auto-updater.
До реализации installer этот раздел неприменим к драйверу.
