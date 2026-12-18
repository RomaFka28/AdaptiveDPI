# Rollback инструкция

Ниже — пути установленного updater-контракта. Update dispatch подключён
(2026-12-06): `adpi update` проверяет подпись закреплённым ключом и меняет файлы
через SCM; публикация релизов остаётся ручной. Инструкция нужна и для
автоматического обновления, и для ручного отката установки. Команды выполняются в PowerShell от
администратора на машине с установленным AdaptiveDPI.

## Пути состояния

- Install root: каталог из переменной ADPI_INSTALL_ROOT (обязателен для
  adpi-cli update; без него update не угадывает установку).
- INSTALL_STATE_FILE: <install root>/install.json, JSON { "version": "X.Y.Z",
  "channel": "stable" }.
- UPDATE_BACKUP_DIR: <install root>/.update-backup/<target-version>/. Там лежат
  копии только тех собственных файлов, которые существовали до замены.
  Обратного списка «что установка создала заново» на диске нет.
- Staging: <install root>/.update-staging/ (ADPI_STAGING_DIR, если задан,
  должен указывать ровно на этот каталог; произвольное имя внутри root CLI
  отвергает, потому что uninstall знает только `.update-staging`), содержит
  staged.json — недоверенные resume-метаданные.
- Lock: <install root>/.update.lock — один updater на install root.

Собственные файлы, которые может заменить updater: adpi-cli.exe, adpi-service.exe,
service.toml, domains.toml, strategies.toml (плоско, без config/) и
verify-windivert-package.ps1. Если uninstall запущен из `adpi-cli.exe` внутри
install root, он отказывает до любых изменений: Windows не удаляет запущенный
образ, и половинчатое удаление было бы невосстановимым. Запускать нужно копию
CLI вне install root (как это делает пакетный установщик).

## До публикации

- Не публиковать, если release checklist не пройден.
- Подписать assets только после approval владельца.
- До обновления записать текущую версию: она понадобится для install.json.

    $InstallRoot = $env:ADPI_INSTALL_ROOT
    (Get-Content -LiteralPath (Join-Path $InstallRoot 'install.json') -Raw | ConvertFrom-Json).version

## Откат установленного обновления

Если требуется возврат с v1.1.1 на v1.0.6, восстановите конфигурацию из копии,
сделанной до обновления. Сборка v1.0.6 не читает поля `auto_ttl_*` профиля
`tls_fake_autottl`.

Когда: update вернул RolledBack/RollbackFailed, self-test новой версии упал или
после запуска потеряна связь.

1. Убедиться, что updater не работает: файла .update.lock нет. Если он есть,
   проверить pid внутри и не удалять lock, пока процесс жив.
2. Остановить службу AdaptiveDPI штатной командой. Не трогать WinDivert, zapret,
   маршруты и DNS.
3. Восстановить файлы и install.json скриптом scripts/rollback-restore.ps1.
   Backup version — это версия неудавшегося обновления (имя каталога в
   .update-backup). Previous version взять из update report (previous_version)
   или из записи, сделанной до обновления.
4. Запустить службу, выполнить status/doctor.
5. Проверить четыре целевых сайта и отсутствие UDP-мутаций. При любой потере
   связи остановиться и восстановить резервную копию.

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/rollback-restore.ps1 `
        -InstallRoot $env:ADPI_INSTALL_ROOT `
        -BackupVersion 0.2.0 `
        -PreviousVersion 0.1.0 `
        -NewFiles strategies.toml

Сначала полезно посмотреть план без изменений: добавить `-DryRun`.

### Что скрипт делает и чего не делает

- Версия backup выбирается явно: `-BackupVersion` — каталог
  `.update-backup/<version>`, который относится к неудавшемуся обновлению.
  install.json для этого не используется: после успешного обновления он содержит
  новую версию, а после автоматического отката — уже старую, поэтому угадывать по
  нему нельзя. Если каталогов несколько, выбор всегда ручной.
- Восстанавливаются только файлы, реально записанные в backup-каталог. Это
  единственная запись о том, что было до обновления.
- Файл не удаляется только потому, что он отсутствует в backup. Отсутствие в backup
  означает и «файл не входил в релиз», и «файл чужой», поэтому такой файл
  остаётся на месте и выводится в отчёте (`Left in place`).
- Удаляются только имена, перечисленные в `-NewFiles` (их берут из update report
  или из заметки оператора). Имена проверяются: только плоские имена из списка
  собственных файлов; пути, `..`, чужие имена и DLL/SYS отклоняются. Если имя
  есть в backup, оно восстанавливается, а не удаляется.
- Пустой backup-каталог допустим только вместе с явным `-NewFiles`: обновление
  могло установить только новые файлы, и тогда записывать в backup нечего. Без
  `-NewFiles` пустой каталог отклоняется, как и отсутствующий `-BackupVersion`.
- Previous version не угадывается: нужен `-PreviousVersion`, либо install.json
  уже должен содержать версию, отличную от backup version. Иначе скрипт
  останавливается, не тронув файлы.
- Скрипт не запускается при наличии .update.lock и не трогает ничего вне
  перечисленных собственных файлов: ни WinDivert, ни чужие службы, ни маршруты,
  ни DNS.

Скрипт проверен fake-root тестом (временный install root, без реальной
установки):

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/rollback-restore.test.ps1

Автоматический rollback backup (`.update-backup`) существует только на время
обновления и удаляется при успешном commit. После успешного обновления install
root не хранит предыдущую версию, поэтому ручной откат возможен только из
LKG-копии, которую оператор сделал до обновления (installer или обычное
копирование exe/config). При провале install/self-test откат выполняется
автоматически, пока backup ещё не удалён; orphan-версии backup ограничены и
никогда не вытесняют backup активного обновления.

## Откат GitHub Release

1. В GitHub нет состояния withdrawn. Используйте draft, pre-release или удаление
   релиза; отдельно проверьте, не остался ли он «latest».
2. Не удалять чужие WinDivert/zapret компоненты.
3. Опубликовать исправленную версию только после повторного прохождения gates.

WinDivert обновляется только установщиком вручную и не откатывается auto-updater.
Installer реализован: удаляются только записанные в `windivert.json` файлы,
совпадающие с trust anchor; чужие или изменённые файлы сохраняются.
