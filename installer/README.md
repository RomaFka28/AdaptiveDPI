# Installer policy

Статус: **PARTIAL**. `adpi-cli.exe` содержит настоящие локальные SCM-команды
`install`, `start`, `stop` и `uninstall`: они копируют только собственные
файлы, создают demand-start-службу AdaptiveDPI от LocalSystem и удаляют только
записанную установку. WinDivert устанавливается опционально из локального ZIP
при явно заданном `ADPI_WINDIVERT_PACKAGE`: Task 8 verifier, protected staging,
loader self-test и запись `windivert.json` реализованы. Для пользователя релизный путь — `AdaptiveDPI-Setup.exe`: встроенный payload
содержит официальный WinDivert ZIP, сверенный при сборке с
`installer/windivert-trust.json`, а установку выполняет тот же embedded
`adpi-cli install`. Подписи релиза и публикации по-прежнему нет; реальная
admin-установка выполнялась в живых окнах, включая 2026-12-05.
`scripts/package-portable.ps1` по-прежнему собирает unsigned development ZIP и
сам службу не устанавливает. Реальные install/start/stop/uninstall на этой машине выполнены многократно,
включая 2026-12-05 (пакет из 1f5162a). Открытыми остаются подпись релиза и публикация.

## Область

Установщик устанавливает **только AdaptiveDPI**.

- Служба: AdaptiveDPI, demand start, без autostart.
- Собственные файлы: adpi-cli.exe, adpi-service.exe, service.toml, domains.toml,
  strategies.toml. Плоский install root, без config/ внутри.
- Источник `install` — каталог рядом с `adpi-cli.exe`; там обязаны лежать
  `adpi-service.exe` и три TOML. `start` и `stop` работают только через SCM и
  соседние файлы не читают; `uninstall` работает по `install.json` и записанным
  путям, поэтому siblings ему не нужны.
- Удаление AdaptiveDPI удаляет только записанные в windivert.json файлы
  WinDivert.dll, WinDivert64.sys и LICENSE после сверки с pinned anchor, а
  авторские NOTICE и SOURCE-OFFER — после сверки с их hash/size в самой записи
  windivert.json (текущий embedded-текст для старой записи не используется).
  Чужие или изменённые файлы сохраняются и попадают в preserved_files. WinDivert-компоненты, не записанные этой установкой,
  zapret/winws, чужие службы, маршруты и DNS не трогаются. Event Log source
  AdaptiveDPI снимается только свой.
- Ручной `sc.exe create` вне процедуры не разрешён: установка выполняется только
  `adpi-cli.exe install` после подтверждения владельца.

## Control-plane installer

Реализовано и покрыто детерминированными тестами (`adpi-win` installer tests,
`adpi-cli` `service_commands`):

- `install` копирует только перечисленные файлы в `%ProgramFiles%\AdaptiveDPI`
  и `%ProgramData%\AdaptiveDPI`, регистрирует demand-start-службу AdaptiveDPI
  (LocalSystem), пишет `owner.sid` интерактивного пользователя и `install.json`,
  регистрирует Event Log source и оставляет службу остановленной. Существующие
  чужие каталоги не перехватываются.
- `start`/`stop` — локальный SCM с ожиданием `running`/`stopped`; IPC не
  используется.
- `uninstall` сверяет `install.json` с ожидаемыми путями и удаляет только
  службу, свой Event Log source и записанные файлы. Без `install.json` команда
  завершается кодом `install_record` и ничего не удаляет.
- Все четыре команды требуют администратора. Реальная установка, ACL на
  установленной службе и self-test/rollback выполнялись в живых окнах
  (2026-12-01 и 2026-12-05); cross-user ACL на установленной службе не
  проверялся — это отдельный runtime gate.

## Portable development package

`scripts/package-portable.ps1` создаёт локальный каталог `dist/portable` с
папкой `AdaptiveDPI` и ZIP. Сам скрипт **не является установщиком**: он не
вызывает SCM, не загружает WinDivert и не меняет сеть; установка выполняется
отдельно бинарём `adpi-cli.exe` из пакета. Пакет не подписан и не должен
публиковаться. Состав, команды управления, ограничение packet pipeline и
порядок отката описаны в [README.portable.md](README.portable.md) и
[docs/testing/control-plane.md](../docs/testing/control-plane.md).

## WinDivert

- Драйвер не коммитится, не переподписывается проектом и не обновляется
  auto-updater.
- Установка WinDivert — **opt-in**: без `ADPI_WINDIVERT_PACKAGE` control-plane
  install работает как раньше и WinDivert не трогает. При заданном пути
  принимается только локальный ZIP; каталог — diagnostic-only и отклоняется.
- `ADPI_WINDIVERT_VERIFIER` задаёт абсолютный путь к Task 8 verifier-скрипту в
  защищённом install root CLI. PowerShell берётся только из System32.
- CLI и verifier должны лежать в отдельном admin-created protected directory,
  например `%ProgramFiles%\AdaptiveDPI-cli`. Он не должен совпадать с install
  root `%ProgramFiles%\AdaptiveDPI` и не должен лежать внутри него: install
  root обязан отсутствовать до install, иначе установщик откажется его
  перехватывать. Распакованный ZIP в профиле пользователя не подходит:
  `current_exe().parent()` — это каталог CLI, а не создаваемый install root.
  Write/delete ACE в CLI-каталоге разрешены только
  SYSTEM/Administrators/TrustedInstaller; owner должен быть O:BA или O:SY,
  interactive user owner отклоняется.
- Verifier проверяет archive SHA-256/size до extraction, DLL/SYS/LICENSE/NOTICE/
  SOURCE-OFFER, Authenticode SYS и publisher thumbprint. Extraction идёт в
  protected staging; установленные destination-хеши проверяются до loader
  self-test. Запись `windivert.json` хранит имена, размеры и SHA-256.
- Uninstall сверяет DLL/SYS/LICENSE с pinned anchor, а авторские NOTICE/
  SOURCE-OFFER — с hash/size установленной записи; чужие/изменённые файлы
  сохраняются с отчётом `preserved_files`.
- Через `AdaptiveDPI-Setup.exe` ZIP поставляется внутри установщика; ручной путь
  `adpi-cli install` по-прежнему принимает только локальный ZIP через
  `ADPI_WINDIVERT_PACKAGE`.

## Crash and manual recovery

- Автоматически восстанавливаются только известные staging-каталоги и
  **пустой** data root, принадлежащий установщику (restricted DACL + trusted
  owner). Непустые install/data root без `install.json` не удаляются
  автоматически: они сохраняются и блокируют install/uninstall до ручного
  разбора. Не удаляйте их вслепую.
- Ручной порядок при непустых финальных каталогах без `install.json`:
  остановить службу, сохранить `install.json`/`windivert.json` (если есть),
  сверить записанные файлы с `windivert.json`, удалить только совпавшие по
  SHA-256/size, затем вручную удалить записи и пустые каталоги. Чужие и
  изменённые файлы сохраняются.
- Если `windivert.json` ссылается на anchor, которого нет в текущей сборке,
  uninstall отказывается что-либо удалять и сохраняет запись. Используйте
  сборку, которая создала запись, либо выполните ручную сверку/удаление по
  списку файлов и хешей из `windivert.json`; `windivert.json` удаляйте
  последним.

## Blocked gates

1. Публикация `AdaptiveDPI-Setup.exe` не выполнена (сборка не подписана);
   ручной путь по-прежнему принимает WinDivert только локальным ZIP.
2. Реальная admin-установка/удаление и DACL install root выполнялись в живых
   окнах (2026-12-01, 2026-12-05); cross-user ACL на установленной службе — нет.
3. Loopback self-test Task 6/9 не реализован; loader self-test реализован.
4. Release-доставка verifier-скрипта и authored notice/source-offer в protected
   install root не подтверждена.
5. Нет подписи релиза и публикации.

См. [release checklist](../docs/release-checklist.md) и
[security review](../docs/security-review.md).
