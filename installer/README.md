# Installer policy

Статус: **PARTIAL — control-plane installer реализован, WinDivert-часть
BLOCKED**. `adpi-cli.exe` содержит настоящие локальные SCM-команды `install`,
`start`, `stop` и `uninstall`: они копируют только собственные файлы, создают
demand-start-службу AdaptiveDPI от LocalSystem и удаляют только записанную
установку. Установщика WinDivert, подписи и публикации релиза нет.
`scripts/package-portable.ps1` по-прежнему собирает unsigned development ZIP и
сам службу не устанавливает. Реальные install/start/stop/uninstall на этой
машине **NOT RUN**: они требуют отдельного подтверждения владельца.

## Область

Установщик устанавливает **только AdaptiveDPI**.

- Служба: AdaptiveDPI, demand start, без autostart.
- Собственные файлы: adpi-cli.exe, adpi-service.exe, service.toml, domains.toml,
  strategies.toml. Плоский install root, без config/ внутри.
- Источник `install` — каталог рядом с `adpi-cli.exe`; там обязаны лежать
  `adpi-service.exe` и три TOML. `start` и `stop` работают только через SCM и
  соседние файлы не читают; `uninstall` работает по `install.json` и записанным
  путям, поэтому siblings ему не нужны.
- Удаление AdaptiveDPI не удаляет WinDivert, zapret/winws, чужие службы, не меняет
  маршруты и DNS. Event Log source AdaptiveDPI снимается только свой.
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
  установленной службе и self-test/rollback на живой системе не выполнялись;
  это runtime gate, а не доказанный результат.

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
- Control-plane installer WinDivert не устанавливает и не загружает.
- Будущая WinDivert-часть установщика скачивает официальный пакет только с
  официального сайта WinDivert и проверяет Authenticode publisher.
- Trust anchor обязан быть pinned: thumbprint publisher-сертификата и SHA-256
  официального пакета. Без этих значений установка BLOCKED.
- Для WinDivert обязательны LGPL notice и source offer в составе поставки.
  Сейчас они отсутствуют — gate BLOCKED.

## Blocked gates

1. Нет WinDivert-части установщика: драйвер не скачивается, не проверяется и не
   устанавливается.
2. Нет pinned publisher thumbprint и SHA-256 пакета WinDivert.
3. Нет LGPL notice/source offer.
4. Реальная установка и проверка DACL install root/прав службы на Windows не
   выполнялись.
5. Нет self-test/rollback на реальной установке.

См. [release checklist](../docs/release-checklist.md) и
[security review](../docs/security-review.md).
