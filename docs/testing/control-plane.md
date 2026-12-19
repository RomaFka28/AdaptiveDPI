# Control plane: команды, проверки и откат

**Обновление 2026-12-05.** main = 1f5162a (PR #6). Окно live-20261201200724 (3c74a12) и живой прогон 2026-12-05 выполнены: пакет из 1f5162a переустановлен, служба `running/attached/applied=True`, браузер открывает YouTube, x.com и discord.com. «Не выполнялись» ниже относится к состоянию до окон. Открыты soak, аварийный stop/kill, cross-user ACL, формальный control-site A/B, release key и публикация.

Дата фиксации: 2026-12-05. Статус: portable-пакет — **unsigned development
build**; install/start/stop/uninstall и config apply реализованы и покрыты
тестами; реальные SCM-действия и загрузка WinDivert выполнены в окнах
live-20261201200724 (3c74a12) и 2026-12-05 (1f5162a). Формальный control-site
A/B, soak и stop/kill — **NOT RUN / BLOCKED**.

Документ описывает, какие команды управления сейчас существуют и что они
реально делают. Production data path входит в службу: при наличии
WinDivert.dll/WinDivert64.sys рядом с `adpi-service.exe` status показывает
`pipeline=attached`, иначе старт службы завершается ошибкой. Driver-level
прогоны выполнены в окнах live-20261201200724 и 2026-12-05.

## 1. Границы control plane

- `adpi-cli.exe` разговаривает со службой через локальный named pipe
  `\\.\pipe\AdaptiveDPI.<owner SID>`; TCP-листенера нет.
- Owner SID берётся из `ADPI_OWNER_SID`, затем из доверенного
  `%ProgramData%\AdaptiveDPI\owner.sid`; SID текущего процесса используется
  только как fallback, когда не задан ни переменной, ни файлом.
  Present-but-untrusted файл не откатывается на токен процесса. Ошибка
  конфигурации даёт код `owner_sid`, exit 1, до открытия транспорта; отсутствие
  или остановка службы при корректном SID даёт `transport_closed`.
- `install`, `start`, `stop`, `uninstall` — локальные SCM-команды из каталога
  portable-пакета, без IPC. Источник `install` — файлы рядом с `adpi-cli.exe`;
  `uninstall` работает по `install.json`. Назначение — `%ProgramFiles%\AdaptiveDPI`
  (бинарь) и `%ProgramData%\AdaptiveDPI` (данные). Регистрируется
  demand-start-служба AdaptiveDPI под LocalSystem; существующие чужие каталоги
  не перехватываются.
- Установленная служба открывает FileConfigStore в `%ProgramData%\AdaptiveDPI` до
  привязки named pipe; `domains add/remove` после этого отклоняются с
  `config_store_authoritative`, правила меняются через `config apply`.
- `config apply`, `domains add/remove`, `pause`, `resume`, `shutdown` и все
  локальные SCM-команды требуют администратора. Владение каналом прав не даёт:
  не-администратор получает `access_denied`.
- `status`, `doctor`, `domains list`, `log-tail`, `probe` — read-only.
- Результат идёт в stdout, ошибки и предупреждения — в stderr. В `--json`
  один документ на запуск, ошибка сохраняет `code`:
  `{"status":"error","code":"...","message":"..."}`.
- Коды выхода: `0` — ok, `1` — runtime, `2` — usage.

## 2. Точные команды и ожидаемый результат

Команды даны для распакованного каталога `AdaptiveDPI` portable-пакета.
`install` читает соседние с CLI файлы; `start`/`stop` работают только через
SCM; `uninstall` читает `install.json` и записанные пути, соседние
`adpi-service.exe`/TOML ему не нужны. Все команды пишут только свои пути.

| Действие | Команда | Результат в текущей сборке |
|---|---|---|
| help | `.\adpi-cli.exe --help` | exit 0, печатает реализованные и отложенные команды |
| install | `.\adpi-cli.exe install` | требует администратора; копирует свои файлы в `%ProgramFiles%\AdaptiveDPI` и `%ProgramData%\AdaptiveDPI`, регистрирует demand-start службу (LocalSystem), пишет `owner.sid`, Event Log source и `install.json`; exit 0, `state: stopped`. С `ADPI_WINDIVERT_PACKAGE` (абсолютный ZIP) дополнительно проверяет пакет через Task 8 verifier, ставит WinDivert в install root и выполняет loader self-test. Ошибки exit 1: `admin_required`, `already_installed`, `invalid_config`, `io`, `scm` |
| start | `.\adpi-cli.exe start` | локальный SCM, требует администратора; ждёт `running`, exit 0, `service state: running`. Без установки — `not_installed`; из `paused` — `invalid_state` с подсказкой `adpi resume`; при таймауте — `start_timeout` |
| status | `.\adpi-cli.exe status` | нужен работающий сервис и доверенный owner SID; без него `transport_closed` (`IPC transport is closed`), exit 1. При успешном старте data path ответ содержит `pipeline=attached`, `windivert=loaded`, `driver_composition=true`; `applied=true` только при совпадении `config.version` и `pipeline_version`, пустом списке skipped rules и отсутствии maintenance/paused. Без data path остаются `pipeline=not_attached`, `windivert=not_loaded` |
| doctor (локально) | `.\adpi-cli.exe doctor --local` | read-only пробы без сервиса; exit 0 только при `healthy`. Не подтверждает fail-open и загруженный драйвер |
| doctor (сервис) | `.\adpi-cli.exe doctor` | получает `DoctorReport` по IPC; exit 0 только при `healthy`, при любом другом вердикте 1 |
| config validate | `.\adpi-cli.exe config validate .` | локальная схема и семантика трёх TOML; exit 0, предупреждения миграции в stderr |
| config apply | `.\adpi-cli.exe config apply .` | CLI локально проверяет TOML; служба применяет кандидат через FileConfigStore, атомарно публикует новый policy snapshot и возвращает `scope=control_plane`, `pipeline_attached`, `old_version`, `new_version`, `warnings`; `applied=true` только после установки snapshot packet thread. Требует администратора. Для остановленной службы доступно локальное применение из установленного каталога данных. Неверный кандидат сохраняет активный снимок и даёт `invalid_config`; `policy_apply_failed` после записи store означает, что store уже новая, а pipeline сохранил прежнюю policy. Если кандидат меняет сам capture-фильтр — переключатели полного QUIC или voice-capture (вкл/выкл) либо `[queue].capacity`, — в `warnings` добавляется `capture.restart_required`: адаптер пересобирается только при перезапуске службы. Правки только параметров фейков (ttl/repeats у QUIC/voice) подпись фильтра не меняют и предупреждения не дают. Если меняется секция `[dns_pin]` (enabled, hosts, refresh_seconds, auto, verify, static_hosts) или — при `auto = true` — раскрытие auto (изменение набора exact-доменов), добавляется `dns_pin.restart_required`: поток пина читает стартовый снимок и без перезапуска продолжал бы сверять и перезаписывать прежнее отображение |
| stop (SCM) | `.\adpi-cli.exe stop` | локальный SCM, требует администратора; ждёт `stopped`, exit 0, `service state: stopped`. `sc.exe stop AdaptiveDPI` — альтернатива; `shutdown` остаётся терминальной IPC-командой администратора |
| uninstall | `.\adpi-cli.exe uninstall` | требует администратора; останавливает службу, удаляет её, Event Log source с маркером установки, записанные файлы AdaptiveDPI и WinDivert-файлы из `windivert.json`: DLL/SYS/LICENSE сверяются с pinned anchor, авторские NOTICE/SOURCE-OFFER — с hash/size записи; чужие/изменённые файлы сохраняются в `preserved_files`. Без `install.json` — `install_record`. Запуск из `adpi-cli.exe` внутри install root (после update там лежит payload) — `uninstall_from_install_root` до любых изменений: скопировать CLI вне root и запустить копию. Zapret/routes/DNS не трогаются |
| переход на v1.1.1 | с v1.0.6 через `AdaptiveDPI-Setup.exe`, с v1.1.0 через updater | при переустановке существующие TOML сохраняются; при обновлении через updater новый профиль `tls_fake_autottl` проходит валидацию и сохраняется пользовательский первый кандидат для совпадающих allow-правил |
| update | `.\adpi-cli.exe update --check` | требует `ADPI_INSTALL_ROOT`; проверяет подписанный `release.json` (ECDSA P-256) и печатает доступную версию; без install root — exit 2, `usage` |

Схема `DoctorReport` одинакова для `doctor --local` и IPC-пути: `service`,
`driver`, `config`, `conflicts`, `fail_open`; CLI добавляет `verdict`. Поля
`pipeline` и `windivert` принадлежат ответу `status`, а не doctor.
Если поток `[dns_pin]` уже сделал проход, `status` содержит объект `dns_pin`:
`enabled`, `mode` (`periodic`/`one_shot`/`disabled`), `hosts`,
`refresh_seconds`, `auto` (раскрытие allowlist), `verify` (сертификатная проверка запиненного имени), `static_hosts` (явные отображения) и
вложенный `last` — `checked`/`pinned`/`failed` (числа имён),
`changed` (bool: изменился ли файл — запись блока или его снятие) и `at_unix`
(секунды Unix, время окончания прохода). Текстовый `status` печатает те же
данные строками `dns_pin:` и `dns_pin_last:`, а при непустой карте ещё и
`dns_pin_static:` (пары имя=адрес). Отменённый остановкой проход в
`last` не попадает. `pinned` считается по именам. Неудачный DoH-ответ оставляет блок
нетронутым и даёт `pinned = 0`, а статические отображения в этот проход не
пишутся; провал сертификатной проверки снимает только своё имя, поэтому при
частичном провале возможны `pinned > 0` и `failed > 0` одновременно.
Поля описывают стартовый снимок секции: после `config apply` со сменой
`[dns_pin]` они обновятся только после перезапуска. Выключенная секция может
показывать `refresh_seconds > 0` — интервал в ней не действует.

На машине без установленной службы `doctor --local` ожидаемо возвращает exit 1 и вердикт `failed` (нет драйвера и службы, есть конфликты). Даже при прочих зелёных проверках `fail_open=AdapterNotRunning`/`Unknown` даёт warning, поэтому вердикт `degraded` и exit 1 — нормальный результат такой машины, а не сбой CLI.

`config apply` сначала проверяет TOML локально. Некорректный конфиг даёт exit 2 и `invalid_config` до IPC. Служба может вернуть `invalid_config` или `config_unreadable`, если файлы изменились после локальной проверки.

Если именованный канал отсутствует и SCM подтверждает состояние `Stopped`, администратор может применить источники из установленного каталога `%ProgramData%\AdaptiveDPI`. CLI проверяет кандидата, записывает `active.toml` под блокировкой каталога и возвращает `scope=offline`, `pipeline_attached=false` и `applied=false`. Служба загрузит снимок при следующем запуске. Для внешних каталогов при отсутствии канала сохраняется `transport_closed`. Отказы подключённой службы возвращаются вызывающему клиенту.

Дополнительно: `probe` возвращает `probe_unavailable`; `update` и `update --check`
требуют `ADPI_INSTALL_ROOT` и работают с подписанным GitHub-релизом. На установленной службе
`domains add/remove` отклоняются кодом `config_store_authoritative`: правила
задаются TOML и применяются через `config apply`. Ответ `storage=memory_only`
относится только к автономному приложению без FileConfigStore.

## 3. Что проверяется без драйвера

- `doctor --local`: exit code и вердикт по локальным пробам.
- `config validate .`: три TOML из пакета проходят проверку; предупреждения
  не теряются и в `--json` попадают в поле `warnings`.
- `--help`: список команд совпадает с кодом CLI; install/start/stop/uninstall
  перечислены как реализованные, включая update и update --check (Windows).
- `cargo test -p adpi-cli --test service_commands` и
  `cargo test -p adpi-win --test installer_windows` проверяют SCM-команды без
  реальной службы (workspace suite зелёный).
- Проверка `checksums.txt` по `Get-FileHash`: все файлы пакета совпадают с
  записанными SHA-256.
- `scripts/tests/package-portable.test.ps1` с фикстурами: состав пакета,
  SHA-256, ZIP, отсутствие DLL/SYS/WinDivert и fail-closed поведение.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/package-portable.test.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package-portable.ps1 -Configuration Release
```

Локальные IPC/ACL-тесты и mock/replay описаны в
[live-runbook.md](live-runbook.md). Они не заменяют SCM и реальный драйвер.

## 4. Ограничение: live driver window

Production-композиция WinDivert loader → pipeline → служба собрана и
запускается службой из `adpi-service.exe`; для старта рядом должны лежать
`WinDivert.dll` и `WinDivert64.sys`. При успешном старте `status` показывает
`pipeline=attached`, `windivert=loaded`, `driver_composition=true`; без
прикреплённого data path — `not_attached`/`not_loaded`. Схема `DoctorReport`
другая: `service`, `driver`, `config`, `conflicts`, `fail_open` плюс добавленный
CLI `verdict`; полей `pipeline` и `windivert` в ней нет. Состояние драйвера
отражает проверка `driver`, а непроверенный fail-open — `fail_open`.
`config apply` заменяет активный policy snapshot; `applied` становится true только
после того, как packet thread установил его. Привязанные потоки доигрывают
старую стратегию, новые потоки используют новые кандидаты. `probe` возвращает
явный `unavailable`, пока не подключён live per-domain probe. Driver-level
прогоны выполнены в окнах live-20261201200724 и 2026-12-05; soak, аварийный
stop/kill и формальный control-site A/B остаются NOT RUN / BLOCKED.

## 5. Безопасный live-test порядок

1. **Pre-check, только чтение.** `whoami /groups`, `sc.exe query AdaptiveDPI`,
   `sc.exe query WinDivert`, состояние zapret, `ping` и HTTPS-контроль.
   Записать UTC и точные версии/состояния.
2. **Локальные проверки.** `doctor --local`, `config validate .`, проверка
   `checksums.txt`, mock/replay-тесты. Ни драйвера, ни сети, ни SCM.
3. **Approval.** Без подписанного владельцем окна из
   [maintenance-window.md](maintenance-window.md) шаги 4–8 не выполняются;
   окна live-20261201200724 (3c74a12) и 2026-12-05 (1f5162a) прошли эти шаги;
   на текущем main повторно не прогонялись только soak, stop/kill и
   formal control-site A/B.
4. **В окне:** зафиксировать T0, выполнить подтверждённую владельцем команду
   паузы zapret, повторить сетевой контроль, затем (только по отдельному
   разрешению владельца) `adpi-cli.exe install` из каталога пакета,
   `adpi-cli.exe start` или `sc.exe start AdaptiveDPI` и сразу
   `adpi-cli.exe status`, `adpi-cli.exe doctor`.
5. **Синтетический тест:** отдельный тестовый процесс с test-only фильтром на
   loopback и одном порту, без production-фильтра; проверить, что пакеты
   доходят и не теряются, затем закрыть handle.
6. **Stop/kill:** остановить тестовый процесс по PID, повторить сетевой
   контроль, убедиться, что лишнего handle не осталось.
7. **Восстановление:** `adpi-cli.exe stop` (или `sc.exe stop AdaptiveDPI`),
   при необходимости `adpi-cli.exe uninstall`, вернуть zapret подтверждённой
   командой, повторить сетевой контроль, post-check и записать T1. Любая потеря
   сети — немедленный rollback по разделу 6.

Browser A/B из [live-runbook.md](live-runbook.md) выполняется после шага 7 и
только в согласованном окне. Успешная загрузка сайта не доказывает
packet-level корректность.

## 6. Rollback

- **Portable-пакет до install:** удалить каталог `AdaptiveDPI` и ZIP.
  Системного состояния пакет не создаёт.
- **После install:** `adpi-cli.exe uninstall` удалит только записанную установку,
  её Event Log source и только те записанные WinDivert-файлы, чьи SHA-256/size
  совпадают: DLL/SYS/LICENSE — с trust anchor, авторские NOTICE/SOURCE-OFFER —
  с hash/size записи. Чужие или подменённые WinDivert-файлы, zapret, маршруты и
  DNS сохраняются. Если какие-то записанные файлы сохранены, `install.json` и
  `windivert.json` остаются для повторной попытки.
- **Обновление (updater пока заблокирован):**
  `scripts/rollback-restore.ps1 -DryRun`, затем восстановление по
  [docs/rollback.md](../rollback.md) с явными `-BackupVersion` и
  `-PreviousVersion` — процедура для будущего проверенного updater, а не
  результат этой сборки.
- **Авария в живом окне:** остановить службу и тестовый процесс, восстановить
  zapret, проверить `ping`/HTTPS и состояние WinDivert, убедиться, что
  production-фильтр не менялся. Запрещено удалять драйвер без отдельного
  разрешения, перезагружать машину, менять DNS/маршруты/файрволл.

Порядок и пороги остановки зафиксированы в
[maintenance-window.md](maintenance-window.md), разделы 5–7.

## 7. Ссылки

- [installer/README.portable.md](../../installer/README.portable.md)
- [installer/README.md](../../installer/README.md)
- [docs/rollback.md](../rollback.md)
- [docs/testing/live-runbook.md](live-runbook.md)
- [docs/testing/maintenance-window.md](maintenance-window.md)
