# Control plane: команды, проверки и откат

Дата фиксации: 2026-11-29. Статус: portable-пакет — **unsigned development
build**; реальная SCM-служба, WinDivert и live-прогон — **NOT RUN / BLOCKED**.

Документ описывает, какие команды управления сейчас существуют и что они
реально делают. Он не обещает сетевого эффекта: packet pipeline в сборку не
входит.

## 1. Границы control plane

- `adpi-cli.exe` разговаривает со службой через локальный named pipe
  `\\.\pipe\AdaptiveDPI.<owner SID>`; TCP-листенера нет.
- Owner SID берётся из `ADPI_OWNER_SID`, затем из доверенного
  `%ProgramData%\AdaptiveDPI\owner.sid`; present-but-untrusted файл не
  откатывается на токен процесса. Ошибка даёт код `owner_sid`, exit 1.
- Мутирующие команды (`config apply`, `domains add/remove`, `pause`,
  `resume`, `shutdown`) требуют администратора. Владение каналом прав не даёт:
  не-администратор получает `access_denied`.
- `status`, `doctor`, `domains list`, `log-tail`, `probe` — read-only.
- Результат идёт в stdout, ошибки и предупреждения — в stderr. В `--json`
  один документ на запуск, ошибка сохраняет `code`:
  `{"status":"error","code":"...","message":"..."}`.
- Коды выхода: `0` — ok, `1` — runtime, `2` — usage.

## 2. Точные команды и ожидаемый результат

Команды даны для распакованного каталога `AdaptiveDPI` portable-пакета.

| Действие | Команда | Результат в текущей сборке |
|---|---|---|
| help | `.\adpi-cli.exe --help` | exit 0, печатает доступные и отложенные команды |
| install | `.\adpi-cli.exe install` | exit 1, `install_unavailable`, текст плана: `AdaptiveDPI`, demand start, WinDivert unchanged. Служба не создаётся |
| start | `sc.exe start AdaptiveDPI` | только после настоящего установщика. Сейчас службы нет; `adpi-service.exe` при прямом запуске печатает требование SCM и возвращает 1 |
| status | `.\adpi-cli.exe status` | нужен работающий сервис; без него IPC-ошибка, exit 1. В ответе честно указаны `applied=false`, `pipeline=not_attached`, `windivert=not_loaded` |
| doctor (локально) | `.\adpi-cli.exe doctor --local` | read-only пробы без сервиса; exit 0 только при `healthy`. Не подтверждает fail-open и загруженный драйвер |
| doctor (сервис) | `.\adpi-cli.exe doctor` | получает `DoctorReport` по IPC; exit 0 только при `healthy`, при любом другом вердикте 1 |
| config validate | `.\adpi-cli.exe config validate .` | локальная схема и семантика трёх TOML; exit 0, предупреждения миграции в stderr |
| config apply | `.\adpi-cli.exe config apply .` | exit 1; при работающем сервисе `config_apply_unavailable`: перезагрузка конфигурации не подключена к pipeline. Без сервиса — `IPC transport is closed`. Требует IPC и администратора |
| stop (IPC) | `.\adpi-cli.exe shutdown` | мутирующая команда администратора; без работающего сервиса недоступна. Отдельной команды `stop` в CLI нет |
| stop (SCM) | `sc.exe stop AdaptiveDPI` | только если служба установлена; после остановки дождаться `STOPPED` |
| uninstall | `.\adpi-cli.exe uninstall` | exit 1, `uninstall_unavailable`, план: только AdaptiveDPI; WinDivert/zapret/routes/DNS не трогаются |

Схема `DoctorReport` одинакова для `doctor --local` и IPC-пути: `service`,
`driver`, `config`, `conflicts`, `fail_open`; CLI добавляет `verdict`. Поля
`pipeline` и `windivert` принадлежат ответу `status`, а не doctor.

На машине без установленной службы `doctor --local` ожидаемо возвращает exit 1 и вердикт `failed` (нет драйвера и службы, есть конфликты), а `config apply` завершается ошибкой IPC до проверки конфигурации. Это не результат работы пакета, а состояние системы.

Дополнительно: `.\adpi-cli.exe update --check` и `update` возвращают
`update_unavailable`: release transport и verifier не подключены. `probe`
возвращает `probe_unavailable`. `domains add/remove` меняют только in-memory
набор правил (`applied=false`, `storage=memory_only`).

## 3. Что проверяется без драйвера

- `doctor --local`: exit code и вердикт по локальным пробам.
- `config validate .`: три TOML из пакета проходят проверку; предупреждения
  не теряются и в `--json` попадают в поле `warnings`.
- `--help`: список команд совпадает с кодом CLI, включая явные `unavailable`.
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

## 4. Ограничение: packet pipeline отсутствует

Production-композиция WinDivert loader → pipeline → служба не собрана. В ответе
`status` это видно как `pipeline=not_attached`, `windivert=not_loaded` и
`applied=false`. Схема `DoctorReport` другая: `service`, `driver`, `config`,
`conflicts`, `fail_open` плюс добавленный CLI `verdict`; полей `pipeline` и
`windivert` в ней нет. Состояние драйвера отражает проверка `driver`, а
непроверенный fail-open — `fail_open`. `config apply` и `probe` возвращают
явный `unavailable`, а не «успех». Поэтому portable-пакет пригоден только для проверки control plane
и распространения конфигурации для чтения; он не меняет трафик.

## 5. Безопасный live-test порядок

1. **Pre-check, только чтение.** `whoami /groups`, `sc.exe query AdaptiveDPI`,
   `sc.exe query WinDivert`, состояние zapret, `ping` и HTTPS-контроль.
   Записать UTC и точные версии/состояния.
2. **Локальные проверки.** `doctor --local`, `config validate .`, проверка
   `checksums.txt`, mock/replay-тесты. Ни драйвера, ни сети, ни SCM.
3. **Approval.** Без подписанного владельцем окна из
   [maintenance-window.md](maintenance-window.md) шаги 4–8 не выполняются;
   их статус `NOT RUN`.
4. **В окне:** зафиксировать T0, выполнить подтверждённую владельцем команду
   паузы zapret, повторить сетевой контроль, затем `sc.exe start AdaptiveDPI`
   (только если служба реально установлена) и сразу `adpi-cli.exe status`,
   `adpi-cli.exe doctor`.
5. **Синтетический тест:** отдельный тестовый процесс с test-only фильтром на
   loopback и одном порту, без production-фильтра; проверить, что пакеты
   доходят и не теряются, затем закрыть handle.
6. **Stop/kill:** остановить тестовый процесс по PID, повторить сетевой
   контроль, убедиться, что лишнего handle не осталось.
7. **Восстановление:** `sc.exe stop AdaptiveDPI`, вернуть zapret
   подтверждённой командой, повторить сетевой контроль, post-check и записать
   T1. Любая потеря сети — немедленный rollback по разделу 6.

Browser A/B из [live-runbook.md](live-runbook.md) выполняется после шага 7 и
только в согласованном окне. Успешная загрузка сайта не доказывает
packet-level корректность.

## 6. Rollback

- **Portable-пакет:** удалить каталог `AdaptiveDPI` и ZIP. Ни служба, ни
  драйвер, ни маршруты, ни DNS пакетом не изменялись.
- **Установленное обновление (когда установщик появится):** сначала
  `scripts/rollback-restore.ps1 -DryRun`, затем восстановление по
  [docs/rollback.md](../rollback.md) с явными `-BackupVersion` и
  `-PreviousVersion`.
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
