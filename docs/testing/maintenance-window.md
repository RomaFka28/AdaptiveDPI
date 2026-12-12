# Maintenance window: реальный WinDivert

Документ фиксирует порядок сценария с реальным драйвером.

## Текущий статус (2026-12-05)

Окна выполнены: 2026-12-01 (install/start/attached/stop/uninstall, доказательства
в live-20261201200724) и 2026-12-05 (пакет из 1f5162a пересобран, переустановлен
и проверен: YouTube, x.com, discord.com открываются в браузере). Текущая рабочая
процедура — `live\build-live-pkg.ps1` → `live\preflight-package.ps1` →
`live\adpi-control.bat` (4 дважды → 1 → 2 → 6) либо привилегированный агент
`live\agent\agent.ps1`. Открыты soak, аварийный stop/kill, cross-user ACL и
формальный control-site A/B.

Раздел ниже — исторический снимок 2026-12-01; фразы «NOT RUN» в нём относятся к
состоянию до выполненных окон.

Preflight от 2026-12-01T00:11:29Z (exit 0, пакет
`C:\Program Files\AdaptiveDPI-window`) — исторический факт, а не допуск:
после любого мержа обязателен свежий preflight против merged HEAD,
независимо от прежнего прохождения. Без свежего preflight живое окно
не начинается. Прогон 2026-12-01 был записан в журнал окна; локальные файлы
каталога `live\` доказательством не являются и в журнале не цитируются.

Живой прогон по-прежнему невозможен без реально установленной службы; ниже
перечислены условия, которые окно не обходит:

1. Реальная установка службы на этой машине не выполнялась. `adpi-cli install`
   теперь настоящий установщик: он копирует только свои файлы в
   `%ProgramFiles%\AdaptiveDPI` и `%ProgramData%\AdaptiveDPI` и регистрирует
   demand-start службу AdaptiveDPI. Без `ADPI_WINDIVERT_PACKAGE` WinDivert,
   маршруты и DNS не трогаются; с заданным путём установщик принимает только
   локальный ZIP, проверяет его Task 8 verifier-ом, копирует WinDivert в install
   root и выполняет loader self-test. Live-установка требует отдельного
   подтверждения владельца; ручной `sc.exe create` вне процедуры не разрешён.
   Поэтому
   `sc.exe query AdaptiveDPI` вернёт «служба не установлена», и окно по
   предусловию не начинается.
2. CLI подключён к настоящему pipe-транспорту: `status`, `pause`, `resume`,
   `doctor` и `config apply` идут через локальный named pipe с ACL. Но реальная
   служба не установлена и не запускалась, а cross-user ACL на установленной
   службе не проверялся; без работающей службы те же команды ожидаемо дают
   `transport_closed` (`IPC transport is closed`). Поэтому шаг проверки IPC в
   окне выполнить нельзя.
3. Production data path реализован и служба запускает его до SCM Running из
   install root (`%ProgramFiles%\AdaptiveDPI`). Без `ADPI_WINDIVERT_PACKAGE`
   установщик не копирует `WinDivert.dll`/`WinDivert64.sys`; с заданным
   проверенным локальным ZIP (Task 15) он копирует DLL/SYS/LICENSE/NOTICE/
   SOURCE-OFFER в install root. На этой машине файлов нет, поэтому `start` завершится
   ошибкой старта, а `status` не покажет `pipeline=attached`/`windivert=loaded`.
   Реальный драйверный прогон не выполнялся.
4. Runtime gates не выполнялись вживую: SCM install/start/stop/uninstall и
   регистрация Event Log source реализованы и покрыты детерминированными
   тестами, но на этой машине не запускались; ACL named pipe на реальной службе,
   синтетический loopback-тест через драйвер, stop/kill и queue overflow также
   не проверялись.
5. Browser A/B из [live-runbook.md](live-runbook.md) не выполнялся: нет
   собранных доказательств и согласованного окна. Наличие browser-инструмента
   само по себе не является approval на прогон.
6. Изолированной VM нет; используется основная машина, поэтому цена ошибки —
   потеря сети у владельца.

Вывод: без реально установленной службы с подтверждённым владельцем IPC/ACL и
загрузчика WinDivert любые «результаты окна» были бы выдуманными. Driver-level
release gate остаётся открытым.

## 1. Approval checklist

Окно начинается только когда все пункты отмечены владельцем. Незаполненный пункт
означает отказ, а не «по умолчанию».

- [ ] Владелец подтвердил дату, время начала и окончания (UTC и локальное),
      длительность не более 30 минут, и назначен `window_id`
      (например, `adpi-window-YYYYMMDD-HHMM`), который пишется в журнал.
- [ ] Подтверждено, что окно не пересекается с работой, созвонами и обновлениями
      системы.
- [ ] Зафиксировано точное имя службы/задачи/процесса zapret: `<ZAPRET_SERVICE>`
      / `<ZAPRET_PROCESS>` (заполняет владелец).
- [ ] Зафиксирована точная команда паузы и точная команда восстановления zapret
      (заполняет владелец).
- [ ] Есть альтернативный канал связи и доступа в интернет (телефон) на время
      окна.
- [ ] Зафиксированы версия и SHA-256 официального WinDivert из официального
      источника.
- [ ] Согласовано: тестовый фильтр только loopback + один тестовый порт.
- [ ] Согласовано: production-фильтр не меняется и по-прежнему содержит
      исходящий `outbound and tcp.DstPort`, входящий `inbound and tcp.SrcPort`
      для 80/443, `!loopback` и `!impostor`; входящие 80/443 сразу
      возвращаются direct.
- [ ] Согласовано: при потере сети rollback выполняется сразу, без дополнительных
      вопросов.
- [ ] Назначен ответственный за rollback и момент решения — 5 минут после начала.
- [ ] Владелец подтвердил, что установка/удаление драйвера и службы в это окно
      либо разрешены, либо запрещены (нужное подчеркнуть).

## 2. Pre-window: только чтение

Выполняется до окна и в T0. Команды ничего не меняют:

```powershell
sc.exe query AdaptiveDPI
sc.exe query WinDivert
sc.exe query state= all | findstr /I "<ZAPRET_SERVICE>"
ping -n 4 1.1.1.1
curl.exe -sS -m 10 -o NUL -w "%{http_code}" https://github.com/
```

Ожидается:

- elevation фиксируется документом preflight (§2.2, поле `elevated`):
  это read-only проба, а не предусловие — принадлежность к группе
  администраторов отдельной проверкой не требуется;
- `AdaptiveDPI` отсутствует: это требование стадии preflight (раздел 2.2).
  Существующая служба, включая `STOPPED`, фиксируется как BLOCKED и даёт
  `ready=false`; не путать с требованием «служба должна быть остановлена»
  из phase 2;
- `WinDivert` — состояние драйвера до окна, его нужно сравнить после;
- `ping` без потерь, HTTPS возвращает `200` (допустим другой 2xx/3xx);
- состояние zapret записано дословно.

`sc.exe start WinDivert` и любые команды, меняющие состояние драйвера, до
разрешения не выполняются.

## 2.1 Подготовка (до окна, запись)

Эти шаги меняют рабочее дерево и выполняются заранее, не в окне.

Пакет окна (контроллер + CLI + служба + TOML + верификатор):

```powershell
cargo build --release --locked -p adpi-cli -p adpi-service --target x86_64-pc-windows-gnu
cargo test -p adpi-win --test filter
git diff --exit-code -- config/
```

### 2.1.1 Контроллер preflight (поставка по умолчанию)

```powershell
cargo build --release --locked -p adpi-window --bin adpi-window
```

В такой сборке нет feature `live-mode`: `--mode live` и `--mode dry-run`
отклоняются разбором аргументов с exit 2 до хеширования, staging, проверки
elevation и любых вызовов. Это же поведение у любого релизного пакета.

### 2.1.2 Контроллер живого окна (единственная поддерживаемая сборка)

```powershell
$env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = 'true'
cargo build --release --locked --target x86_64-pc-windows-gnu --features live-mode -p adpi-window --bin adpi-window
Remove-Item Env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS
```

Гейт двойной: feature `live-mode` и включённые debug assertions в release
профиле (`compile_error!` в `lib.rs` отклоняет release+feature без
assertions, checksum не ослабляется). Бинарь дополнительно требует
`ADPI_WINDOW_ALLOW_LIVE=1` и остаётся non-default: ни один поставляемый
пакет эту сборку не содержит.

Контроллер собирается строго командой выше (release, `x86_64-pc-windows-gnu`,
debug assertions включены). Хеш документа НЕ пинится: SHA-256 зависит от
каталога сборки и окружения и не воспроизводится между машинами.
Единственный доверенный артефакт — staged-файл в защищённом каталоге окна.

При стейджинге оператор записывает рядом с контроллером `hashes.json`
(пути и сборка — без абсолютных путей конкретного оператора, только форма):

```powershell
$ctrl = "<staging>\adpi-window.exe"
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ctrl).Hash.ToLowerInvariant()
$cliHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "<pkg>\adpi-cli.exe").Hash.ToLowerInvariant()
$svcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "<pkg>\adpi-service.exe").Hash.ToLowerInvariant()
[ordered]@{
  artifact   = "adpi-window.exe"
  sha256     = $hash
  commit     = (git rev-parse HEAD)
  cli_sha256 = $cliHash
  binary_sha256 = $svcHash
  branch     = "feature/task-9-phase2"
  command    = "cargo build --release --locked --target x86_64-pc-windows-gnu --features live-mode -p adpi-window --bin adpi-window"
  profile    = "release"
  features   = @("live-mode")
  target     = "x86_64-pc-windows-gnu"
  rustc      = (rustc --version)
  target_dir = $env:CARGO_TARGET_DIR
  built_at_utc = (Get-Date -AsUTC -Format o)
} | ConvertTo-Json | Set-Content -LiteralPath "<staging>\hashes.json" -Encoding ASCII
```

`<staging>` — защищённый каталог окна (например
`C:\Program Files\AdaptiveDPI-window\<id>`, см. §2.2); сам бинарь
в репозиторий не добавляется. `hashes.json` защищает вместе со всем
каталогом шаг §2.2 и прикладывает к журналу окна.

Манифест разбирается строго: допустим только фиксированный набор ключей
(`artifact`, `sha256`, `commit`, `cli_sha256`, `binary_sha256`, `branch`,
`command`, `profile`, `features`, `target`, `rustc`, `target_dir`,
`built_at_utc`), повтор ключа или незнакомое поле — отказ с exit 4 до
любых побочных эффектов. Ключи `profile`, `features` и `target`
обязательны и проверяются по значению: контроллер обязан быть собран
профилем `release`, с feature `live-mode` и под
`x86_64-pc-windows-gnu`. Манифест с `debug`, без `live-mode` или с другим
target отклоняется с exit 4: совпадающий хеш exe сам по себе не доказывает,
что запущен именно разрешённый билд. Хеши и commit сравниваются только после
успешного строгого разбора: манифест с частичным или двусмысленным
содержимым не читается как аттестация.

Хеш — свойство конкретного файла: пересборка (в том числе после правки
кода или смены каталога сборки) даёт новый SHA-256. Перед окном и перед
dry-run оператор перехеширует staged-файл (`Get-FileHash -Algorithm
SHA256`), сверяет с `hashes.json` и с записью в журнале и запускает
именно этот файл; несовпадение — стоп.

Безопасная проверка возможностей без драйвера:

```powershell
# Cwd — корень чекаута; запуск — по полному staged-пути контроллера.
$env:ADPI_WINDOW_ALLOW_LIVE = '1'
& "<staging>\adpi-window.exe" --mode dry-run <тот же набор аргументов, что для live, включая --output-dir <fresh-dry-run>>
Remove-Item Env:ADPI_WINDOW_ALLOW_LIVE
```

Dry-run проходит всю последовательность на встроенных фейках и собственном
probe-helper (job object), включая журнал, restore и публикацию evidence;
elevation, SCM, драйвер и сеть не затрагиваются. Успешный dry-run с
`evidence.dryrun.json` (`mode: dry-run`, не final) — предусловие живого окна.

Dry-run связывает в evidence реальные путь и SHA-256 запущенного `current_exe`,
но настоящего staged-манифеста `hashes.json` в репетиции нет: дайджест
манифеста — фиктивный заполнитель, а хеши CLI и бинарника в манифесте
повторяют аргументы запуска. Пины CLI, бинарника, ZIP и зонда в dry-run не
хешируются вовсе. Поэтому dry-run доказывает **только** plumbing:
исключительный staging, журнал переходов, опрос статуса, job containment
зонда, restore и публикацию evidence. Подлинность staged-пакета, manifest
commit, пакетные хеши и пины он **не доказывает**; эти проверки выполняются
только живым окном по §2.1/§2.2. `evidence.dryrun.json` поэтому не является
аттестацией бинаря и не заменяет свежий preflight против merged HEAD.
Dry-run и live используют два разных свежих `--output-dir`: dry-run пишет в
`<fresh-dry-run>`, live — в другой `<fresh-live>`; дерево dry-run никогда не
переиспользуется для live (повторный `--output-dir` отклоняется staging
`create_new`, а смешивание dry-run и live evidence запрещено).

Гейт поведением: `--mode live` без `ADPI_WINDOW_ALLOW_LIVE=1` в этой сборке
даёт exit 2 с требованием opt-in; в preflight-сборке тот же вызов даёт
exit 2 с сообщением, что это packaging-only binary.

Бинарь запускается из discoverable checkout: корень репозитория ищется по
рабочему каталогу и по пути исполняемого файла; вне чекаута разбор
аргументов отказывает с exit 2. Запуск выполняется по полному staged-пути
(`& "<staging>\adpi-window.exe"`) из корня чекаута — голое имя без пути не
используется: его нет в `PATH`. Перед любыми побочными эффектами код хеширует
запущенный exe, требует равенства с `sha256` из `<staging>\hashes.json`, требует
`commit` манифеста равным `--commit` (reviewed commit) и требует `cli_sha256`/`binary_sha256`
манифеста равными `--cli-sha256`/`--binary-sha256`; несовпадение даёт exit 4
до создания staging. В evidence и его binding записываются `controller_path`,
`controller_sha256`, `controller_manifest_sha256` и `controller_manifest_commit`;
manifest commit обязан равняться commit документа, а дайджест манифеста покрывает
весь файл, поэтому он связывает и зафиксированные хеши пакета.

Размещение пакета окна: каталог пакета собирается вне корней продукта —
например `C:\Program Files\AdaptiveDPI-window\<id>` (строго не
`%ProgramFiles%\AdaptiveDPI` и не `%ProgramData%\AdaptiveDPI`: оба корня
продукта обязаны оставаться отсутствующими, иначе preflight даёт
`ready=false` и exit 6, а окно не начинается). Раскладка пакета:
`adpi-cli.exe`, `adpi-service.exe` (оба — свежие артефакты `cargo build`
выше, stale exe от старой сборки не упаковывается), `service.toml`,
`domains.toml`, `strategies.toml` и `verify-windivert-package.ps1`
(flat asset из `scripts/release.ps1`; при ручной сборке — обычная копия
скрипта из чекаута, которую защищает вместе со всем каталогом пакета шаг §2.2,
а не готовая `защищённая копия`). `--cli` указывает на `adpi-cli.exe` внутри пакета, `--binary` —
на `adpi-service.exe` в том же каталоге, `--windivert-verifier-root` — на
тот же каталог. Каталог пакета обязан лежать в admin-protected
расположении (владелец SYSTEM/Administrators/TrustedInstaller, запись
только у них; проверяются и все предки): пакет под `%LOCALAPPDATA%`
отклоняется preflight с exit 3.

В журнал записываются: пути к `adpi-cli.exe` и `adpi-service.exe` пакета,
вывод фильтр-теста и точная строка production-фильтра. Сборка бинаря не
устанавливает службу: установка выполняется отдельно `adpi-cli install` из
каталога пакета и только после подтверждения владельца, иначе окно не
начинается. Внутри окна `cargo build` и `cargo test` не запускаются.

## 2.2 Проверка adpi-window preflight (read-only, выполняется всегда)

Preflight — режим по умолчанию и единственный режим пакета по умолчанию.
Preflight выполняется заново перед каждым живым окном против текущего
merged HEAD: прежний passing-прогон (включая прогон 2026-12-01T00:11:29Z,
exit 0) допуском не является, независимо от неизменности пакета и пинов. `--mode live`
и `--mode dry-run` в preflight-сборке отклоняются разбором аргументов с
exit 2 до хеширования, staging, проверки elevation и любых вызовов; в
live-сборке они требуют `ADPI_WINDOW_ALLOW_LIVE=1`. Ручная
SCM-последовательность раздела 2 (`sc.exe query AdaptiveDPI` с ожиданием
`STOPPED`) для стадии preflight ЗАМЕНЕНА вызовом ниже и больше не
применяется: preflight требует ОТСУТСТВИЯ службы `AdaptiveDPI`
(существующая служба даёт `ready=false` и exit 6), а не её остановленного
состояния.

Точный вызов (флаг или переменная `ADPI_WINDOW_*`; конфликтующая пара —
ошибка; неизвестная переменная с префиксом `ADPI_WINDOW_` — ошибка;
`--probe-arg` повторяется, либо задаётся через `ADPI_WINDOW_PROBE_ARGS`
по одному аргументу на строку):

Запуск — из корня чекаута, по полному staged-пути контроллера
(`& "<staging>\adpi-window.exe" ...`); голое имя без пути не используется.

```powershell
& "<staging>\adpi-window.exe" --mode preflight `
  --window-id <token> --commit <40 hex> `
  --binary <abs adpi-service.exe> --binary-sha256 <64 hex> `
  --windivert-zip <abs WinDivert.zip> --windivert-zip-sha256 <64 hex> `
  --output-dir <abs fresh dir> `
  --probe <abs probe> --probe-sha256 <64 hex> `
  --probe-arg <text> [--probe-arg <text> ...] `
  --probe-timeout-ms <100..600000> `
  --windivert-verifier <script> --windivert-verifier-root <cli dir> `
  --cli <abs adpi-cli.exe> --cli-sha256 <64 hex> `
  --command-timeout-ms <1000..600000> `
  [--config-version <N>] [--filter-id <token>] [--nonce <32 hex>]
```

Сохранённая preflight-запись — это JSON-документ из stdout выше,
перенаправленный в файл вне репозитория, плюс exit-код рядом с ним:

```powershell
& "<staging>\adpi-window.exe" --mode preflight ` <тот же набор аргументов> `
  > <dir-вне-репозитория>\preflight.json
$code = $LASTEXITCODE
Set-Content -LiteralPath <dir-вне-репозитория>\preflight.exit -Value $code -Encoding ASCII
```

`<dir-вне-репозитория>` — свежий каталог вне чекаута. Пара файлов
(`preflight.json` + `preflight.exit`) — единственная форма preflight-записи,
на которую ссылается runbook ниже словом «журнал» в preflight-контексте:
консольный вывод без сохранённого файла и кода записью не считается.

`--config-version` и `--filter-id` теперь **необязательные ожидания**.
Живой гейт берёт версию конфигурации из принятого документа
`adpi-cli status --json` и связывает её с evidence; если оператор задал
ожидание и документ сообщает другое значение, окно падает fail-closed.
Реальный status-документ не содержит filter id, поэтому evidence получает
его только когда документ его сообщает; операторское значение не выдаётся
за наблюдаемое. Но ожидание молча не игнорируется: если `--filter-id` задан,
а документ filter id не сообщает (или сообщает другой), окно падает fail-closed.

Предусловие размещения пакета: `--binary` обязан быть именно
`<каталог --cli>/adpi-service.exe` (это файл, который копирует install), а
скрипт `--windivert-verifier` — обычным файлом под каталогом CLI;
`--windivert-verifier-root` обязан быть тем же каталогом CLI. Раскладка
пакета, собранная `scripts/release.ps1`, содержит `adpi-cli.exe`,
`adpi-service.exe`, три TOML-файла и `verify-windivert-package.ps1`
(скрипт включён в `release.json`, `checksums.txt` и attestation).
`adpi-window.exe` и тестовый helper `adpi-window-grandchild.exe` в пакет
не входят. Сам каталог пакета обязан находиться вне корней продукта
(`%ProgramFiles%\AdaptiveDPI`, `%ProgramData%\AdaptiveDPI`): размещение
пакета прямо в корне продукта делает `install_root_exists=true`,
`ready=false` и exit 6 (см. сборку и выбор пути в §2.1). Корни продукта до
окна обязаны оставаться отсутствующими — это предусловие preflight, а не
следствие установки.

Защита пакета обязательна для обоих видов сборки — и командой из §2.1, и
`scripts/release.ps1` (он копирует верификатор в dist, но ACL наследуются от
родителя). Отдельного wrapper-скрипта в репозитории нет (`live\run-window.ps1`
не поставляется): стейджинг выполняется вручную шагами ниже из
elevated-оболочки — они и есть ручной эквивалент.

Создать каталог пакета строго под `C:\Program Files\AdaptiveDPI-window\<id>`
(не `%ProgramFiles%\AdaptiveDPI` и не `%ProgramData%\AdaptiveDPI`, см. §2.1;
`%ProgramData%` для пакета запрещён: у `BUILTIN\Users` там есть write-ACE,
поэтому Task 15 валидатор отклоняет такое размещение с exit 3). Разложить
плоскую раскладку: `adpi-cli.exe`, `adpi-service.exe`, три TOML
(`service.toml`, `domains.toml`, `strategies.toml`) и
`verify-windivert-package.ps1` — обычную копию скрипта из чекаута
(готовая «защищённая копия» отдельно не поставляется — защищает весь
каталог шаг ниже).

Затем, из elevated-оболочки, снять наследование и оставить запись только
у SYSTEM и Administrators:

```powershell
icacls "<package dir>" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /T /C
```

Право задаётся plain `F` каждому объекту: флаги `OI`/`CI` на файлах
недействительны и после `/inheritance:r` оставляют файлы с пустым DACL.
`*S-1-5-18` — SYSTEM, `*S-1-5-32-544` — Administrators; SID указываются
буквально, а не локализованными именами. Ключ `/C` продолжает обработку
при ошибке отдельного объекта — итоговый код всё равно обязан быть 0,
а вывод просматривается целиком.

После применения, из той же elevated-оболочки, убедиться, что каждый объект
пакета читается: `adpi-cli.exe`, `adpi-service.exe`, три TOML и
`verify-windivert-package.ps1` (например, `Get-FileHash` каждого файла
возвращает SHA-256 без ошибок доступа). Нечитаемый объект означает сломанный
DACL — пакет собирается заново, preflight без этого шага не запускается.
Ручной `Copy-Item` верификатора из чекаута в каталог `--cli` без этого шага
оставляет владельца-оператора и даёт preflight exit 3 от Task 15
валидатора — такой путь запрещён.

Источник — только скрипт из чекаута, назначение — каталог `--cli` внутри
пакета: `--windivert-verifier-root` обязан быть тем же каталогом. Владелец и
DACL проверяются Task 15 валидатором; копия в пользовательском каталоге даёт
exit 3. В журнал записываются путь, SHA-256 и каноническая секция `Access`.

Предусловие зонда (проверяется тем же валидатором Task 15, при нарушении —
exit 3 с причиной probe location): зонд обязан лежать в admin-protected
расположении — сам объект и все предки принадлежат
SYSTEM/Administrators/TrustedInstaller, запись только у них. Для окна
используется штатный системный `C:\Windows\System32\curl.exe` (владелец —
TrustedInstaller) с зафиксированным в журнале SHA-256 и явными
`--probe-arg` (`--proto =https`, `--max-time 15`, URL; голый бинарь без
аргументов запрещён разбором). Зонд из `%LOCALAPPDATA%`, `%TEMP%` или
иного пользовательского каталога отклоняется до любых побочных эффектов.
Пин зонда перепроверяется re-hash непосредственно перед спавном (после
статусного опроса), а не только в preflight.

Предусловие чекаута: бинарь запускается из discoverable checkout репозитория
(каталог находится по рабочему каталогу или по пути исполняемого файла).
Без найденного корня репозитория разбор аргументов отказывает с exit 2: пути
окна не могут быть проверены вне чекаута.

Коды выхода preflight: `0` — ready; `6` — проверка прошла, но машина не
готова (`ready=false`, точная причина в поле `not_ready_reason` документа,
части разделены `; `); `2` — неверные аргументы, `--mode live`,
неизвестная переменная `ADPI_WINDOW_*` или ненайденный корень репозитория.
Код `3` — любая ошибка чтения/хеша/пути preflight, с точной причиной
в сообщении: несовпадение хеша пина, нарушение containment пути,
ненадёжный верификатор или защищённый корень, расхождение ZIP с официальным
trust anchor (`TrustAnchor`), незащищённое расположение зонда
(`ProbeLocation`), отсутствующий/невалидный install config или чужой
источник `--binary` (`InstallSource`). Копия пакета или зонда в
пользовательском каталоге даёт именно `3`, а не `6`.

Живой режим добавляет коды `5` (live требует elevation: проверка идёт до
любых побочных эффектов) и `4` (окно выполнено, но outcome=fail).
Аттестация контроллера (хеш exe против манифеста, commit манифеста против
`--commit`) также даёт `4`, но до создания staging и любых побочных эффектов.
Live-pass публикует `evidence.final.json` (`mode: live`); dry-run публикует
`evidence.dryrun.json` (`mode: dry-run`) и никогда не создаёт final; fail
оставляет только `evidence.pending.json` и никогда не публикует pass-артефакт.

Значение готовности (`ready=true`) требует одновременно: каталог
`--output-dir` НЕ существует (preflight ничего не создаёт), запись
`%ProgramData%\AdaptiveDPI\install.json` отсутствует, корни
`%ProgramFiles%\AdaptiveDPI` и `%ProgramData%\AdaptiveDPI` отсутствуют
(даже если `install.json` нет, один только корень означает остаток, который
установщик отклоняет), служба `AdaptiveDPI` отсутствует. Все условия
читаются только на чтение и выводятся в документе preflight.

Чужой драйвер WinDivert в состоянии `RUNNING` разрешён, чистая машина
(`Absent`) — тоже: install обязан не менять службу WinDivert (сверяется в
`after_install`), а загружает драйвер старт службы, поэтому install и не
может дать `RUNNING` на чистой машине. Единое правило для любого базлайна:
`after_start` обязан показывать SCM-`RUNNING` — для чужого драйвера это
подтверждение сохранения, для `Absent` — доказательство загрузки
(`Absent → Running`). Прилинкованные статусные сэмплы (attached, running,
applied, растущие счётчики) доказывают конвейер и не заменяют этот гейт.
Preflight остаётся read-only и только сообщает состояние. Его состояние, тип запуска и путь образа журналируются в
`transitions` (`pre_window`) и сверяются при restore. Флаг `elevated` в документе — только
отчёт read-only пробы `CheckTokenMembership`: не-elevated шелл всё равно
получает `ready=true` и exit 0; в готовность флаг не входит осознанно, чтобы
проверку можно было гонять без прав (выбор зафиксирован: live отдельно
отказывает не-elevated токену до любых побочных эффектов).

Предусловие пакета (проверяется валидатором Task 15, при нарушении — exit 3):
каталог CLI (`--cli`; `--windivert-verifier-root` обязан им же быть) и скрипт
верификатора обязаны лежать в admin-protected расположении (например,
`%ProgramFiles%\...`: владелец SYSTEM/Administrators/TrustedInstaller,
запись только у них; проверяются и все предки). Пакет под `%LOCALAPPDATA%`
(владелец — пользователь, запись — у пользователя) отклоняется: preflight
с хеш-корректным временным пакетом завершается exit 3 именно на проверке
защищённого каталога — это ожидаемо до размещения настоящего пакета окна.
Сам хеш-пин ZIP недостаточен: ZIP дополнительно сверяется с официальным
trust anchor (`pinned_windivert_trust_anchor` + `verify_archive_pin`);
расхождение даёт exit 3 с причиной trust anchor, а ZIP в пользовательском
каталоге остаётся там до установки — его целостность на этом этапе держат
пин, anchor и re-hash, а при установке перепроверяет Task 8 verifier.

Действие владельца до 07:00: прогнать свежий preflight собранным
бинарём против размещённого пакета окна и текущего merged HEAD и сохранить
preflight-запись (`preflight.json` + `preflight.exit` вне репозитория, §2.2).
Без свежей записи окно не начинается; прогон 2026-12-01 допуском не является.

## 2.3 Что покрывает CI, а что нет

Контракт отказа lifecycle-команд (`install`/`start`/`stop`/`uninstall` на
не-elevated токене) состоит из двух частей:

- документная часть — exit 1, пустой stdout, один JSON-документ ошибки в
  stderr с `code: admin_required`. Её проверяет unit-тест adpi-cli
  `lifecycle_refusals_keep_the_error_document_contract`: отказ
  администратора инжектируется через тот же командный шов, что и в
  production, поэтому тест идёт в CI без elevation и детерминированно.
- реальный бинарь — `adpi-cli <step> --json` на не-elevated токене.
  Hosted-раннеры (`windows-latest`) стартуют elevated, а понизить токен
  изнутри теста нельзя; поэтому `tests/adpi_cli_contract.rs` в CI этот путь
  пропускает с явным сообщением, а не выдаёт за пройденный. На
  de-elevated раннере выставьте `ADPI_CONTRACT_REQUIRE_UNELEVATED=1`:
  пропуск станет жёсткой ошибкой.

Полное end-to-end покрытие отказа реального бинаря в CI **не заявляется**:
оно проверяется на локальной не-elevated оболочке оператора. Остальные
контрактные проверки CLI (`--help`, `status --json`, usage exit 2, формы
успешных документов) идут в CI всегда. Dry-run в CI доказывает только
plumbing (§2.1.3) и не заменяет пины/манифест живого окна.

## 3. Порядок живого окна (owner present)

Живой прогон выполняется только после двух чистых ревью фазы 2 и окна с
присутствующим владельцем. Всё остальное время доступны preflight и
dry-run; они не трогают драйвер, SCM и сеть.

Все времена — UTC. Каждый шаг записывается в журнал окна — переходы
`transitions`, команды с exit-кодами и потоками, хеши и запись `restore`
в evidence (`failure` при отказе содержит журнал restore целиком).

### 3.1 Предусловия

- [ ] Два чистых ревью фазы 2 приложены к журналу окна.
- [ ] Владелец присутствует, окно ≤ 30 минут, `window_id` назначен.
- [ ] Контроллер собран по §2.1.2; оператор перехешировал staged-файл
      (`Get-FileHash`), сверил с `<staging>\hashes.json` и с записью в журнале,
      и запускает именно этот файл по полному пути из корня чекаута
      (commit манифеста равен reviewed commit; код перепроверяет оба условия
      с exit 4 при расхождении).
- [ ] `--mode dry-run` на этом же контроллере (тот же полный путь) завершился
exit 0 и опубликовал `evidence.dryrun.json` (`mode: dry-run`, не final).
      Это гейт **только plumbing** (§2.1.3): staging, журнал, статус, job
      containment, restore и публикация. Dry-run не хеширует пины и несёт
      фиктивный дайджест манифеста, поэтому он не доказывает подлинность
      пакета, manifest commit или пакетные хеши — эту роль выполняют только
      живой прогон и свежий preflight (§2.1/§2.2).
- [ ] Свежий preflight по §2.2 против merged HEAD пройден, запись сохранена
      (`preflight.json` + `preflight.exit` вне репозитория); прогон 2026-12-01
      допуском не является.
- [ ] Точные команды паузы/восстановления zapret зафиксированы; VPN
      выключен владельцем до T0 (VPN-клиенты с WinDivert/WFP-фильтрами
      дают ложные счётчики и конфликт драйверов).
- [ ] Известно исходное состояние `WinDivert`: на этой машине служба
      RUNNING из `WinDivert64.sys` в каталоге zapret на этой машине
      (`<ZAPRET_DIR>\bin\WinDivert64.sys`; чужой драйвер; окно обязано вернуть
      его в RUNNING).
- [ ] Пакет окна защищён ACL (§2.2), `--probe` — системный `curl.exe`.

### 3.2 Последовательность

1. **T0.** Записать UTC, вывод pre-window проверок из §2 и состояние
   zapret дословно.
2. **Пауза zapret.** Выполнить только подтверждённую владельцем команду
   `<PAUSE_COMMAND>`. Пауза может выгрузить драйвер WinDivert и удалить
   его службу — поэтому она выполняется ДО запуска контроллера, а окно
   журналирует состояние уже после паузы. Если `sc.exe query WinDivert`
   после паузы отличается от ожидаемого, окно не начинается.
3. **Сетевой контроль C1.** `ping -n 4 1.1.1.1` и HTTPS из §5. Два отказа
   подряд — окно отменяется.
4. **Живой запуск** из elevated-консоли (Administrator), из чекаута
   репозитория:

   ```powershell
   # Cwd — корень чекаута; запуск — по полному staged-пути контроллера.
   $env:ADPI_WINDOW_ALLOW_LIVE = '1'
   & "<pkg>\adpi-window.exe" --mode live `
     --window-id <token> --commit <40 hex> `
     --binary <pkg>\adpi-service.exe --binary-sha256 <64 hex> `
     --windivert-zip <abs WinDivert.zip> --windivert-zip-sha256 <64 hex> `
     --output-dir <fresh-live dir вне репозитории, отличается от <fresh-dry-run>> `
     --probe C:\Windows\System32\curl.exe --probe-sha256 <64 hex> `
     --probe-arg --proto --probe-arg =https --probe-arg --max-time `
     --probe-arg 15 --probe-arg https://www.gstatic.com/generate_204 `
     --probe-timeout-ms 30000 `
     --windivert-verifier <pkg>\verify-windivert-package.ps1 `
     --windivert-verifier-root <pkg> `
     --cli <pkg>\adpi-cli.exe --cli-sha256 <64 hex> `
     --command-timeout-ms 120000
   Remove-Item Env:ADPI_WINDOW_ALLOW_LIVE
   ```

   `<pkg>` — защищённый каталог пакета (например
   `C:\Program Files\AdaptiveDPI-window\<id>`), собранный по §2.1.
   `--config-version`/`--filter-id` можно не указывать: версия
   конфигурации берётся из status-документа, filter id — только если
   документ его содержит. Если оператор задаёт ожидание, оно проверяется.

5. **Что делает окно** (fail-closed на каждом шаге): повторный preflight;
   re-hash CLI/бинарника/ZIP; `adpi-cli install --json` с проверкой отчёта;
   неизменность WinDivert после install; `start --json`; опрос
   `status --json` до `pipeline=attached`, `state=running`, `applied=true`
   (не более `--command-timeout-ms`); re-hash зонда; один `curl` в job
   object с kill-on-close; `status --json` после зонда; `stop --json`;
   `uninstall --json` только если install сделало это окно; restore WinDivert
   по журналу и базлайну (§6, таблица): чужой драйвер — start/stop, window-created
   служба при базлайне `Absent` — verified delete после проверки пути образа;
   публикация evidence.
6. **Pass-критерии** (все одновременно): exit 0; `evidence.final.json` с `mode: live`;
   `status_before`/`status_after` — service `AdaptiveDPI`, pipeline
   `attached`, state `running`, applied `true`, одинаковая наблюдаемая
   версия конфигурации; сумма `pipeline.packets` + `pipeline.direct`
   выросла между сэмплами; probe exit 0 и 0 процессов после job;
   install/start/stop/uninstall — exit 0 и контрактные документы;
   5 переходов журнала с service `WinDivert`; restore action `none`/`start`/
   `stop`/`delete` (`delete` — только при базлайне `Absent` с проверенным путём
   образа) и финальное наблюдение равно pre-window; блок `cleanup` в evidence
   содержит `adpi_state: "absent"` — служба AdaptiveDPI перечитывается после
   uninstall/restore, и `STOPPED`/`RUNNING` валит окно — и либо показывает
   отсутствие install-записи и обоих корней продукта, либо объясняет остаток:
   каждый элемент `preserved_files` — ограниченный относительный путь внутри
   install root, непустой список допустим только вместе с install root,
   install-записью и data root; любая другая комбинация — fail-closed с
   журналом.
7. **Стоп-условия** (немедленный rollback): любой exit кроме 0; нулевая
   дельта счётчиков; status не attached/running/applied или другой service;
   install/start/stop/uninstall вернул не тот документ; restore
   `refused`/`failed`; сеть пропала (C2/C3/C4); изменился чужой драйвер.
8. **Rollback** — §6. Окно само останавливает и удаляет только свою
   установку и возвращает WinDivert по таблице базлайнов: чужой драйвер —
   start/stop, window-created служба при базлайне `Absent` — stop+delete после
   проверки пути образа (`%ProgramFiles%\AdaptiveDPI\WinDivert64.sys`);
   чужие файлы и чужая служба не удаляются никогда. Если restore отказал
   (служба исчезла, сменился путь образа или путь не совпал с install root),
   окно падает с приложенным журналом; ручное восстановление — только по
   таблице §6, без безусловного `sc.exe start WinDivert`.
9. **Восстановление zapret и VPN** подтверждённой командой; post-check §7;
   оператор фиксирует T1 UTC отдельно, `finished_unix_ms` — поле evidence.

### 3.3 Evidence

Каталог: `<output-dir>\<window-id>-<nonce>\`. Live-pass — `evidence.final.json`
+ `evidence.final.json.sha256` строго с `mode: live`; fail — только
`evidence.pending.json`. Репетиция (`--mode dry-run`) при успехе публикует
`evidence.dryrun.json` + `evidence.dryrun.json.sha256` с `mode: dry-run` и
никогда не создаёт `evidence.final.json`: валидатор отвергает dry-run-документ
как pass и отказывает в публикации dry-run как final (и наоборот).
Документ содержит mode, nonce, commit, хеши, `controller_path`/`controller_sha256`/
`controller_manifest_sha256`/`controller_manifest_commit` (commit манифеста обязан
равняться commit документа), наблюдаемую версию конфигурации,
filter id (если наблюдался), счётчики (`cli_commands` — все попытки, `cli_failures` —
только ненулевые lifecycle-выходы и принятый status-сэмпл; заменённый retry
и проваленный батч в счётчик не входят, но блокируют pass через outcome),
install-отчёт, оба status-сэмпла,
каждую CLI-команду с exit code и потоками, probe-аргументы, пять
переходов журнала с именем службы, restore-запись и блок `cleanup`
(post-cleanup наблюдение: `adpi_state`, `record_present`, `install_root_exists`,
`data_root_exists`, `preserved_files`, а также наблюдаемые списки
`install_entries` и `data_entries`). Журнал restore при
отказе печатается в `failure` целиком; все накопленные причины
(сбой шага, отказ restore, остаток после очистки) соединяются в `failure`
через `; ` и ни одна не затирает другую.

`install_entries` — наблюдённые после uninstall записи под install root
(относительные пути, включая каталоги); `data_entries` — наблюдённые записи
под data root. Правила сверки (единый гейт `CleanupObservation::check`, он же
используется pass-shape): пустой `preserved_files` требует false у всех трёх
флагов и пустых обоих списков; непустой `preserved_files` требует true у
`record_present`, `install_root_exists`, `data_root_exists`, чтобы каждый
элемент `install_entries` объяснялся сохранённым элементом (ровно, как
подчиненный запись сохранённого каталога или как родительский каталог
сохранённого файла), каждый сохранённый элемент был виден под
install root, а `data_entries` был подмножеством `{install.json,
windivert.json}` и содержал `install.json`. Сохранённый каталог объясняет
всё своё поддерево. Имя, принадлежащее продукту, не может быть сохранено
как чужой файл или наблюдено как остаток: отчёт uninstall, называющий такой
файл, даёт fail-closed. Список берётся из общих констант установщика:
`adpi-service.exe`, три TOML (`service.toml`, `domains.toml`,
`strategies.toml`), `owner.sid`, `install.json`, `windivert.json` и пять
файлов WinDivert-payload (`WinDivert.dll`, `WinDivert64.sys`, `LICENSE`,
`WinDivert-NOTICE.txt`, `WinDivert-SOURCE-OFFER.txt`), без учёта регистра.
Проверяется **любой** компонент пути, а не только верхний уровень: вложенная
запись вида `payload\WinDivert64.sys` тоже fail-closed (install root
плоский, поэтому вложенный продукт — уже аномалия).

Install-отчёт: `state` только `stopped` (или совместимое `installed`),
любое другое значение (`running` и т. п.) валит окно; `after_install`
обязан совпадать с `pre_window` по состоянию, типу запуска и пути образа.
Рост `pipeline.packets` +
`pipeline.direct` между сэмплами — необходимое, но не причинное условие:
дельта не доказывает, что трафик создал зонд; фоновый трафик между сэмплами
тоже даёт рост.

### 3.4 Запрещено внутри окна

- запускать `cargo build`/`cargo test` (контроллер, CLI и служба собраны
  заранее);
- копировать DLL/SYS вручную или запускать `sc.exe create` вне `adpi-cli`;
- удалять файлы или службу чужого WinDivert, перезагружать машину, менять
  DNS/маршруты/registry/firewall, отключать Defender/Secure Boot;
- повторять прогон с тем же `--output-dir` (staging `create_new` откажет).
## 4. Test-only фильтр для loopback и тестового порта

Требования:

- отдельная строка, собранная тестовым бинарём под окно; **не** через
  `adpi_win::build_filter` и **не** из `config/service.toml`;
- содержит `loopback` и ровно один тестовый порт из диапазона 49152–65535;
- только TCP; без UDP/QUIC/IPv6;
- существует только внутри тестового процесса, не сохраняется в конфиг, не
  становится значением по умолчанию;
- handle закрывается в конце шага, в том числе при ошибке.

Пример строки (порт выбирает оператор и фиксирует в журнале):

```text
loopback and tcp and tcp.DstPort == 50443
```

Production-фильтр не меняется. Для текущего `config/service.toml` он состоит из
TCP-ветви 80/443 и UDP-ветви голосового контура Discord (`[voice]` включён):

```text
ip and ((tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443)))) or (udp and outbound and ((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535)))) and !loopback and !impostor
```

Входящая ветвь нужна только для наблюдения handshake: входящие 80/443 не
трансформируются, не привязываются к flow и сразу возвращаются в сеть direct.

Строка фиксируется в журнале и проверяется до окна тестом
`cargo test -p adpi-win --test filter`; внутри окна тесты и сборка не
запускаются.

Запрещено: убирать `!loopback` из production, добавлять loopback в production,
ставить фильтр на весь TCP, подменять порт «на лету» без записи в журнал.

## 5. Сетевой контроль

Одна и та же пара проверок выполняется в каждой контрольной точке:

```powershell
ping -n 4 1.1.1.1
curl.exe -sS -m 10 -o NUL -w "%{http_code}" https://github.com/
```

| Точка | Когда | Порог остановки |
|---|---|---|
| C0 | до паузы zapret | любой отказ |
| C1 | после паузы zapret | 2 отказа подряд |
| C2 | после старта AdaptiveDPI | 2 отказа подряд |
| C3 | после синтетического теста | любой отказ |
| C4 | после stop/kill теста | любой отказ |
| C5 | после восстановления zapret | любой отказ |

При срабатывании порога выполняется rollback из раздела 6, дальнейшие шаги
отменяются.

## 6. Emergency rollback

Выполняется без дополнительных согласований, в этом порядке. Под «журналом
окна» ниже понимаются только реальные поля evidence: `evidence.pending.json`
/ `evidence.final.json` (поле `failure`, переходы `transitions`, запись
`restore`, счётчики `counters`); отдельных текстовых логов окно не ведёт.
Ручное восстановление WinDivert — только по таблице базлайнов ниже;
безусловного `sc.exe start WinDivert` больше нет: для vanished/переуказанной
службы или для window-created службы он не работает или вреден.

| Базлайн pre-window | Ручное восстановление WinDivert |
|---|---|
| `RUNNING` (чужой драйвер, например zapret) | Служба на месте, путь образа совпадает с `transitions[pre_window].image_path`: `sc.exe start WinDivert` (если `STOPPED`), затем `sc.exe query WinDivert` — состояние равно pre-window (`transitions[pre_window].windivert`). |
| `RUNNING`, но служба исчезла или сменила путь образа | Ничего не пересоздавать и не чинить: приложить evidence (поле `failure` + запись `restore` с переходами `transitions`) и сообщить владельцу. |
| `NotRunning` (чужой остановленный драйвер) | Служба на месте, путь образа совпадает с `transitions[pre_window].image_path`: `sc.exe stop WinDivert` (если `RUNNING`), затем `sc.exe query WinDivert`. Исчезла/сменила путь — как строка выше. |
| `Absent` (чистая машина; службу создало окно) | Проверить `sc.exe qc WinDivert`: путь образа обязан равняться `%ProgramFiles%\AdaptiveDPI\WinDivert64.sys`. Совпал — `sc.exe stop WinDivert` (если запущена), затем `sc.exe delete WinDivert`, затем `sc.exe query WinDivert` возвращает отсутствие службы. Не совпал — не трогать, приложить evidence (поле `failure` + запись `restore`) и сообщить владельцу. |

Сверка пути образа канонизирует только те написания, которыми SCM может
зарегистрировать один и тот же файл: кавычки вокруг пути, NT-префиксы
`\??\` и `\DosDevices\`, Win32 verbatim-префикс `\\?\`, `/` вместо `\` и
регистр. Путь с аргументами после файла, относительный путь, короткое
8.3-имя (`PROGRA~1`) или другой файл (в том числе вложенная копия) не
совпадают: удаление отказывает, а не угадывает.

Шаги:

1. `sc.exe stop AdaptiveDPI` (если служба запущена). Если окно уже
   выполнило `stop`, шаг подтверждает состояние `STOPPED`.
2. Восстановить WinDivert по таблице базлайнов выше и проверить
   `sc.exe query WinDivert` против pre-window: лишней загрузки драйвера не
   осталось (сверка с `transitions[pre_window]` и записью `restore`). Чужие файлы и чужая служба не удаляются никогда; window-created
   служба при базлайне `Absent` удаляется только после проверки пути образа.
3. Убедиться, что probe не оставил процессов: в `evidence.pending.json`
   `counters.probe_exit_code` — 0, `probe_timed_out` — false,
   `active_processes_at_close` — 0, `total_processes` — ≥ 1. Ненулевые
   остатки — незавершённый rollback: окно уже выполнило kill-on-close;
   новых ручных kill вне окна не требуется, факт фиксируется в поле `failure`.
4. Выполнить `<RESTORE_COMMAND>` для zapret.
5. `sc.exe query <ZAPRET_SERVICE>` — компонент снова работает.
6. `ping -n 4 1.1.1.1` и HTTPS-проверка — сеть восстановлена.
7. Убедиться, что production-фильтр не изменён: `git diff --exit-code -- config/`
   не показывает изменений, а текущая строка фильтра совпадает с зафиксированной
   до окна (строка фиксируется в журнале окна до T0 вместе с `window_id`). Внутри окна `cargo test` и `cargo build` не запускаются.
8. Записать операторское T1 UTC (наблюдаемое время оператора, рядом с `finished_unix_ms`
   из evidence), сработавший порог и выполненные команды
   в поле `failure` / отчёт окна. T1 оператора и `finished_unix_ms` — разные
   величины: первое — часы оператора, второе — поле evidence.

Во время rollback запрещено: удалять чужой драйвер WinDivert, пересоздавать
исчезнувшую службу, перезагружать машину, менять DNS/маршруты/registry/firewall,
отключать Defender или Secure Boot, удалять конфигурацию zapret. Удаление
window-created службы при базлайне `Absent` после проверки пути образа — часть
процедуры выше, а не запрещённое действие.

## 7. Post-check

- `sc.exe query AdaptiveDPI` — после прошедшего окна служба **не
  зарегистрирована**: live-pass завершается `adpi-cli uninstall`, поэтому
  `sc.exe` сообщает «служба не установлена», а не `STOPPED`. `STOPPED`
  допустимо только для не-pass окна, где uninstall не выполнялся; это явно
  указывается в отчёте окна и не является признаком успеха.
- `sc.exe query WinDivert` — состояние, тип запуска и путь образа совпадают
  с `transitions[pre_window]` (для базлайна `Absent` служба отсутствует,
  что совпадает с `transitions[restore]` и записью `restore`).
- Probe не оставил процессов — по полям `evidence.final.json` (`counters`):
  `probe_exit_code` равен 0, `probe_timed_out` — false,
  `active_processes_at_close` — 0, `total_processes` — ≥ 1.
- Запись `restore` в `evidence.final.json`: action `none`/`start`/`stop`
  (чужой драйвер) или `delete` (базлайн `Absent`), `restore.after` равно
  `transitions[pre_window]`, поле `failure` равно null.
- Поле `mode` в `evidence.final.json` — `live`; артефакты репетиции
  (`evidence.dryrun.json`, `mode: dry-run`) входом post-check не являются.
- `ping` и HTTPS проходят, записано время.
- `git status --short` — без изменений `config/` и без новых бинарных файлов.
- В `evidence.final.json` есть `window_id`, `started_unix_ms` (T0),
  `finished_unix_ms` и пять переходов `transitions` с service `WinDivert`;
  операторское T1 фиксируется отдельно и сверяется с `finished_unix_ms`, но не
  приравнивается к нему; сетевые контрольные точки C0–C5 зафиксированы
  `ping`/HTTPS-проверками из §5.
- Сайдкар `evidence.final.json.sha256` сверен с опубликованным файлом:
  пересчитать SHA-256 `evidence.final.json` и сравнить с первой строкой
  сайдкара (формат `sha256sum`: `<64 hex>  evidence.final.json`).
  Несовпадение — стоп, pass-артефакт недействителен.

  ```powershell
  $final = "<output-dir>\<window-id>-<nonce>\evidence.final.json"
  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $final).Hash.ToLowerInvariant()
  $sidecar = (Get-Content -LiteralPath "$final.sha256" -Raw).Trim()
  if ($sidecar -ne "$hash  evidence.final.json") { throw "evidence sidecar mismatch" }
  ```

- Блок `cleanup` в `evidence.final.json`: `adpi_state` равен `absent`
  (служба AdaptiveDPI перечитана после uninstall/restore; `STOPPED`/`RUNNING`
  — fail, а не признак частичного успеха). При пустом `preserved_files`
  `record_present`, `install_root_exists` и `data_root_exists` — false, а
  списки `install_entries` и `data_entries` пусты.
  При непустом `preserved_files` каждый элемент — ограниченный относительный
  путь внутри install root (не абсолютный, без диска, `..`, пустых компонентов
  и повторов; не больше 64 записей и 260 байт на путь), и одновременно true
  `record_present`, `install_root_exists` и `data_root_exists`: запись и
  оба корня остаются только как объяснённое сохранение. Имя, принадлежащее
  продукту (`adpi-service.exe`, три TOML, `owner.sid`, `install.json`,
  `windivert.json`, пять файлов WinDivert-payload; без учёта регистра, в любом
  компоненте пути), сохранённым или изменённым чужим файлом не считается —
  такой отчёт fail-closed. Список `install_entries` обязан
  совпадать с `preserved_files` как множество: сохранённый каталог объясняет
  всё своё поддерево, а сохранённый вложенный файл — родительский каталог.
  Список `data_entries` — подмножество `{install.json, windivert.json}`,
  обязательно содержащее `install.json`; любые другие записи data root —
  fail-closed. Любая другая комбинация — fail-closed, а не pass. Проверка
  выполняется чтением через порты install-record и service state после
  uninstall/restore; ручная проверка — `sc.exe query AdaptiveDPI` (служба не
  установлена) плюс отсутствие обоих корней продукта, если отчёт uninstall не
  перечисляет сохранённые файлы.
- В отчёте отдельно перечислены выполненные, пропущенные и отложенные шаги.

## 8. Что окно доказывает и что нет

Живое окно проверяет:

- реальный install/start/stop/uninstall через `adpi-cli` и их JSON-отчёты;
- привязку конвейера (`pipeline=attached`, `state=running`, `applied=true`)
  и рост `pipeline.packets`+`pipeline.direct` между сэмплами (рост необходим,
  но не доказывает, что его создал зонд);
- один реальный probe в job object без оставшихся процессов;
- возврат WinDivert в журналированное состояние: чужой драйвер — start/stop
  без удаления чужих файлов; window-created служба при базлайне `Absent` —
  stop+delete после проверки пути образа;
- pass-артефакт только после завершённой очистки.

Окно не доказывает:

- обход конкретного DPI у провайдера;
- корректность на пользовательском трафике;
- отсутствие BSOD при длительной нагрузке (для этого нужен реальный soak;
  mock synthetic accounting его не заменяет).

Browser A/B не заменяет packet-level проверки. Если окно не согласовано,
выполняется только mock synthetic accounting; driver-level performance/soak gate
остаётся открытым.
