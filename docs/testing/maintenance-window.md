# Maintenance window: реальный WinDivert

Документ фиксирует порядок единственного разрешённого сценария с реальным
драйвером. Пока окно не согласовано и не выполнено, все driver-level шаги имеют
статус **NOT RUN**, а не «пройдено».

## Текущий статус

Дата: 2026-11-29. Окно: **NOT APPROVED. NOT RUN.**

Причины, по которым окно сейчас невозможно даже при approval:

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

Эти шаги меняют рабочее дерево и выполняются заранее, не в окне:

```powershell
cargo build -p adpi-cli --locked --target x86_64-pc-windows-gnu
cargo build -p adpi-service --locked --target x86_64-pc-windows-gnu
cargo build -p adpi-window --locked
cargo test -p adpi-win --test filter
git diff --exit-code -- config/
```

`adpi-window` собирается **без** `--features live-mode`: live закрыт до
фазы 2, а release-сборка с этим feature отклоняется на этапе компиляции.
Бинарь запускается из discoverable checkout: корень репозитория ищется по
рабочему каталогу и по пути исполняемого файла; вне чекаута разбор
аргументов отказывает с exit 2. В журнал записываются путь к исполняемому `adpi-window.exe`, его SHA-256
и коммит: доказательством считается бинарь, который реально исполняется
в окне — подготовленный `live\bin\adpi-window.exe` (стейджинг
`C:\Program Files\AdaptiveDPI-window\bin`), а не промежуточный
`target\debug\adpi-window.exe` из шага сборки.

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

## 2.2 Проверка adpi-window preflight (скоуп 07:00 — только preflight)

Окно 07:00 запускает только стадию preflight бинаря `adpi-window`
(режим по умолчанию; `--mode live` отклоняется разбором аргументов с exit 2
до хеширования, staging, проверки elevation и любых вызовов — live закрыт до
фазы 2, двух чистых ревью и окна с присутствующим владельцем). Ручная
SCM-последовательность раздела 2 (`sc.exe query AdaptiveDPI` с ожиданием
отсутствия службы) для стадии preflight ЗАМЕНЕНА вызовом ниже и больше не
применяется: preflight требует ОТСУТСТВИЯ службы `AdaptiveDPI`
(существующая служба даёт `ready=false` и exit 6), а не её остановленного
состояния.

Точный вызов (флаг или переменная `ADPI_WINDOW_*`; конфликтующая пара —
ошибка; неизвестная переменная с префиксом `ADPI_WINDOW_` — ошибка;
`--probe-arg` повторяется, либо задаётся через `ADPI_WINDOW_PROBE_ARGS`
по одному аргументу на строку):

Команда выполняется из корня репозитория `C:\Users\Roman\Desktop\AdaptiveDPI`
(бинарь находит чекаут по рабочему каталогу), с явным путём к подготовленному
исполняемому файлу `C:\Users\Roman\Desktop\AdaptiveDPI\live\bin\adpi-window.exe`, а не
по PATH и не из `target\debug`. Штатный `live\run-window.ps1` запускает из
того же корня скопированный `C:\Program Files\AdaptiveDPI-window\bin\adpi-window.exe`.

```powershell
& 'C:\Users\Roman\Desktop\AdaptiveDPI\live\bin\adpi-window.exe' --mode preflight `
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
  --config-version <N> --filter-id <token> [--nonce <32 hex>]
```

Предусловие размещения пакета: `--binary` обязан быть именно
`<каталог --cli>/adpi-service.exe` (это файл, который копирует install), а
скрипт `--windivert-verifier` — обычным файлом под каталогом CLI;
`--windivert-verifier-root` обязан быть тем же каталогом CLI. Раскладка
пакета, собранная `scripts/release.ps1`, содержит `adpi-cli.exe`,
`adpi-service.exe`, три TOML-файла и `verify-windivert-package.ps1`
(скрипт включён в `release.json`, `checksums.txt` и attestation).
`adpi-window.exe` и тестовый helper `adpi-window-grandchild.exe` в релизный
набор `scripts/release.ps1` (dist) не входят — это утверждение относится
только к release asset set. Подготовленный живой пакет окна (`live\bin`,
стейджинг `C:\Program Files\AdaptiveDPI-window\bin`) содержит
`adpi-window.exe` и именно его запускает. Сам каталог пакета обязан находиться вне корней продукта
(`%ProgramFiles%\AdaptiveDPI`, `%ProgramData%\AdaptiveDPI`): размещение
пакета прямо в корне продукта делает `install_root_exists=true`,
`ready=false` и exit 6 (см. сборку и выбор пути в §2.1). Корни продукта до
окна обязаны оставаться отсутствующими — это предусловие preflight, а не
следствие установки.

Защита пакета обязательна для обоих видов сборки. Раскладки различаются —
«одинаковая плоская раскладка» здесь не утверждается:

- Ручная сборка (§2.1): плоская раскладка прямо в каталоге пакета
  (`adpi-cli.exe`, `adpi-service.exe`, три TOML,
  `verify-windivert-package.ps1` рядом с CLI); DACL применяется
  к самому каталогу пакета.
- Автоматический стейджинг `live\run-window.ps1`: дерево под
  `C:\Program Files\AdaptiveDPI-window\bin` (те же имена артефактов, но
  верификатор лежит в `bin\scripts\verify-windivert-package.ps1`); DACL
  применяется к родителю — `C:\Program Files\AdaptiveDPI-window`.
  `--cli` и `--windivert-verifier-root` указывают на `bin`,
  `--windivert-verifier` — на `bin\scripts\verify-windivert-package.ps1`;
  containment («скрипт — обычный файл под каталогом CLI») выполнено
  в обоих случаях.

Штатный путь — `live\run-window.ps1`: он автоматически собирает
пакет под `C:\Program Files\AdaptiveDPI-window`, сверяет SHA-256 каждого
артефакта и применяет защищённый DACL. Пакет, собранный вручную, защищается
шагами ниже явно, из elevated-оболочки.

Все шаги ниже выполняются из elevated-оболочки: создание каталога под
`C:\Program Files` и копирование файлов требуют прав администратора.
Каталог или копия, созданные из не-elevated оболочки, оставляют владельцем
оператора, и preflight отклоняет такой пакет с exit 3.

Создать каталог пакета строго под `C:\Program Files\AdaptiveDPI-window\<id>`
(не `%ProgramFiles%\AdaptiveDPI` и не `%ProgramData%\AdaptiveDPI`, см. §2.1;
`%ProgramData%` для пакета запрещён: у `BUILTIN\Users` там есть write-ACE,
поэтому Task 15 валидатор отклоняет такое размещение с exit 3). Разложить
плоскую раскладку: `adpi-cli.exe`, `adpi-service.exe`, три TOML
(`service.toml`, `domains.toml`, `strategies.toml`) и
`verify-windivert-package.ps1` — обычную копию скрипта из чекаута
(готовая «защищённая копия» отдельно не поставляется — защищает весь
каталог шаг ниже).

Затем, из elevated-оболочки, сначала передать владение Administrators:
`icacls` владельца не меняет, и без этого шага файлы, скопированные
оператором, остаются с владельцем-оператором — preflight даёт exit 3
от Task 15 валидатора. Код возврата обязан быть 0:

```powershell
icacls "<package dir>" /setowner *S-1-5-32-544 /T /C
```

И только затем снять наследование и оставить запись только
у SYSTEM и Administrators — та же DACL-команда, что выполняет
`live\run-window.ps1` при автоматическом стейджинге (цель отличается:
вручную — сам каталог пакета; wrapper — родитель
`C:\Program Files\AdaptiveDPI-window`, см. выше):

```powershell
icacls "<package dir>" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /T /C
```

Право задаётся plain `F` каждому объекту: флаги `OI`/`CI` на файлах
недействительны и после `/inheritance:r` оставляют файлы с пустым DACL.
`*S-1-5-18` — SYSTEM, `*S-1-5-32-544` — Administrators; SID указываются
буквально, а не локализованными именами. Ключ `/C` продолжает обработку
при ошибке отдельного объекта — итоговый код всё равно обязан быть 0,
а вывод просматривается целиком.

После применения, из той же elevated-оболочки, проверить владельца и
читаемость каждого объекта пакета: родителя
`C:\Program Files\AdaptiveDPI-window`, каталога CLI и
`verify-windivert-package.ps1` — обязательно, остальных
(`adpi-cli.exe`, `adpi-service.exe`, три TOML) — вместе с ними. Разрешённый
набор владельцев ровно такой: `S-1-5-18` (SYSTEM), `S-1-5-32-544`
(Administrators) и `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`
(TrustedInstaller). `S-1-5-19` (LOCAL SERVICE) в набор не входит, как и
любой другой SID. Сравнивать нужно переведённый SID через
`GetOwner([System.Security.Principal.SecurityIdentifier]).Value`, а не строку
`(Get-Acl <путь>).Owner`: последняя может быть локализованным именем.

```powershell
$allowed = @(
  'S-1-5-18',
  'S-1-5-32-544',
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)
$targets = @(
  'C:\Program Files\AdaptiveDPI-window',
  '<package dir>',
  '<package dir>\adpi-cli.exe',
  '<package dir>\adpi-service.exe',
  '<package dir>\service.toml',
  '<package dir>\domains.toml',
  '<package dir>\strategies.toml',
  '<package dir>\verify-windivert-package.ps1'
)
foreach ($p in $targets) {
  $sid = (Get-Acl -LiteralPath $p).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($allowed -notcontains $sid) { throw "unexpected owner $sid on $p" }
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    Get-FileHash -LiteralPath $p -Algorithm SHA256 | Out-Null
  }
}
```

Для wrapper-раскладки `<package dir>` — это
`C:\Program Files\AdaptiveDPI-window\bin`, а верификатор лежит в
`bin\scripts\verify-windivert-package.ps1`; родитель
`C:\Program Files\AdaptiveDPI-window` проверяется в обоих случаях. Затем
убедиться, что каждый файл читается (например, `Get-FileHash` каждого файла
возвращает SHA-256 без ошибок доступа). Объект с чужим владельцем или
нечитаемый объект означает сломанную защиту — пакет собирается заново,
preflight без этого шага не запускается.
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
пользовательском каталоге даёт именно `3`, а не `6`. Коды `5` (elevation)
и `4` (провал live-окна) в preflight-скопе недостижимы: live отдельно
требует elevation до любых побочных эффектов.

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
отчёт read-only пробы `CheckTokenMembership`; сам по себе он не является
условием готовности. Однако preflight против пакета, защищённого по §2.2
(DACL только у SYSTEM/Administrators/TrustedInstaller), ОБЯЗАН выполняться
из elevated-оболочки: не-elevated шелл не может прочитать хеши и ACL такого
пакета и получает exit 3 с причиной отказа в доступе, а не `ready=true`.
Утверждение «не-elevated тоже получает `ready=true` и exit 0» верно только
для пакета, который явно даёт `Users` право чтения; к описанному здесь
защищённому пакету оно не применяется. Live отдельно отказывает
не-elevated токену до любых побочных эффектов.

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

Действие владельца до 07:00: подготовить свежий пакет и прогнать один
настоящий preflight собранным бинарём против размещённого пакета окна,
записать exit-код и документ в журнал. Без этого шага окно не начинается.

Подготовка (до окна, из elevated-оболочки, из корня репозитория
`C:\Users\Roman\Desktop\AdaptiveDPI`) — точный вызов, где `<reviewed HEAD>` —
тот же 40-hex коммит, против которого выполняется свежий прогон:

```powershell
.\live\prepare-preflight.ps1 -Commit <reviewed HEAD> -Build
```

Перед прогоном обязательная проверка: `commit` в манифесте равен
reviewed HEAD, а подготовленный `adpi-window.exe` — свежей сборке.

```powershell
$head = '<reviewed HEAD>'
$m = Get-Content -LiteralPath 'live\bin\hashes.json' -Raw | ConvertFrom-Json
if ($m.commit -ne $head) { throw "hashes.json commit $($m.commit) != $head" }
$staged = (Get-FileHash -LiteralPath 'live\bin\adpi-window.exe' -Algorithm SHA256).Hash.ToLowerInvariant()
if ($staged -ne $m.files.'adpi-window.exe') { throw 'staged adpi-window.exe != fresh build pin' }
```

`prepare-preflight.ps1 -Build` собирает бинарь, копирует его в `live\bin` и
пишет хеш скопированного файла в `hashes.json`; поэтому совпадение хеша
`live\bin\adpi-window.exe` с записью `files.'adpi-window.exe'` и есть проверка,
что будет запущена свежая сборка. Любое расхождение блокирует прогон.

Привязка зафиксированного доказательства: записанные passing preflight
(`passed: preflight exit 0`) в журнале `live\last-run.log` — прогоны
`2026-12-01T00:08:17.9506901Z` и `2026-12-01T00:11:29.6151586Z` UTC;
локальные 07:08/07:11 — это те же два прогона. Они привязаны к коммиту
`c9ba624` и бинарю с хешем `de7944f6...` (`live\bin\hashes.json`), а не
к рецензированному HEAD. `live\last-run.json` хранит только последний
прогон (`started_at_utc` `2026-12-01T00:11:29.6151586Z`, `finished_at_utc`
`2026-12-01T00:11:30.0392401Z`). Утверждать, что этот прогон доказывает
HEAD, запрещено. Свежий preflight против слитого/рецензированного HEAD
(свежая сборка, обновление `live\bin`, перезапуск) выполняется заново на
следующей owner-present elevated-сессии; до неё окно по-прежнему не
начинается.

## 3. Порядок окна (только фаза 2, НЕ выполняется в скоупе 07:00)

Раздел описывает будущий живой прогон после двух чистых ревью фазы 2 и окна с
присутствующим владельцем. В текущем preflight-only скоупе шаги 1–9 НЕ
выполняются: `--mode live` отклоняется разбором аргументов с exit 2 до любых
побочных эффектов.

Все времена — UTC. Каждый шаг записывается в журнал: время, команда, результат.

1. **T0.** Записать UTC, вывод pre-window проверок, состояние zapret.
2. **Пауза zapret.** Выполнить только подтверждённую владельцем команду
   `<PAUSE_COMMAND>`. Типовая форма для службы — `sc.exe stop <ZAPRET_SERVICE>`,
   для процесса — `taskkill /IM <ZAPRET_PROCESS> /T`. Имена и способ не
   угадываются: неверная команда может остановить чужой компонент.
3. **Подтвердить паузу.** `sc.exe query <ZAPRET_SERVICE>` или
   `tasklist | findstr /I "<ZAPRET_PROCESS>"` — компонент остановлен.
4. **Сетевой контроль.** `ping -n 4 1.1.1.1` и HTTPS-команда из раздела 2.
   Два отказа подряд — rollback, окно прекращается.
5. **Запуск AdaptiveDPI.** Установка службы выполняется только по отдельному
   разрешению владельца: `adpi-cli.exe install` из каталога portable-пакета.
   Без установленной службы или без approval шаг BLOCKED: `sc.exe start`
   вернёт ошибку «служба не установлена». После установки —
   `adpi-cli.exe start` или `sc.exe start AdaptiveDPI`, затем проверка IPC
   заранее собранным бинарём:
   `target\x86_64-pc-windows-gnu\debug\adpi-cli.exe status`. CLI использует
   реальный pipe-транспорт; ошибка owner SID, `transport_closed` или отказ
   доступа остаются BLOCKED, а не успехом: без рабочего IPC окно не
   продолжается.
6. **Синтетический тест.** Отдельный тестовый процесс (не служба) открывает
   test-only фильтр из раздела 4 и генерирует TCP-трафик на
   `127.0.0.1:<TEST_PORT>`. Проверяется, что пакеты доходят, а адаптер не
   теряет их и не мутирует чужие.
7. **Stop/kill.** Остановить тестовый процесс, закрыть handle, повторить
   сетевой контроль. Сеть обязана остаться рабочей. Записать PID; после
   `taskkill` проверить, что процесс исчез:
   `tasklist /FI "PID eq <PID>"` (или `Get-Process -Id <PID>` с ошибкой
   «не найден»).
8. **Queue overflow.** Заполнить очередь синтетикой до предела; overflow
   обязан уйти direct. В mock это уже покрыто тестом
   `queue_limit_reinjects_the_overflow_packet_direct`.
9. **Invalid config.** Подать заведомо неверную конфигурацию из временного
   каталога через `adpi-cli.exe config apply <dir>`. CLI проверяет TOML
   локально до IPC: неверный кандидат завершается exit 2 и `invalid_config`,
   до службы не доходит, активный снимок не меняется и в
   `%ProgramData%\AdaptiveDPI` ничего не пишется. Отказ службы
   (`invalid_config`, `config_unreadable`) относится к кандидату, который
   дошёл до IPC, например если файлы изменились между локальной проверкой и
   применением; активный снимок FileConfigStore сохраняется и в этом случае.
   `active.toml` — last-known-good: если он существует и валиден, служба
   стартует по нему, даже когда source TOML повреждены. Поэтому старт службы с
   испорченными source TOML сам по себе не доказывает отказ; проверять нужно
   версию активного снимка и ответ `config apply`.
10. **Остановка.** `sc.exe stop AdaptiveDPI`, дождаться `STOPPED`.
11. **Восстановление zapret.** Выполнить `<RESTORE_COMMAND>` и подтвердить
    состояние.
12. **Post-check** из раздела 7, записать T1.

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

Production-фильтр не меняется. Для текущего `config/service.toml` он равен:

```text
ip and tcp and ((outbound and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor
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

Выполняется без дополнительных согласований, в этом порядке:

1. `sc.exe stop AdaptiveDPI` (если служба запущена).
2. Остановить тестовый процесс по PID из журнала:
   `taskkill /PID <PID> /T /F`.
3. Проверить, что тестовый процесс и его фильтр действительно убраны:
   `tasklist /FI "PID eq <PID>"` не показывает процесс, а журнал тестового
   процесса содержит строку о закрытии handle (`WinDivertClose`).
   `sc.exe query WinDivert` совпадает с pre-window: лишней загрузки драйвера не
   осталось. Живой процесс или незакрытый handle — незавершённый rollback:
   повторить `taskkill /PID <PID> /T /F` и проверить снова.
4. Выполнить `<RESTORE_COMMAND>` для zapret.
5. `sc.exe query <ZAPRET_SERVICE>` — компонент снова работает.
6. `ping -n 4 1.1.1.1` и HTTPS-проверка — сеть восстановлена.
7. Убедиться, что production-фильтр не изменён: `git diff --exit-code -- config/`
   не показывает изменений, а текущая строка фильтра совпадает с записанной в
   журнале до окна. Внутри окна `cargo test` и `cargo build` не запускаются.
8. Записать T1 UTC, сработавший порог и выполненные команды.

Во время rollback запрещено: удалять драйвер WinDivert без отдельного разрешения,
перезагружать машину, менять DNS/маршруты/registry/firewall, отключать Defender
или Secure Boot, удалять конфигурацию zapret.

## 7. Post-check

- `sc.exe query AdaptiveDPI` — `STOPPED`, автозапуск не включён.
- `sc.exe query WinDivert` — состояние совпадает с pre-window.
- Тестового процесса нет: `tasklist /FI "PID eq <PID>"` пуст, handle/filter
  закрыт (строка `WinDivertClose` в журнале теста), лишних фильтров не осталось.
- `ping` и HTTPS проходят, записано время.
- `git status --short` — без изменений `config/` и без новых бинарных файлов.
- В журнале есть `window_id`, T0, T1, все контрольные точки, PID тестового
  процесса и порт.
- В отчёте отдельно перечислены выполненные, пропущенные и отложенные шаги.

## 8. Что окно доказывает и что нет

Окно с синтетическим loopback-трафиком проверяет:

- фильтр открывается и закрывается, handle не утекает;
- stop/kill не оставляет сеть без связи;
- overflow уходит direct;
- неверная конфигурация не активируется.

Окно не доказывает:

- обход конкретного DPI у провайдера;
- корректность на пользовательском трафике;
- отсутствие BSOD при длительной нагрузке (для этого нужен реальный soak;
  mock synthetic accounting его не заменяет).

Browser A/B не заменяет packet-level проверки. Если окно не согласовано,
выполняется только mock synthetic accounting; driver-level performance/soak gate
остаётся открытым.
