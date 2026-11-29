# Security review — AdaptiveDPI

Дата: 2026-11-29
Статус: **PARTIAL / BLOCKED — это не release approval**.
Scope: Task 16 (security review, packaging, release gates) на базовом коммите
ba7e57d и на fix-round коммитах
"fix(release): make manifest and rollback gates fail closed" (c582f21) и
"fix(release): accept unordered manifests and close rollback edges".
Проверенный код закреплён за 2e225a501a229d03f2b626b0e4e9261e424ec4b8;
диапазон ревью: ba7e57d..2e225a5 (review-ba7e57d..2e225a5.diff). Следующий
evidence-коммит "docs(release): align final audit evidence and diagnostics" не
меняет ни одно проверенное решение или gate: он правит документацию и добавляет
обёртку диагностики для adpi-cli config validate (перехват stderr), поведение при
валидной конфигурации остаётся прежним. Reviewed code остаётся 2e225a5.
Код обновления Task 15 на коммите 5cc5edb (ветка Task 15, в дерево Task 16
не влит) — его схема сверена по исходникам. Проверены scripts/release.ps1,
scripts/validate-release-manifest.ps1, scripts/rollback-restore.ps1, тесты
scripts/tests/*.ps1, документация installer/, docs/release-checklist.md,
docs/rollback.md.
Не проверялись: реальный WinDivert, SCM-служба, named pipe/DACL, браузерный baseline,
подпись релиза, HTTPS-клиент, установщик.

## Как проверялось

Independent audit Task 1–16, волна D, задача 16. Проверенный диапазон:

- e2e9c4070c50ca0eac030dfb8755066a974af08c..ba7e57d (исходный review).
- ba7e57d..2e225a5 — повторный review Task 16, fix round 2 и 3
  (review-ba7e57d..2e225a5.diff).
- Updater Task 15: 33a81cb, 7464caf, 5cc5edb; финальный review — 5cc5edb.
- BLOCKED: в рабочем дереве Task 16 кода updater ещё нет, поэтому его поведение
  проверялось по исходникам ветки Task 15, а не исполнением в этой ветке.

Команды review:

    git diff --stat e2e9c40..ba7e57d
    git diff --stat ba7e57d..2e225a5
    git diff ba7e57d..2e225a5 -- scripts docs installer
    git -C ..\task-15 show 5cc5edb:crates/adpi-service/src/update.rs
    git -C ..\task-15 show 5cc5edb:crates/adpi-cli/src/commands/update.rs
    git diff --check

Команды проверки исправлений Task 16 (fix round 2):

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -SelfTest
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-provenance.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/rollback-restore.test.ps1
    powershell -NoProfile -Command "$e = $null; [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path 'scripts/release.ps1'), [ref]$null, [ref]$e) | Out-Null; if ($e) { $e; exit 1 }"
    (то же для validate-release-manifest.ps1, rollback-restore.ps1 и обоих тестов)
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo build --release --workspace --locked --target x86_64-pc-windows-gnu
    cargo metadata --offline --format-version 1 > $null
    git diff --check

## Реализовано и проверено

| Область | Статус | Evidence |
|---|---|---|
| release.json (ReleaseMetadata) | implemented, unsigned | scripts/release.ps1; схема version/channel/assets/checksums/attestation; валидатор и 23 case-sensitive shape-check |
| Точное соответствие схеме Task 15 | implemented | case-sensitive top-level/nested keys, channel и asset names; size — строго u64 (float, строка, минус, exponent отклоняются); проверено self-test и отдельными прогонами |
| Плоские asset names | implemented | service.toml/domains.toml/strategies.toml кладутся в корень dist; validator запрещает пути, включая обратный слэш, и требует точное имя |
| Asset URL schema | implemented | только https://github.com/RomaFka28/AdaptiveDPI/releases/download/vX.Y.Z/<name> |
| Проверка конфигурации перед упаковкой | implemented | adpi-cli.exe config validate config |
| Provenance release.ps1 | implemented, fail-closed | origin pinned на RomaFka28/AdaptiveDPI; origin/main обязателен; локальная main == origin/main либо detached HEAD — ровно тег vX.Y.Z и предок origin/main; shallow-клон и отсутствующий origin/main отклоняются; 14 temp-repo тестов |
| Актуальность упакованных exe | implemented | набор для dist берётся из compiler-artifact сообщений cargo с --message-format=json; stale exe (например, adpi-service.exe от старой сборки) отклоняется |
| Очистка partial dist | implemented | удаляется только каталог, созданный этим запуском (New-Item без -Force); ошибка очистки выводится warning и не маскирует исходную ошибку |
| rollback-restore.ps1 | implemented | восстанавливает только файлы, записанные в .update-backup/<target>/; удаляет только явные -NewFiles; отсутствие файла в backup никогда не означает удаление; пустой backup допустим только с явным -NewFiles; 13 fake-root тестов |
| -RequireSigned | fail-closed, BLOCKED | всегда отклоняет: криптографическая проверка подписи не реализована, placeholder и произвольный текст не считаются подписью |
| Обновление (Task 15) | implemented в ветке Task 15, не в дереве Task 16 | update.rs: manifest, checksums, attestation, staging, install root, lock, rollback, config schema |
| Rollback-документ | updated | docs/rollback.md использует реальные .update-backup/<version>/... и install.json |
| Публикация | disabled | release.ps1 -Publish всегда бросает; манифест содержит placeholder подписи; -RequireSigned не может быть пройден |

## Текущая поверхность атаки обновления

- Манифест и assets принимаются только по HTTPS и только с github.com или
  objects.githubusercontent.com; для github.com путь обязан начинаться с
  /RomaFka28/AdaptiveDPI/releases/download/. URL с userinfo отклоняется.
- Имена assets плоские и ограничены adpi-cli.exe, adpi-service.exe, strategies.toml,
  service.toml, domains.toml. Пути, DLL/SYS, WinDivert и чужие exe отклоняются до
  скачивания.
- Каждый asset обязан иметь checksum, а attestation — покрывать ровно тот же набор
  с теми же SHA-256. Размеры ограничены: манифест 256 KiB, asset 32 MiB.
- Проверенные дайджесты хранятся в памяти плана; staged.json и staged-каталог
  считаются недоверенными. Повторная проверка выполняется при установке.
- Установка не исполняет содержимое релиза: только копирование собственных файлов в
  плоский install root, backup в .update-backup/<version>/ и запись install.json.
- Staging обязан находиться внутри install root; один updater на root защищён
  create-new lock-файлом .update.lock.
- Конфигурация из релиза проверяется по активной схеме до установки; несовпадение
  SCHEMA_VERSION отклоняет релиз.
- Остаточный риск: подпись не проверяется по-настоящему (валидатор проверяет
  только форму и -RequireSigned всегда отклоняет), HTTPS-клиента в бинарнике нет,
  ACL/владелец install root не проверяются, backup можно подменить локально,
  offline rollback не знает, какие файлы установка создала заново, поэтому удаляет
  только явно перечисленные, установщик и service SCM отсутствуют.
- Provenance ограничен локальным состоянием: refs/remotes/origin/main можно
  подделать через git update-ref или оставить устаревшим, а release.ps1 не ходит
  в сеть и не сверяет remote. Проверка равенства/ancestry — вспомогательный gate;
  финальная гарантия — protected main на GitHub и сборка релиза в CI по тегу.

## Independent audit: findings I1–I4

- I1 (manifest): release.json отсутствовал, формат не соответствовал Task 15.
  Исправлено: генерация ReleaseMetadata-совместимого release.json с плоскими именами,
  checksums и встроенной attestation; добавлен
  scripts/validate-release-manifest.ps1 с self-test на 23 проверки формы:
  19 отклоняемых нарушений схемы, порядок элементов и fail-closed -RequireSigned.
- I2 (security review): документ описывал устаревшее состояние и не содержал
  реализованного updater, поверхности атаки, SHA и команд. Исправлено этой ревизией.
- I3 (status): Task 16 нельзя закрывать без installer. Статус остаётся
  PARTIAL/BLOCKED; installer, manifest signing и release signing перечислены как
  блокеры здесь и в release checklist; никакого installer completion не заявлено.
- I4 (provenance): скрипт не сверял Version с Cargo.toml, требовал локальную main и
  мог создать впечатление remote protection. Исправлено: сверка с
  [workspace.package] version, tag == vVersion, поддержка чистого detached tagged
  checkout для CI, явное указание, что локальное имя ветки не доказывает защиту
  remote; конфиги валидируются до упаковки, partial dist удаляется при сбое.

Дополнительно в предыдущем fix round (ba7e57d): rollback/checklist привязаны к
реальным путям .update-backup/install.json; удалено несуществующее состояние GitHub
withdrawn; добавлены blocked gates для WinDivert publisher/hash trust anchor и LGPL
notice/source offer; исправлена формулировка WinDivert-политики в README.

## Fix round 2: findings R1–R6

Повторный review нашёл шесть Important-проблем; все исправлены в этом коммите.

- R1 (ложное «подписано»): -RequireSigned пропускал любой текст, кроме
  placeholder. Теперь переключатель fail-closed: он отклоняет любой манифест с
  сообщением "cryptographic signature verification is not implemented" и никогда
  не трактует attestation.signature как доказательство. В обычном режиме
  произвольный текст даёт warning «unverified text». Self-test проверяет оба
  случая. Checklist больше не обещает проверенную подпись.
- R2 (расхождение со схемой Task 15): сравнения были регистронезависимыми
  (-ne/-notcontains), size приводился через [long] и принимал строки/float, а
  проверка обратного слэша искала два символа. Теперь точные -ceq/-cne,
  -cnotcontains, ordinal-сортировка ключей, строгий u64-тип (Int32/Int64/UInt*,
  без Decimal/Double/string/bool), исправлен Contains('\'). Актуально: Task 15
  serde использует deny_unknown_fields, ReleaseChannel::parse сравнивает строку
  побайтно, classify_asset — точное имя, size: u64.
- R3 (rollback удалял лишнее): прежний скрипт удалял любой собственный файл,
  отсутствующий в backup, хотя backup содержит только файлы, существовавшие до
  обновления. Новый scripts/rollback-restore.ps1 требует явный -BackupVersion,
  восстанавливает ровно записанные файлы, удаляет только явные -NewFiles (и
  отвергает пути, чужие имена и имена из backup), не угадывает previous version.
  Fake-root тест проверяет, что неотмеченный файл и windivert.dll остаются.
- R4 (provenance): принималась любая локальная main и любой detached тег.
  Теперь origin обязан указывать на RomaFka28/AdaptiveDPI, origin/main обязан
  существовать, shallow-клон отклоняется, локальная main должна совпадать с
  origin/main, а detached HEAD — быть предком origin/main. Свежесть origin/main
  офлайн недоказуема: скрипт требует fetch и не притворяется, что проверил remote.
  Temp-repo тест покрывает pass/fail-ветки, включая future side-commit.
- R5 (stale exe): dist собирался из всех *.exe в target/release, поэтому старый
  adpi-service.exe мог попасть в релиз, хотя сервисный bin не собирается. Теперь
  набор артефактов берётся из cargo --message-format=json compiler-artifact;
  stale-файл с разрешённым именем — ошибка, а не молчаливая упаковка. В
  release-blocked.txt тогда было добавлено, что сервисный exe пока не
  поставляется; финальная очистка Task 16 заменила это утверждение описанием
  набора артефактов (см. ниже).
- R6 (dist cleanup): catch удалял dist с -Force и мог подменить исходную ошибку
  своей, а New-Item -Force позволял «усыновить» чужой каталог. Теперь каталог
  создаётся без -Force, удаляется только при $distCreated, ошибка очистки
  выводится как warning, исходное исключение перебрасывается сохранённым.

## Fix round 3: N2-sort и края rollback

- N2-sort (Important): Sort-Ordinal возвращает новый список, а результат
  отбрасывался через [void]. $assetNames оставался в порядке файла, тогда как
  $checksumNames и $subjectNames были отсортированы, поэтому валидный манифест
  Task 15 с неотсортированными assets или subjects ложно отклонялся. Теперь
  результат присваивается обратно. Self-test содержит случай с перемешанными
  assets, checksums и subjects; RED до исправления:
  "checksums must cover exactly the assets [...]; found [...]". Порядок в схеме
  Task 15 ни на что не влияет.
- Minors: checklist больше не требует невозможного прохода -RequireSigned
  (подпись — отдельный BLOCKED-пункт до появления verifier) и не противоречит
  себе по удалению опубликованного релиза; scope этого ревью закреплён за
  2e225a5; rollback допускает существующий пустой backup только вместе с явным
  -NewFiles (отсутствующая версия backup по-прежнему fail-closed). Добавлены
  тесты: имя из -NewFiles, которое есть в backup, восстанавливается, а не
  удаляется; отсутствующий backup не меняет файлы; пустой backup без -NewFiles
  отклоняется.
- Provenance-тесты: detached-потомок устаревшего origin/main отклоняется,
  отсутствующий origin remote даёт наше fail-closed сообщение, канонические
  git@ и ssh URL проходят. Этот набор нашёл ещё один stderr-дефект: падение git
  (например, "No such remote") под ErrorActionPreference = Stop превращалось в
  NativeCommandError и подменяло сообщение. Теперь все git-вызовы идут через
  Invoke-Git с подавлением stderr и явным exit code.

- Evidence-коммит (после 2e225a5): "docs(release): align final audit evidence
  and diagnostics" фиксирует scope и счётчики и переводит adpi-cli config validate
  на обёртку с перехватом stderr, чтобы NativeCommandError не подменял сообщение
  "Configuration validation failed ...". Проверенный код остаётся 2e225a5.

Проверки fix round 2–3: валидатор self-test — 23 shape-check; provenance temp-repo —
14/14; rollback fake-root — 13/13; синтаксис всех пяти скриптов через
Parser::ParseFile; cargo fmt/clippy/test/build/metadata и git diff --check — зелёные.

Дополнительно выполнен ручной end-to-end прогон release.ps1 в одноразовом
репозитории (копия дерева, origin/main = HEAD, тег v0.1.0):

- успешный прогон: provenance verified, собран GNU release, dist содержит
  adpi-cli.exe, три конфига, release.json, checksums.txt, release-blocked.txt;
  adpi-service.exe не упакован; манифест прошёл валидатор (unsigned placeholder);
- подложенный stale adpi-service.exe: прогон падает с "Stale build output", dist
  не создаётся;
- заранее существующий dist чужого происхождения: прогон падает с "Dist directory
  already exists", файлы в нём не тронуты;
- подменённый валидатор (сбой после создания dist): partial dist удалён, наружу
  вышла исходная ошибка валидатора, а не ошибка очистки.

Этот прогон нашёл и закрыл ещё один дефект: при $ErrorActionPreference = 'Stop'
прогресс cargo в stderr превращался в NativeCommandError и валил release.ps1 до
конца сборки. Теперь cargo запускается через Start-Process с раздельными
redirect-файлами, поэтому stderr больше не попадает в error stream PowerShell.

## Финальная очистка Task 16

- Утверждения «adpi-service.exe пока не является bin-целью» и «релиз содержит
  adpi-cli.exe и конфиги» противоречили политике упаковки: dist собирается из
  compiler-artifact сообщений cargo, а исполняемые имена ограничены adpi-cli.exe
  (обязателен) и adpi-service.exe. Формулировка release-blocked.txt и checklist
  заменена описанием набора артефактов; в дереве Task 16 bin-цели сервиса ещё
  нет, после объединения с Task 11 adpi-service.exe пакуется тем же кодом.
- Добавлен scripts/tests/release-blocked.test.ps1: static AST-проверка allowed set
  (оба exe и три конфига), источника набора (compiler-artifact) и текста notice
  (нет утверждений об отсутствии сервисного бинарника, все открытые gates
  сохранены). RED до правки: "blocked notice still contains a claim matching
  'not a built target'".

## Границы и blockers

| Gate | Статус | Что отсутствует |
|---|---|---|
| Installer | BLOCKED | реализация отсутствует; installer/README.md — только политика |
| Manifest signing | BLOCKED | только placeholder UNSIGNED-DO-NOT-PUBLISH; ключа и verifier нет; валидатор не проверяет подписи, -RequireSigned всегда отклоняет |
| HTTPS transport | BLOCKED | ReleaseTransport инъецируется; CLI не содержит HTTPS-клиента |
| Production trust | BLOCKED | AttestationTrust = FailClosedTrust, отклоняет любой релиз |
| WinDivert publisher/hash trust anchor | BLOCKED | нет pinned publisher thumbprint и SHA-256 официального пакета |
| LGPL notice/source offer | BLOCKED | notice и source offer для WinDivert не поставляются |
| Provenance freshness | LIMITATION | origin/main — локальный remote-tracking ref: подделывается (git update-ref) или устаревает, скрипт офлайн и не сверяет remote. Гарантия — protected main на GitHub и CI по тегу |
| Реальные runtime gates | BLOCKED | WinDivert, SCM service, named pipe DACL/impersonation, browser baseline, update/rollback в согласованном окне |

## Лицензии и драйвер

- Собственный код: MIT (LICENSE).
- WinDivert не коммитится, не переподписывается и не обновляется auto-updater.
- Установщик обязан скачивать официальный пакет только с официального сайта,
  проверять publisher и pinned SHA-256, а также поставлять LGPL notice и source
  offer. Ни одна из этих частей пока не реализована — gate BLOCKED.
- До реализации installer системные команды установки запрещены.

## Остаточные открытые вопросы

1. Реальный WinDivert runtime/GNU link и согласованное окно.
2. Browser A/B baseline.
3. Named pipe DACL и impersonation на реальном Windows.
4. Подпись релиза, pinned release key и attestation verifier; до этого
   -RequireSigned остаётся fail-closed и публикация запрещена.
5. Installer с проверкой publisher/hash и LGPL notice/source offer.
6. Update/rollback на реальной установке.
