# Security review — AdaptiveDPI

Дата: 2026-11-29
Статус: **PARTIAL / BLOCKED — это не release approval**.
Scope: Task 16 (security review, packaging, release gates) на коммите 987feba; код
обновления Task 15 на коммите 5cc5edb (ветка Task 15, в дерево Task 16 не влит);
скрипты scripts/release.ps1 и scripts/validate-release-manifest.ps1; документация
installer/, docs/release-checklist.md, docs/rollback.md.
Не проверялись: реальный WinDivert, SCM-служба, named pipe/DACL, браузерный baseline,
подпись релиза, HTTPS-клиент, установщик.

## Как проверялось

Independent audit Task 1–16, волна D, задача 16. Проверенный диапазон:

- e2e9c4070c50ca0eac030dfb8755066a974af08c..987feba88ff35cab2affe52194973ed355763aca
  (review-e2e9c40..987feba.diff).
- Updater Task 15: 33a81cb, 7464caf, 5cc5edb; финальный review — 5cc5edb.
- BLOCKED: в рабочем дереве Task 16 кода updater ещё нет, поэтому его поведение
  проверялось по исходникам ветки Task 15, а не исполнением в этой ветке.

Команды review:

    git diff --stat e2e9c40..987feba
    git diff e2e9c40..987feba -- scripts docs installer README.md
    git -C ..\task-15 show 5cc5edb:crates/adpi-service/src/update.rs
    git -C ..\task-15 show 5cc5edb:crates/adpi-cli/src/commands/update.rs
    git diff --check

Команды проверки исправлений Task 16:

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -SelfTest
    powershell -NoProfile -Command "$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path 'scripts/release.ps1'), [ref]$null, [ref]$errors) | Out-Null; if ($errors) { $errors; exit 1 }"
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo build --release --workspace --locked --target x86_64-pc-windows-gnu
    cargo metadata --offline --format-version 1 > $null
    git diff --check

## Реализовано и проверено

| Область | Статус | Evidence |
|---|---|---|
| release.json (ReleaseMetadata) | implemented, unsigned | scripts/release.ps1; схема version/channel/assets/checksums/attestation; валидатор и 12 shape-checks |
| Плоские asset names | implemented | service.toml/domains.toml/strategies.toml кладутся в корень dist; validator запрещает пути |
| Asset URL schema | implemented | только https://github.com/RomaFka28/AdaptiveDPI/releases/download/vX.Y.Z/<name> |
| Проверка конфигурации перед упаковкой | implemented | adpi-cli.exe config validate config |
| Provenance release.ps1 | implemented | Version == workspace Cargo.toml; tag == vVersion; clean tree; main или detached tagged CI checkout |
| Очистка partial dist | implemented | catch удаляет созданный dist при любой ошибке упаковки/валидации |
| Обновление (Task 15) | implemented в ветке Task 15, не в дереве Task 16 | update.rs: manifest, checksums, attestation, staging, install root, lock, rollback, config schema |
| Rollback-документ | updated | docs/rollback.md использует реальные .update-backup/<version>/... и install.json |
| Публикация | disabled | release.ps1 -Publish всегда бросает; манифест содержит placeholder подписи |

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
- Остаточный риск: подпись не проверяется по-настоящему, HTTPS-клиента в бинарнике
  нет, ACL/владелец install root не проверяются, backup можно подменить локально,
  установщик и service SCM отсутствуют.

## Independent audit: findings I1–I4

- I1 (manifest): release.json отсутствовал, формат не соответствовал Task 15.
  Исправлено: генерация ReleaseMetadata-совместимого release.json с плоскими именами,
  checksums и встроенной attestation; добавлен
  scripts/validate-release-manifest.ps1 с self-test на 12 нарушений схемы.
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

Дополнительно в этом fix round: rollback/checklist привязаны к реальным путям
.update-backup/install.json; удалено несуществующее состояние GitHub withdrawn;
добавлены blocked gates для WinDivert publisher/hash trust anchor и LGPL
notice/source offer; исправлена формулировка WinDivert-политики в README.

## Границы и blockers

| Gate | Статус | Что отсутствует |
|---|---|---|
| Installer | BLOCKED | реализация отсутствует; installer/README.md — только политика |
| Manifest signing | BLOCKED | только placeholder UNSIGNED-DO-NOT-PUBLISH; ключа и verifier нет |
| HTTPS transport | BLOCKED | ReleaseTransport инъецируется; CLI не содержит HTTPS-клиента |
| Production trust | BLOCKED | AttestationTrust = FailClosedTrust, отклоняет любой релиз |
| WinDivert publisher/hash trust anchor | BLOCKED | нет pinned publisher thumbprint и SHA-256 официального пакета |
| LGPL notice/source offer | BLOCKED | notice и source offer для WinDivert не поставляются |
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
4. Подпись релиза, pinned release key и attestation verifier.
5. Installer с проверкой publisher/hash и LGPL notice/source offer.
6. Update/rollback на реальной установке.
