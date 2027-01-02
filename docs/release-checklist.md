# Release checklist — AdaptiveDPI

Релиз создаётся только из protected main по подтверждённому тегу. Агент не
публикует релиз самостоятельно. Publication в scripts/release.ps1 отключена
безусловно (-Publish бросает), пока не закрыты все gates ниже.

## Текущий статус

Версия **1.1.1** подготовлена к публикации по тегу `v1.1.1` после прохождения
финальных гейтов (тег и GitHub Release ещё не опубликованы; отдельное живое
WinDivert-окно для v1.1.1 не выполнялось). Состояние проекта и известные
ограничения описаны в [docs/status.md](status.md).

Сборка релизов, P-256 подпись (`ADPI_RELEASE_SIGNING_KEY`) и публикация
GitHub Release автоматизированы в `.github/workflows/release.yml` по тегам
`v*.*.*` (и `workflow_dispatch`), тогда как локальный флаг `-Publish` в
`scripts/release.ps1` остаётся выключенным.

Ниже приведены исторические заметки по прохождению release gates и чеклист для
подготовки следующих выпусков.

На 2026-12-05 main = 1f5162a (PR #6, M0–M9 слиты squash-мёржем), GitHub CI
на PR и на main — 7/7 зелёных. Live-окна выполнены 2026-12-01 (install/start/
attached/stop/uninstall) и 2026-12-05: пакет пересобран и переустановлен,
браузер открывает YouTube (страницы и видео), x.com (лента) и discord.com
(вход и QR); GitHub не фильтруется. Открыты: soak, аварийный stop/kill,
cross-user ACL, формальный control-site A/B, release key и публикация.

Task 8: **VERIFIER IMPLEMENTED / LIVE GATE BLOCKED**. Trust anchor зафиксирован,
fail-closed verifier локального пакета и 36 детерминированных тестов зелёные.
Реальный архив 2.2.2-A проверен локально с подготовленным install root (exit 0,
JSON в evidence); установка и загрузка драйвера выполнены в окне
live-20261201200724 (кандидат 3c74a12).

Task 16: **PARTIAL / BLOCKED**. P-256 verifier (ECDSA P-256/SHA-256) и
ограниченный WinHTTP transport с одним проверенным redirect на
objects.githubusercontent.com подготовлены и покрыты тестами; подготовка
unsigned-манифеста реализована и проверяется; control-plane
install/start/stop/uninstall существуют. Production installer подключает
локальный Task 8 verifier: официальный ZIP полностью проверяется в protected
staging до первой записи в install/data root или service, затем immutable-пакет
ставится без загрузки драйвера. Update dispatch подключён (2026-12-06), `PINNED_RELEASE_PUBLIC_KEY` содержит
публичный ключ владельца, подпись проверяется CNG. Пакет ещё не подписан, а
публикация отключена: остаются custody, подпись и owner approval. Downloader,
подпись релиза, LGPL release-поставка, реальный admin/live gate и loopback
self-test остаются заблокированы; production trust реализован и проверяется
закреплённым ключом.

## Ритуал ключа (owner)

Порядок для владельца; агент не генерирует и не хранит release-ключ.

В текущей сборке ключ **уже закреплён** (отпечаток ниже), поэтому шаги 1–4
нужны только для ротации ключа; шаг 4 (подготовка и подпись) выполняется для
каждого релиза. При ротации константу `PINNED_RELEASE_PUBLIC_KEY` заменяют
новым public hex, иначе подписанный новым ключом релиз будет отвергнут
fail-closed.

Отпечаток закреплённого ключа (uncompressed P-256):
`04 70 b6 65 4d f8 e7 38 cf a9 2b 11 e8 7b 1b 6a 27 1e 3b cf 50 2f e3 a3 5b a4 20 5a bf 93 4b 1f 9f 92 c4 5b 07 77 4d da e1 40 a3 fb fe 86 2d a1 d8 be 1e e6 86 db 30 22 97 4a 87 d0 57 66 1c 66 0c`

1. Только для ротации — сгенерировать новую пару (P-256) в отдельный каталог:

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-keygen.ps1 -OutDirectory D:\adpi-release-key

   Скрипт печатает публичный ключ (130 hex-символов, начинается с `04`) и
   создаёт `adpi-release-key.pem` + `adpi-release-key.pub.txt`. Существующие
   файлы не перезаписываются.
2. Перенести `.pem` на зашифрованный носитель и удалить локальную копию.
   Приватный ключ не коммитится и не передаётся агенту; `.gitignore` уже
   отвергает `*.pem`.
3. Публичный hex уже лежит рядом с ключом в `adpi-release-key.pub.txt`.
   Пиннинг в `crates/adpi-cli/src/commands/update.rs`
   (`PINNED_RELEASE_PUBLIC_KEY`) уже выполнен вместе с подключением update
   dispatch (2026-12-06): ключ владельца закреплён в исходниках, `adpi update`
   проверяет подпись и управляет службой через SCM.
4. Подготовить и подписать выпуск. Для сборки нужен официальный WinDivert ZIP:
   задайте `ADPI_WINDIVERT_PACKAGE` или передайте `-WinDivertPackage <путь>`
   в `release.ps1` (размер и SHA-256 сверяются с `installer/windivert-trust.json`):

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Version X.Y.Z
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-sign.ps1 -DistDirectory dist/X.Y.Z -KeyPath D:\adpi-release-key\adpi-release-key.pem

   `release-sign.ps1` собирает те же канонические байты, что проверяет
   Rust-верификатор (`adaptivedpi-attestation-v1`), подписывает SHA-256
   ECDSA P-256 в формате R||S и сам проверяет подпись перед записью.
5. Опубликовать вручную: GitHub → Releases → Draft a new release → тег
   `vX.Y.Z` → приложить файлы из `dist/X.Y.Z` (включая `AdaptiveDPI-Setup.exe`,
   `release.json`, `checksums.txt` — без локального `release-blocked.txt`) → Publish.

`-Publish` в `scripts/release.ps1` остаётся выключенным; автоматизированная
сборка, P-256 подпись (`ADPI_RELEASE_SIGNING_KEY`) и публикация GitHub Release по
тегам `v*.*.*` выполняются в `.github/workflows/release.yml`. Подпись снимает
блокер «release key», но не остальные пункты чеклиста (downloader,
admin/live/loopback, soak).

## Code / CI

- [ ] Все Phase 0–3 задач merged через PR.
- [ ] fmt, clippy -D warnings, test и GNU build зелёные.
- [ ] PowerShell-скрипты проверены: self-test валидатора, temp-repo тест
      provenance, fake-root тест rollback и static-тест release-blocked.txt.
- [ ] Нет открытых Critical/Important. Для каждого прохода зафиксированы среда, модель, уровень и сессия по [матрице Codex и Antigravity](development-workflow.md#2-roles-and-agent-architecture). Независимость ревью и обязательные гейты подтверждены.
- [ ] README, docs/spec, CLI help и меню `adpi-setup` (`[8]`/`[9]`/`[S]` Настройки) соответствуют реализации (`diagnose --suite`, `calibrate [--apply|--ask-apply]`, ортогональные профили `strategies.toml`, включённый профиль `tls_fake_autottl` и логика `auto_ttl`).
- [ ] Совместимость обновления до v1.1.1: прямой переход с v1.0.6 через `AdaptiveDPI-Setup.exe` с сохранением существующих TOML, переход с v1.1.0 через встроенный updater с включённым профилем `tls_fake_autottl`. Проверить `SCHEMA_VERSION = 1`, `PROTOCOL_VERSION = 2` и сохранение `strategy_candidates[0]` при обновлении через updater.

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo build --release --workspace --locked --target x86_64-pc-windows-gnu
    cargo metadata --offline --format-version 1 > $null
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -SelfTest
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-provenance.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-blocked.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/rollback-restore.test.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/windivert-trust.test.ps1

## Live / driver

- [x] Browser baseline Discord/YouTube/X/GitHub — проверен 2026-12-05 (YouTube,
      x.com, discord.com открываются; GitHub без обхода). Формальный
      control-site A/B остаётся открытым.
- [ ] Mock/replay suite подтверждает unknown/malformed direct и отсутствие UDP-мутаций.
- [x] Согласованное WinDivert-окно выполнено с rollback (2026-12-01 и 2026-12-05).
- [ ] Lifecycle-приёмка кандидата (Clean + Upgrade + перезагрузка + удаление) — живое окно на основной машине по `docs/quality/lifecycle-contract.md`. VM не используются (решение 2026-12-22).
- [ ] Fail-open подтверждён на stop/kill/overflow/invalid config.
- [ ] Soak/performance отчёт принят.

Окно обслуживания выполнено (см. «Текущий статус»); fail-open на stop/kill и soak/performance по-прежнему BLOCKED.

## Packaging / manifest

- [ ] Версия в Cargo.toml совпадает с тегом vX.Y.Z и release.ps1.
- [ ] Provenance: origin = github.com/RomaFka28/AdaptiveDPI, origin/main получен
      fetch, и либо локальная main совпадает с origin/main, либо HEAD detached
      ровно на теге vX.Y.Z и его коммит — предок origin/main. Отсутствующий
      origin/main и shallow-клон отклоняются; сеть скрипт не проверяет, поэтому
      перед запуском обязателен git fetch. Локальный refs/remotes/origin/main
      можно подделать (git update-ref) или оставить устаревшим: это
      вспомогательный gate, финальная гарантия — protected main и сборка релиза
      в CI по тегу.
- [ ] Дерево чистое, включая untracked files; тег ровно vX.Y.Z на HEAD.
- [ ] Конфигурация провалидирована до упаковки.
- [ ] Пакуются только артефакты текущего cargo build: stale exe, включая
      adpi-service.exe от старой сборки, отклоняется, а не упаковывается.
      Исполняемые имена ограничены adpi-cli.exe (обязателен) и adpi-service.exe,
      набор берётся из compiler-artifact сообщений cargo; к нему добавляются
      service.toml, domains.toml и strategies.toml, а также
      scripts/verify-windivert-package.ps1 как flat asset (verify-windivert-package.ps1
      в release.json/checksums.txt/attestation и в allowlist validate-release-manifest.ps1).
- [ ] release.json собран и проверен валидатором.
- [ ] docs/release-notes.md заполнен под эту версию, а не оставлен шаблоном:
      версия, дата, commit/tag, изменения, проверки, известные ограничения;
      плейсхолдеры шаблона не остались.
- [ ] Partial dist не остался после сбоя: удаляется только каталог, созданный
      этим запуском, а ошибка очистки не подменяет исходную ошибку упаковки.

Для полной сборки `ADPI_WINDIVERT_PACKAGE` (или `-WinDivertPackage <путь>`)
обязан указывать официальный WinDivert ZIP.

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Version X.Y.Z -CheckOnly
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Version X.Y.Z
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -Path dist/X.Y.Z/release.json -AssetDirectory dist/X.Y.Z
    Select-String -Path docs/release-notes.md -Pattern '<!-- vX.Y.Z -->|<!-- YYYY-MM-DD -->|<!-- SHA / vX.Y.Z -->'

Локальное имя ветки main не доказывает remote protection. Скрипт проверяет, что
локальный checkout совпадает с полученным origin/main (или что detached-коммит
является его предком), но сама защита ветки остаётся свойством remote/CI. Этот
локальный ref можно подделать (git update-ref) или оставить устаревшим; скрипт не
ходит в сеть, поэтому provenance — вспомогательный gate, а финальная гарантия —
protected main и сборка релиза в CI по тегу.

- [ ] release.json подписан и проверен криптографическим verifier.
      BLOCKED по подписанию: pinned release key задан
      (`PINNED_RELEASE_PUBLIC_KEY`), P-256 verifier реализован и update dispatch
      подключён (2026-12-06), но `release.ps1` по-прежнему собирает unsigned
      placeholder, а подпись делает отдельная процедура `release-sign.ps1`
      ключом владельца; сам скрипт подпись с pinned-ключом не сверяет, и неверный
      ключ даст манифест, который verifier отклонит при обновлении.
      -RequireSigned — это fail-closed gate, а не проверка
      подписи: он намеренно отклоняет любой манифест, включая placeholder, и не
      может быть пройден до подписания release.json. Shape-валидация (пункт
      «release.json собран и проверен валидатором» выше) подпись не заменяет и
      не должна её изображать.

## Updater contract

- [ ] Публичный репозиторий: `ADPI_UPDATE_TOKEN` не требуется — анонимный запрос к `api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest` работает напрямую. Для приватного форка или повышения лимита GitHub API можно задать `ADPI_UPDATE_TOKEN` в окружении: в приватном режиме ассеты качаются через `api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/<id>` с `Accept: application/octet-stream`, редирект ведёт на `release-assets.githubusercontent.com` (оба object-хоста закреплены).

- [ ] Asset contract имеет единственного producer — Task 16 `scripts/release.ps1`: flat-имена (`adpi-cli.exe`, `adpi-service.exe`, `service.toml`, `domains.toml`, `strategies.toml`, `verify-windivert-package.ps1`), оба бинарника из cargo `compiler-artifact`, `size` = длина упакованного файла (> 0); verifier-скрипт — единственный не-бинарный, не-TOML asset, включён в `release.json`, `checksums.txt` и attestation.
- [ ] Updater не дублирует packaging: он только валидирует контракт и устанавливает уже упакованные assets, включая замену `adpi-cli.exe` и `adpi-service.exe`.
- [ ] Service не заменяется файлами, пока SCM не подтвердил остановку; ошибка опроса или неэффективный stop завершаются fail-closed.
- [ ] Самообновление `adpi-cli.exe`: running image переименовывается в уникальный `.old`; если Windows не даёт переименовать — `SelfUpdateRequiresRestart` до изменения файлов.
- [ ] Self-test failure откатывает previous version; автоматический backup живёт до успешного commit, затем ручной откат требует LKG-копию оператора.

## Installer / licence / supply chain

- [ ] Production installer (служба + WinDivert) реализован и протестирован.
      PARTIAL / BLOCKED: control-plane install/uninstall и WinDivert-часть
      (проверка ZIP, копирование DLL/SYS/LICENSE/NOTICE/SOURCE-OFFER,
      windivert.json, loader self-test, откат) реализованы и покрыты
      детерминированными тестами. Реальная admin-установка и удаление выполнены
      (live-20261201200724); loopback self-test и официальный downloader
      остаются за release gate.
- [ ] Installer скачивает официальный WinDivert только с официального сайта.
      BLOCKED: загрузчика нет; verifier Task 8 подключён к installer в Task 15
      для локального ZIP, но сетевой загрузки нет.
- [x] Pinned publisher thumbprint, версия и SHA-256 официального WinDivert-пакета
      зафиксированы в installer/windivert-trust.json и проверяются
      scripts/verify-windivert-package.ps1 (Task 8). Все исходные значения
      владельца сохранены; добавлены только имена source-offer/notice и
      allowlist WinDivert32.sys, присутствующего в архиве, но не устанавливаемого.
      Реальный архив WinDivert-2.2.2-A.zip проверен 2026-11-29: size 405137,
      sha256 63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15,
      ok=true, SYS Authenticode Valid, thumbprint
      043589F75FCE2795E7F2CC3E526D46784D5DDAB3, source-offer и notice найдены
      в подготовленном install root. Драйвер не загружался и не устанавливался.
      Task 15 подключил verifier к installer и добавил авторские
      installer/WinDivert-NOTICE.txt и installer/WinDivert-SOURCE-OFFER.txt:
      они встраиваются в бинарник, stage-ятся в защищённый install root,
      проверяются verifier-ом и копируются вместе с LICENSE. Реальная
      admin-установка выполнена 2026-12-01 (live-20261201200724).
- [x] Fail-closed verifier локального WinDivert-пакета реализован и покрыт
      fixture-тестами без драйвера: package SHA-256/size, version, DLL/SYS
      SHA-256/size, Authenticode SYS и thumbprint издателя, отсутствие или
      неожиданные DLL/SYS, LGPL license и source-offer/notice, а также
      traversal, absolute и duplicate ZIP-записи. Verifier не исполняет файлы
      пакета и не выводит их содержимое. Повторная проверка (fix commit):
      один элемент allowed_extra_binary_names, UTF-8 без BOM, выбор x64-копий
      в архиве с x86/x64 деревьями.

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-windivert-package.ps1 -PackagePath <zip> -TrustAnchorPath installer/windivert-trust.json [-InstallRoot <directory>]

    Для установки допускается только архив с package_sha256_verified = true.
    Каталог отклоняется по умолчанию; -AllowUnverifiedDirectory — только
    диагностический режим с package_type = "unverified-directory" и
    package_sha256_verified = false, installer обязан его отклонять. Поле
    files[].relative_path задаёт точный путь, который installer должен
    скопировать из проверенного архива.
    Отложено (Minor M1): в directory-режиме allowlist исполняемых расширений
    шире .dll/.sys не реализован; режим не применяется для установки.
- [x] LGPL notice и source offer для WinDivert поставляются.
      Task 15: авторские installer/WinDivert-NOTICE.txt и
      installer/WinDivert-SOURCE-OFFER.txt встроены в бинарник, stage-ятся в
      защищённый временный install root, проверяются verifier-ом с -InstallRoot
      и копируются в реальный install root с записью SHA-256/размера в
      windivert.json. Release-доставка этих assets остаётся за release gate.
- [ ] Self-test failure откатывает previous version на реальной установке.
      BLOCKED: реальный update/rollback не выполнялся.
- [ ] WinDivert не обновляется auto-updater.
- [x] Uninstall удаляет только записанные WinDivert-файлы, сверяя их с
      anchor, и сохраняет чужие/изменённые файлы в preserved_files; zapret,
      routes и DNS не меняются.
- [ ] MIT для собственного кода; в git нет DLL/SYS/LIB/exe/log/secret/temp files.

## Updates

- [ ] Checksum/attestation verification проходит в реальном клиенте.
      BUILD READY: P-256 verifier, WinHTTP transport и dispatch подключены, ключ
      закреплён; живой прогон против опубликованного релиза не выполнялся.
      Подпись пакета и публикация остаются за владельцем.
- [ ] Отзыв опубликованного релиза выполнен по одной политике.
      В GitHub нет состояния withdrawn: отзыв — это ручное удаление релиза или
      перевод в draft/pre-release, после чего отдельно проверяется, что релиз не
      остался «latest» (см. docs/rollback.md). Автоматического withdrawn нет.

## Approval

- [ ] Владелец подтвердил версию и тег.
- [ ] Владелец подтвердил подпись и публикацию GitHub Release.
- [ ] Все BLOCKED-пункты выше закрыты evidence, а не обещанием.
