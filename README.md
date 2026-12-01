# AdaptiveDPI

[![CI](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/RomaFka28/AdaptiveDPI/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![MSRV: 1.83](https://img.shields.io/badge/MSRV-1.83-blue.svg)](Cargo.toml)
[![Release status](https://img.shields.io/badge/release-BLOCKED-red.svg)](docs/release-checklist.md)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/spec.md)

![AdaptiveDPI — локальный Windows DPI-сервис](.github/social-preview.png)

AdaptiveDPI — локальный Windows-сервис для выборочной обработки DPI-трафика. Это не VPN: удалённого сервера, шифрования всего канала и виртуального сетевого адаптера нет.

Код сервиса определяет домен по TLS SNI или HTTP Host, применяет одну из разрешённых DPI-стратегий только к выбранным заблокированным ресурсам и пропускает остальной трафик напрямую. Адаптивный выбор стратегии реализует scoring, hysteresis, circuit breaker, пробные стратегии и ограниченный бюджет переключений.

## Текущий статус

В репозитории реализованы и покрыты тестами packet parser, классификатор и flow table, стратегии, adaptive selector, fail-open pipeline, replay/mock soak, конфигурация с FileConfigStore, IPC protocol v2, named pipe/ACL, SCM lifecycle, CLI, doctor/privacy/audit, metrics producers и portable packaging. Основная локальная сборка — x86_64-pc-windows-gnu; MSVC остаётся best-effort. Локальные проверки включают Rust MSRV 1.83, clippy -D warnings и workspace test suite.

Portable control-plane MVP добавляет реальные install/start/stop/uninstall через локальный SCM, загрузку файловой конфигурации из %ProgramData%\AdaptiveDPI и config apply через работающую службу. Установщик копирует только собственные файлы и создаёт demand-start-службу AdaptiveDPI от LocalSystem; WinDivert ставится только opt-in из локального ZIP через ADPI_WINDIVERT_PACKAGE, после pinned-anchor проверки и loader self-test (драйвер не запускается). Zapret, маршруты, DNS и чужие пути не затрагиваются. Пакет остаётся unsigned development build.

Production data path собран: служба запускает WinDivert loader → packet pipeline из своего install root до публикации SCM Running. Если рядом с `adpi-service.exe` нет `WinDivert.dll`/`WinDivert64.sys`, старт службы завершается ошибкой. После успешного старта `status` показывает `pipeline=attached`, `windivert=loaded`, `driver_composition=true`; `applied=true` только при совпадении версии store с установленным packet thread policy snapshot, пустом `skipped_rules` и отсутствии maintenance/paused. Config apply атомарно публикует policy, version и skipped_rules и сообщает `applied=true` только после установки snapshot; привязанные потоки доигрывают старую стратегию, новые потоки видят новые кандидаты. `probe` возвращает `probe_unavailable`. На текущем кандидате выполнено контролируемое live-окно: install → start → attached → реальное преобразование трафика → probe → stop → uninstall, и подтверждён обход SNI-блокировок (HTTP 200 для discord.com, www.youtube.com и x.com). Доказательства сохранены в отчёте проекта вне репозитория. Остальные гейты — loopback, overflow, длительный soak/performance на реальном канале — остаются NOT RUN. P-256 verifier и ограниченный WinHTTP transport подготовлены и покрыты детерминированными тестами, но `adpi-cli update` намеренно не подключён, а `PINNED_RELEASE_PUBLIC_KEY` равен `None`. Production-обновления и публикация остаются заблокированными до реального release public key, custody приватного ключа и процедуры подписи, а также подтверждения владельца.

Install/start/stop/uninstall, config apply и driver-level окно на текущем кандидате **выполнены** под контролем владельца. Cross-user ACL, browser baseline, длительный soak/performance и независимый аудит evidence **не выполнялись** и требуют отдельного подтверждения владельца. Код и детерминированные тесты существуют, но не заменяют live-доказательство. Релизный канал отключён; манифест unsigned, публикация запрещена. Актуальный SHA и verification evidence — в docs/security-review.md.

## Быстрая проверка

Требования: Windows 10/11 x64, Rust toolchain из rust-toolchain.toml, MinGW-w64 GCC и PowerShell.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo test --workspace --all-targets --locked --target x86_64-pc-windows-gnu
cargo build --workspace --all-targets --locked --target x86_64-pc-windows-gnu
cargo metadata --locked --offline --format-version 1
```

Release-script проверки:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-release-manifest.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-provenance.test.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/release-blocked.test.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/rollback-restore.test.ps1
```

## CLI

```powershell
cargo run -p adpi-cli -- --help
cargo run -p adpi-cli -- doctor --local
cargo run -p adpi-cli -- config validate config
```

doctor --local выполняет read-only диагностику и может вернуть код 1 при найденных проблемах, в том числе из-за warning в проверке fail_open. Управление службой — локальные SCM-команды, а не IPC; install нужно запускать из каталога portable-пакета, где лежат adpi-service.exe и три TOML. Uninstall соседние файлы не читает: он работает по install.json и записанным путям.

```powershell
.\adpi-cli.exe install          # копирует только свои файлы, регистрирует demand-start службу
.\adpi-cli.exe start            # запуск через SCM с ожиданием running
.\adpi-cli.exe status           # read-only, через named pipe работающей службы
.\adpi-cli.exe config apply .   # применяет TOML и публикует live policy snapshot
.\adpi-cli.exe stop             # остановка через SCM с ожиданием stopped
.\adpi-cli.exe uninstall        # удаляет только записанную AdaptiveDPI-установку
```

Команды install/start/stop/uninstall и config apply требуют прав администратора. update и update --check по-прежнему возвращают blocked-результат. Подробности — в [portable-пакете](installer/README.portable.md) и [control-plane doc](docs/testing/control-plane.md).

## Ключевые ограничения

- Неизвестный домен, malformed packet и исключённый трафик идут direct.
- Ошибка парсинга, стратегии или адаптера не должна ронять соединение.
- MVP изменяет только IPv4 TCP 80/443; UDP, QUIC, IPv6 и игровой трафик не изменяются.
- WinDivert и реальные packet-тесты запускаются только в отдельно согласованном окне с rollback; hosted CI драйвер не загружает.
- IP-блокировки этим классом инструментов не обходятся; универсальная работа против любых DPI-систем не гарантируется.
- Секреты, домены пользователя и содержимое трафика не отправляются наружу по умолчанию.

## Архитектура

Чистое Rust-ядро отделено от Windows-адаптера и тестируется на записи пакетов без драйвера. Control-plane: portable CLI → локальный named pipe с ACL → служба AdaptiveDPI под LocalSystem, запускаемая через SCM по demand start; конфигурация хранится в %ProgramData%\AdaptiveDPI и применяется через FileConfigStore. TCP-листенеров нет, мутирующие IPC-команды доступны только администратору.

Production-композиция WinDivert loader → packet pipeline → служба уже собрана и стартует из install root. Реальный driver-level прогон остаётся отдельным этапом с обязательным rollback-окном: без согласованного окна и файлов WinDivert в install root служба не стартует, а `status` не показывает `attached`/`loaded`.

## Документы

- [Спецификация продукта](docs/spec.md)
- [План реализации](docs/implementation-plan.md)
- [Журнал решений](docs/decisions.md)
- [Параллельная работа и GitHub](docs/parallel-workflow.md)
- [Security review](docs/security-review.md)
- [Release checklist](docs/release-checklist.md)
- [Release notes](docs/release-notes.md)
- [Rollback](docs/rollback.md)
- [Восстановление конфигурации](docs/config-recovery.md)
- [Portable package и установка](installer/README.portable.md)
- [Control-plane live test](docs/testing/control-plane.md)
- [Интеграционный чек-лист](docs/integration-checklist.md)
- [Live runbook](docs/testing/live-runbook.md)
- [Maintenance window](docs/testing/maintenance-window.md)
- [Политика установщика](installer/README.md)
- [Правила участия](CONTRIBUTING.md)
- [Безопасность](SECURITY.md)

## Лицензия

Лицензия проекта — MIT. WinDivert не входит в репозиторий и не распространяется проектом. Установщик создаёт службу AdaptiveDPI и копирует собственные файлы; WinDivert ставится только opt-in из локального ZIP через ADPI_WINDIVERT_PACKAGE, после проверки Task 8 verifier-ом (pinned SHA-256, Authenticode publisher, LGPL LICENSE/NOTICE/SOURCE-OFFER) и loader self-test. Драйвер не скачивается, не запускается и не устанавливается этим процессом. Официальный downloader остаётся заблокированным.
