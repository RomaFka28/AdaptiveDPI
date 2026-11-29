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

В репозитории реализованы и покрыты тестами packet parser, классификатор и flow table, стратегии, adaptive selector, fail-open pipeline, replay/mock soak, IPC protocol v2, Windows SCM/named-pipe/ACL-код, CLI, doctor/privacy/audit, updater, metrics producers и release-gate scripts. Основная локальная сборка — x86_64-pc-windows-gnu; MSVC остаётся best-effort.

Production-связка WinDivert loader → pipeline → служба пока не собрана и не проверена. Команды config apply и probe возвращают явный unavailable; обновление заблокировано до появления production HTTPS transport и pinned verifier. Мутации состояния службы доступны только администратору; повышение прав выполняет пользователь.

Не выполнены и не считаются пройденными: реальная установка/запуск/остановка службы через SCM, cross-user ACL на установленной службе, browser baseline, согласованное driver-level окно, реальный soak/performance, installer, подпись/криптографический verifier, HTTPS release transport, production attestation trust и публикация релиза.

Релизный канал отключён. Манифест готовится unsigned, публикация запрещена, updater использует FailClosedTrust до появления pinned key/verifier. Актуальный SHA и verification evidence находятся в docs/security-review.md.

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

doctor --local выполняет read-only диагностику и может вернуть код 1 при найденных проблемах. Установленной службы нет; install, uninstall и update пока возвращают явные unavailable/blocked-результаты.

## Ключевые ограничения

- Неизвестный домен, malformed packet и исключённый трафик идут direct.
- Ошибка парсинга, стратегии или адаптера не должна ронять соединение.
- MVP изменяет только IPv4 TCP 80/443; UDP, QUIC, IPv6 и игровой трафик не изменяются.
- WinDivert и реальные packet-тесты запускаются только в отдельно согласованном окне с rollback; hosted CI драйвер не загружает.
- IP-блокировки этим классом инструментов не обходятся; универсальная работа против любых DPI-систем не гарантируется.
- Секреты, домены пользователя и содержимое трафика не отправляются наружу по умолчанию.

## Архитектура

Целевая архитектура — один Windows-процесс с одним WinDivert handle. Чистое Rust-ядро отделено от Windows-адаптера и тестируется на записи пакетов без драйвера. Команды управления идут через локальный named pipe, без TCP-листенера. Production composition loader/pipeline остаётся заблокированным runtime gate.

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
- [Live runbook](docs/testing/live-runbook.md)
- [Maintenance window](docs/testing/maintenance-window.md)
- [Политика установщика](installer/README.md)
- [Правила участия](CONTRIBUTING.md)
- [Безопасность](SECURITY.md)

## Лицензия

Лицензия проекта — MIT. WinDivert не входит в репозиторий и не распространяется проектом. Планируемая политика установщика: официальный пакет WinDivert, pinned Authenticode publisher и SHA-256, LGPL notice/source offer. Установщик пока не реализован; драйвер сейчас не скачивается и не устанавливается.
