# AdaptiveDPI

Служба Windows, которая перехватывает исходящий TCP-трафик через WinDivert и обходит DPI-блокировки по SNI на уровне пакетов — без VPN, прокси и сторонних серверов.

Репозиторий содержит рабочий data path, службу под LocalSystem, CLI, версионированную конфигурацию, детерминированные тесты и контролируемое live-окно с evidence. Релизный канал намеренно заблокирован: сборка не подписана, публикация запрещена.

## Статус

- **Data path**: реализован и проверен в живом окне — install → start → attached → преобразование трафика → probe → stop → uninstall.
- **Обход DPI**: подтверждён на тестовом провайдере для `discord.com`, `www.youtube.com` и `x.com` (HTTP 200 через фильтр).
- **Release**: BLOCKED. Пакет unsigned, release public key не запинен, `adpi-cli update` отключён.
- **Ограничения**: только IPv4 TCP 80/443; селектор понимает точные имена доменов; поддерживаемые стратегии — `tls_split`, `tls_fake_sni` (с повторами, сдвигом sequence и split реального ClientHello), `http_host_split`.

Проверенный результат на тестовом ISP (штатный конфиг, фильтр активен):

| Домен | Код | Комментарий |
|-------|-----|-------------|
| discord.com | 200 | fake TLS + split |
| www.youtube.com | 200 | fake TLS + split |
| x.com | 200 | fake TLS + split |
| github.com | 200 | доступен и без обхода, не является доказательством |

## Как это работает

1. Служба загружает официальный WinDivert и перехватывает исходящие IPv4 TCP-пакеты на портах 80/443.
2. Классификатор собирает SNI из ClientHello (или Host из HTTP) и проверяет домен по политике.
3. Для разрешённого домена стратегия строит план преобразования: синтетический ClientHello с разрешённым decoy-SNI, несколько копий, сдвиг sequence ниже RCV.NXT (fooling), при необходимости — разрез настоящего ClientHello.
4. Пакеты возвращаются в стек; входные пакеты не изменяются. Любая ошибка разбора или преобразования — fail-open: исходный пакет уходит без изменений.

Подделки никогда не попадают в TCP-поток: их sequence целиком ниже текущего сегмента, поэтому получатель отбрасывает их как старые дубли.

## Архитектура

| Крейт | Назначение |
|-------|------------|
| `adpi-model` | доменные типы, flow и метаданные пакетов |
| `adpi-packet` | разбор IPv4/TCP/UDP, пересчёт контрольных сумм |
| `adpi-core` | порты, классификатор, flow table, selector и breaker, pipeline |
| `adpi-strategies` | чистые детерминированные преобразования и `TransformPlan` |
| `adpi-config` | версионированный TOML и атомарное применение |
| `adpi-win` | Windows-адаптер, WinDivert ABI, метрики, installer |
| `adpi-ipc` | локальный IPC, framing и ACL |
| `adpi-service` | жизненный цикл службы и entrypoint |
| `adpi-cli` | install/start/stop/uninstall, status, doctor, config apply |
| `adpi-window` | контролируемое live-окно: preflight, staging, evidence |

## Сборка

Требования: Windows 10/11, Rust 1.83+ (тулчейн репозитория — 1.100.1), target `x86_64-pc-windows-gnu`.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --target x86_64-pc-windows-gnu
```

Live-окно требует feature `live-mode` и включённых debug assertions в release-профиле: без них сборка падает с `compile_error!` (фича тестовая, релизный пакет её не включает).

```powershell
$env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = 'true'
cargo build --release --locked --features live-mode -p adpi-window --bin adpi-window --target x86_64-pc-windows-gnu
Remove-Item Env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS
```

Подробная процедура — в [maintenance-window.md](docs/testing/maintenance-window.md).

WinDivert в репозиторий не входит. Нужен официальный ZIP 2.2.2: путь передаётся через `ADPI_WINDIVERT_PACKAGE`, SHA-256 проверяется по закреплённому якорю (`installer/windivert-trust.json`).

## Быстрый старт

Пакет должен лежать рядом с `adpi-service.exe`:

```text
adpi-service.exe
adpi-cli.exe
service.toml  domains.toml  strategies.toml
WinDivert.dll  WinDivert64.sys
verify-windivert-package.ps1
```

```powershell
# из каталога пакета, в консоли администратора
$env:ADPI_WINDIVERT_PACKAGE = 'C:\path\to\WinDivert-2.2.2-A.zip'
$env:ADPI_WINDIVERT_VERIFIER = 'C:\path\to\package\verify-windivert-package.ps1'
.\adpi-cli.exe install --json
.\adpi-cli.exe start --json
.\adpi-cli.exe status --json
.\adpi-cli.exe stop --json
.\adpi-cli.exe uninstall --json
```

`status` показывает `pipeline=attached`, `applied=true` и счётчики, включая `pipeline.injected` — число реально применённых преобразований.

## Конфигурация

Три файла в `%ProgramData%\AdaptiveDPI`:

- `service.toml` — фильтр (IPv4/IPv6, TCP/UDP, порты), очередь, лимиты, breaker.
- `domains.toml` — правила доменов. Шаблон — точное имя; `*.suffix` селектор не представляет и оставляет direct. Исключения важнее разрешений.
- `strategies.toml` — каталог стратегий и их параметры.

Параметры `tls_fake_sni`:

| Параметр | Смысл |
|----------|-------|
| `fake_host` | SNI поддельного ClientHello |
| `ttl` | TTL подделки (1..8). Низкий TTL не даёт ей дойти до сервера |
| `repeats` | число копий (1..8) |
| `seq_offset` | на сколько байт назад от начала сегмента поставить подделку (0..65535) |
| `split_offset` | дополнительно разрезать настоящий ClientHello (1..16384) |

Изменения применяются горячо:

```powershell
.\adpi-cli.exe config validate .\config
.\adpi-cli.exe config apply .\config
```

## Безопасность

- Только официальный WinDivert с проверкой SHA-256 и Authenticode; DLL/SYS/LIB/EXE в git не коммитятся.
- Один драйвер, один процесс службы; loopback и impostor-пакеты исключены.
- Каталоги установки и данных закрыты ACL (SYSTEM + Administrators).
- Ошибка любого этапа переводит поток в direct; пакет не теряется.
- IPC: изменяющие команды требуют администратора, чтение доступно без прав.

## Ограничения

- UDP/QUIC не фильтруется: браузерный YouTube может идти по UDP/443 мимо службы.
- Селектор поддерживает только точные домены; поддомены перечисляются вручную.
- `tls_fake_sni` рассчитан на первый ClientHello потока в одном сегменте. Если ClientHello собран из нескольких сегментов (например, с post-quantum key share), эта стратегия уходит direct; пересобранный хвост может разрезать `tcp_split`, но без подделки SNI.
- `adpi-cli uninstall` падает, если драйвер WinDivert загружен (Win32 error 5); в live-панели драйвер останавливается перед удалением.
- Task 16 (release key/custody) и Task 17 (публикация) остаются заблокированными.

## Документация

- [Спецификация](docs/spec.md)
- [Решения](docs/decisions.md) и [ADR по WinDivert](docs/adr/0001-windivert-binding.md)
- [Безопасность](docs/security-review.md), [rollback](docs/rollback.md), [recovery](docs/config-recovery.md)
- [Live runbook](docs/testing/live-runbook.md) и [окно обслуживания](docs/testing/maintenance-window.md)
- [Backlog](docs/backlog.md): активный подбор стратегий, UDP/QUIC, IP-наборы, стратегии v2

## Лицензия

MIT. См. [LICENSE](LICENSE).
