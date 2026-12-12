# AdaptiveDPI

Служба Windows, которая перехватывает исходящий TCP-трафик (и, по желанию, UDP/443 для QUIC) через WinDivert и обходит DPI-блокировки по SNI на уровне пакетов — без VPN, прокси и сторонних серверов.

Репозиторий содержит рабочий data path, службу под LocalSystem, CLI, версионированную конфигурацию, детерминированные тесты и контролируемое live-окно с evidence. Релизный канал намеренно заблокирован: сборка не подписана, публикация запрещена.

> **Важно.** Доступность не гарантируется: обход рассчитан на конкретное поведение
> DPI и может перестать работать после его изменения. Используйте инструмент только
> там, где это законно и разрешено правилами провайдера или организации. Отличие от
> аналогов: hold-and-rewrite сегментированного ClientHello — мы собираем
> многопакетный ClientHello и переписываем его целиком; у Prizma такого
> реассемблинга нет (по состоянию на 2026-12).

## Статус

Кратко и всегда актуально: [docs/status.md](docs/status.md).

- **Data path**: реализован и проверен живьём — install → start → attached → преобразование трафика → stop → uninstall. Сегментированный ClientHello удерживается, собирается и переписывается с release по midsld (M8).
- **Обход DPI**: подтверждён на тестовом провайдере — YouTube (страницы и видео), x.com (лента), discord.com (вход и QR) открываются в браузере; GitHub не фильтруется. YouTube идёт через `tls_multidisorder`, X, Discord, `t.co` и twimg — через `tls_fake_sni` (2026-12-07).
- **Release**: пакет не подписан, публикация отключена. Release-ключ закреплён, `adpi-cli update` подключён и требует `ADPI_INSTALL_ROOT`.
- **Вехи M0–M9**: безопасный uninstall с выгрузкой драйвера, стратегии v2 (семантические позиции сплита, модификаторы фейка, fooling), ограниченный активный подбор, суффиксные и IPv4 CIDR-правила, multidisorder и seqovl, композиция шагов, отсечение по числу пакетов и MSS-сегментация, hold-and-rewrite ClientHello, отдельный id `tls_multidisorder` для заблокированных сайтов. Дополнительно: Discord voice включён по умолчанию (UDP-фейки только перед discovery/STUN, порты `19294-19344` и `50000-65535`), `ip_id_zero`, `badsum` и offset-позиции `sld+N`/`midsld-N`/`endhost-N`.
- **Ограничения**: IPv4; TCP 80/443 (набор портов фиксирован валидацией MVP), UDP/443 (QUIC) — опциональный контур, голосовые порты Discord включены по умолчанию; поддерживаемые стратегии — `tls_split`, `tls_multidisorder` (те же позиции сплита, но сегменты отправляются в обратном порядке), `tls_fake_sni` (с повторами, сдвигом sequence, модификаторами фейка, fooling и split реального ClientHello), `http_host_split` и композиция `steps`.

Проверенный результат на тестовом ISP (штатный конфиг, фильтр активен):

| Домен | Код | Комментарий |
|-------|-----|-------------|
| discord.com | 200 | fake ClientHello (`tls_fake_sni`) |
| www.youtube.com | 200 | `tls_multidisorder` |
| x.com | 200 | fake ClientHello (`tls_fake_sni`) |
| github.com | 200 | доступен и без обхода, не является доказательством |

Коды сняты браузером (Brave). Фильтр этого провайдера собирает сегменты сплита
и рвёт соединение, поэтому X, Discord и `t.co` открываются поддельным
ClientHello, а YouTube — `tls_multidisorder`. `curl` через Windows SChannel на
отдельных узлах отдаёт `000` и при рабочем обходе, поэтому smoke по этим
доменам снимается браузером.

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

Требования: Windows 10/11, Rust 1.85+ (тулчейн репозитория — 1.100.1), target `x86_64-pc-windows-gnu`.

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

1. Скачайте `AdaptiveDPI-Setup.exe` из релизных ассетов.
2. Запустите его двойным щелчком и подтвердите запрос Windows на права администратора. Если SmartScreen остановит запуск (сборка не подписана), нажмите «Подробнее» → «Выполнить в любом случае».
3. Дождитесь сообщения об успешной установке — служба AdaptiveDPI будет установлена и запущена автоматически.

Состояние службы: меню «Пуск» → «AdaptiveDPI» открывает окно статуса. Удаление: «Параметры» → «Приложения» → «AdaptiveDPI» → «Удалить» или ярлык «Удалить AdaptiveDPI» в меню «Пуск».

### Расширенный путь (вручную)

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

- `service.toml` — фильтр (IPv4 TCP 80/443; IPv6 выключен, UDP включён на голосовых портах Discord, UDP/443 (QUIC) — только с полной секцией `[quic]`), очередь, лимиты, breaker.
- `domains.toml` — правила доменов: точное имя, `*.suffix` и IPv4 CIDR. Неподдерживаемый шаблон отклоняется валидацией (`invalid_config`), а не превращается в direct. `skipped_rules` в status показывает записи, которые runtime не применил: allow-правило, снятое собственными exclusions (его домен остаётся direct, если не покрыт другим allow-правилом), или кандидата, недоступного селектору (backstop для бандла без валидации). Исключения важнее разрешений.
- `strategies.toml` — каталог стратегий и их параметры.

Параметры `tls_fake_sni` (плоская форма):

| Параметр | Смысл |
|----------|-------|
| `fake_host` / `sni` | SNI поддельного ClientHello; ключи взаимоисключающие — задаётся ровно один |
| `ttl` | TTL подделки (1..8). Низкий TTL не даёт ей дойти до сервера |
| `repeats` | число копий (1..8) |
| `seq_offset` | на сколько байт назад от начала сегмента поставить подделку (0..65535) |
| `split_offset` | дополнительно разрезать настоящий ClientHello (1..16384) |
| `split_positions` | семантические позиции сплита: `sni`, `midsld`, `endhost` (до 8, взаимоисключимо с `split_offset`) |
| `disorder`, `seqovl` | отправка фрагментов не по порядку и перекрытие sequence; `seqovl` требует реального split, `disorder` без split принимается, но инертен |
| `dupsid`, `rndsni`, `rnd` | модификаторы фейка: копия session id, ротация SNI, случайные поля |
| `tcp_md5`, `tcp_ts_up`, `ack_offset` | fooling: опция TCP-MD5, поднятый timestamp, сдвиг ACK |

Профиль можно выразить композицией шагов вместо одного enum:

```toml
[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 8
repeats = 2
seq_offset = 1000

[[strategies.steps]]
kind = "split"
split_offset = 1
```

Лимит `[limits] max_data_packets` (по умолчанию 0 — выключено) прекращает
инспекцию «осевшего» потока после N клиентских пакетов с данными: дальнейшие
пакеты идут direct без классификации и преобразования. Включать только после
живой проверки, что обход не теряется.

Изменения политики применяются горячо, но фильтр WinDivert и длина очереди
собираются при открытии адаптера: если меняются `[filter]`, полный opt-in QUIC
или `[queue].capacity`, `config apply` вернёт warning
`capture.restart_required` и потребуется перезапуск службы.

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

- UDP/443 (QUIC) по умолчанию не фильтруется. Контур включается только полной секцией `[quic]` и флагами `udp`/`quic`; по умолчанию оригинальная датаграмма не мутируется, добавляется только fake Initial. Поле `[quic] fragment_bytes` (0 — выключено, иначе 8..1400 кратно 8) заменяет исходящий Initial двумя IPv4-фрагментами; если разбиение невозможно, датаграмма уходит целиком. Смена позиции не меняет фильтр, поэтому перезапуск нужен только при включении или выключении контура (`capture.restart_required`).
- Селектор понимает точные имена, `*.suffix` и IPv4 CIDR; остальные шаблоны отклоняются валидацией, а неприменённые runtime-правила видны в `skipped_rules`.
- `tls_fake_sni` работает и с ClientHello, собранным из нескольких сегментов (например, с post-quantum key share): подделки строятся по пересобранной записи и уходят перед реальными кусками, split применяется к первой TLS-записи. Если запись восстановить не удалось, стратегия инертна и поток уходит direct.
- `adpi-cli uninstall` останавливает и удаляет принадлежащую продукту службу драйвера WinDivert перед удалением файлов; чужой драйвер (например, от zapret) не трогается.
- Активный подбор, пробы и адаптивная смена стратегий выполняются только при явно включённом `auto_switch`; по умолчанию выключены. Отдельный пассивный failover (включён по умолчанию через `[learning]`; `limits.passive_failover = false` его выключает) может сменить стратегию домена при открытом breaker'е текущей стратегии, пока адаптивный гейт выключен: без проб и сравнения оценок, в пределах switch budget; кандидат должен быть Closed. Ожидание молчащего TLS-handshake в этом режиме ограничено `limits.passive_failover_timeout_secs` (1..120 с, по умолчанию 10).
- Task 16 (release key/custody) и Task 17 (публикация) остаются заблокированными.

## Документация

- [Спецификация](docs/spec.md)
- [Решения](docs/decisions.md) и [ADR по WinDivert](docs/adr/0001-windivert-binding.md)
- [Безопасность](docs/security-review.md), [rollback](docs/rollback.md), [recovery](docs/config-recovery.md)
- [Live runbook](docs/testing/live-runbook.md) и [окно обслуживания](docs/testing/maintenance-window.md)
- [Backlog](docs/backlog.md): что закрыто в M0–M9 и что осталось за рамками

## Лицензия

MIT. См. [LICENSE](LICENSE).
