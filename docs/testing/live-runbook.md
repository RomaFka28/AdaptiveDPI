# Live-runbook: baseline и browser A/B

Документ описывает, как получить live-доказательства Task 14 без драйвера и как
выполнить browser A/B, не сохраняя пользовательские данные. Реальный WinDivert
описан отдельно в [maintenance-window.md](maintenance-window.md).

> **Актуализация 2027-01-02 (v1.2.2):** живые проверки Windows выполняются через `AdaptiveDPI-Setup.exe` и `adpi-gui.exe` (без VM/Hyper-V и без устаревшего `live\adpi-control.bat`). Записи ниже за 2026-11-29 / 2026-12-05 сохранены как исторический журнал.

**Обновление 2026-12-05.** main = 1f5162a (PR #6). Пакет собран из него и переустановлен; живой браузерный прогон выполнен: YouTube (страницы и видео, 2560p), x.com (лента листается), discord.com (вход и QR) открываются. GitHub не фильтруется. `curl` через Windows SChannel на x/discord даёт 000 и индикатором не является. Формальный control-site A/B и soak остаются открытыми.

## Текущий статус

Дата фиксации: 2026-11-29.

| Шаг | Статус |
|---|---|
| Baseline Discord, YouTube, Twitter/X, GitHub через Browser MCP | **PARTIAL** — браузерный прогон 2026-12-05: YouTube (страницы и видео), x.com, discord.com открываются; GitHub без обхода |
| Browser A/B с включённым AdaptiveDPI | **PARTIAL** — сравнение с включённым/выключенным фильтром и control-site остаётся открытым |
| Control-site baseline (example.com, AdaptiveDPI выключен) | **BLOCKED** — формальный контрольный сайт не снимался |
| Journey: Discord connect/voice, YouTube playback, X feed, GitHub clone | **PARTIAL** — YouTube playback, X feed и вход Discord проверены; voice и GitHub clone не снимались |
| Journey/soak harness и схема JSON в коде | подготовлены, обычные тесты зелёные; live-кейсы ignored + env-gated |
| IPC/CLI-контур (real named pipe, doctor producer) | выполнен локально: focused-тесты зелёные, реальная SCM-служба не устанавливалась |
| Mock/replay suite | выполняется локально и в CI, команды ниже |
| Реальный WinDivert | **DONE** — live-20261201200724, кандидат 3c74a12; повторно на текущем коммите не прогонялся |
| Установка/запуск/остановка/удаление службы | **DONE** — выполнены в live-20261201200724 (кандидат 3c74a12); на текущем коммите повторно не прогонялись |
| Обновление службы | **READY** — dispatch подключён, ключ закреплён; живой прогон против опубликованного релиза ещё не выполнен |

## Голосовой контур Discord (включён в shipped-конфиге)

В shipped-конфиге `[voice] enabled = true` и `[voice.fake] ttl = 0, repeats = 6`
при `filter.udp = true`: контур захватывает исходящий UDP на 19294-19344 и
50000-65535 (голосовой сервер назначает порт во всём высоком диапазоне).
Фильтр захвата читается при открытии адаптера: смена `[voice]`/`filter.udp`
требует `config apply` и перезапуска службы (`capture.restart_required`).

Проверка: зайти в голосовой канал, смотреть `%APPDATA%\discord\logs\renderer_js.log`:
не должно быть повторяющегося `RTC media connection state change: ... => NO_ROUTE`,
должны появиться `RTC_CONNECTING => RTC_CONNECTED` и ненулевые Packets Sent.
В `status --json` счётчики `udp.fake_sent` растут, `udp.fail_open` остаётся 0.
Отключение: закомментировать `[voice]`/`[voice.fake]`, вернуть `filter.udp = false`,
применить конфиг, перезапустить службу.

Browser-результат подтверждает только доступность сайта в конкретный момент. Он
не доказывает packet-level корректность, fail-open, отсутствие BSOD и работу SCM.
Поэтому строка `pass` в browser-отчёте никогда не закрывает driver-level gate.

Состояние IPC/CLI на этом коммите описано честно: транспорт подключён,
production data path входит в службу; реальный WinDivert загружался в окнах
live-20261201200724 и 2026-12-05, браузерный прогон выполнен 2026-12-05. Status показывает `pipeline=attached` только при
успешно прикреплённом data path; `applied=true` только при совпадении
`config.version` и `pipeline_version`, пустом списке skipped rules и отсутствии maintenance/paused.

## 1. Предусловия

- Windows 10/11 x64, сеть Дом.ру, системные часы синхронизированы (все времена — UTC).
- Browser-прогон разрешён владельцем и инструмент доступен. Если прогон не
  разрешён или инструмент недоступен, шаги 5–6 не выполняются: пишется
  `status=not_run`, а не выдуманный результат.
- Для колонки `adaptive` окно должно быть согласовано по
  [maintenance-window.md](maintenance-window.md). Без approval колонка остаётся
  `not_run`.
- Локальный репозиторий чистый, ветка и коммит зафиксированы в отчёте.

## 2. Pre-check (без драйвера)

Выполнить из корня репозитория и сохранить вывод в отчёт:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p adpi-core --test replay
cargo test -p adpi-core --test replay real_pipeline_replay_measurement -- --exact --nocapture
cargo test -p adpi-win --test filter
cargo test -p adpi-core --test live_site_matrix
cargo test -p adpi-core --test live_browser_baseline
cargo test -p adpi-core --test live_mock_soak
cargo build --workspace --locked --target x86_64-pc-windows-gnu
```

Ожидается: fmt без вывода, clippy без предупреждений, все тесты `ok`, сборка
`Finished`. Тесты `live_browser_baseline` без evidence-файла должны быть `ignored`,
а не `ok`: это защита от тихого «зелёного» прогона без измерений.

Focused-проверки IPC/CLI/service на этом коммите:

```powershell
cargo test -p adpi-cli --test pipe_transport
cargo test -p adpi-cli --test contract
cargo test -p adpi-cli --test doctor
cargo test -p adpi-service --test owner_sid
cargo test -p adpi-service --test service_app
cargo test -p adpi-service --test authorization
cargo test -p adpi-win --test ipc_pipe
cargo test -p adpi-win --test acl_pipe
cargo test -p adpi-win --test owner_file
cargo test -p adpi-win --test pipe_owner
```

Эти тесты работают с реальными локальными named pipes под обычным
пользователем: служба не устанавливается, драйвер не загружается, сеть не
используется.

Состояние CLI на текущем коммите:

```powershell
cargo run -p adpi-cli -- --help
```

`--help` печатает доступные и явно отложенные команды (включая `--json`) и
завершается с кодом 0.

Контракт вывода: результат команды идёт в stdout (отчёт `doctor` — при любом
вердикте), ошибки и предупреждения конфигурации — в stderr. В `--json`–режиме
один документ на запуск, а JSON-ошибка сохраняет код:
`{"status":"error","code":"...","message":"..."}`.

### 2.1 Что реально работает

- Windows CLI подключается к настоящему named pipe через `PipeTransport`
  (ленивое подключение при первой отправке кадра). Канал имеет имя
  `\\.\pipe\AdaptiveDPI.<owner SID>`; имя не собирается вручную.
- Owner SID разрешается тем же кодом, что и в службе:
  `ADPI_OWNER_SID` → доверенный `%ProgramData%\AdaptiveDPI\owner.sid` →
  SID текущего процесса. Токен процесса — fallback только когда ни переменная,
  ни файл не заданы. Файл читается через handle после проверки владельца и
  DACL (только plain allow-ACE, write-ACE — только на доверенные SID);
  present-but-untrusted файл **не** откатывается на токен процесса, а
  завершает команду ошибкой. Ошибка конфигурации owner SID выходит с кодом
  `owner_sid`, exit code 1, ещё до открытия транспорта; в `--json` остаётся
  один JSON-документ.
- Если owner SID корректен, но служба не установлена или не запущена, это
  другая ошибка: `transport_closed` (`IPC transport is closed`), exit code 1.
  `owner_sid` означает проблему с SID, а не отсутствие службы.
- `status`, `domains`, `log-tail` отвечают честно: при прикреплённом data path
  `pipeline=attached`, `windivert=loaded`, а `applied=true` только при
  совпадении версий store/pipeline, пустом списке skipped rules и отсутствии
  maintenance/paused. Домены без
  FileConfigStore остаются `memory_only` и не применяются к трафику.
- `doctor` получает от службы сериализованный `DoctorReport` и печатает его
  текст или JSON с вердиктом; exit code 0 только для `healthy`, иначе 1.
  Неизвестные драйвер, конфигурация, конфликты и fail-open дают `degraded`, а
  не ложный успех.
- `config validate config` проверяет поставляемую конфигурацию локально,
  печатает `configuration valid` и возвращает код 0. Предупреждения миграции
  (например, `schema.version_defaulted`) выводятся в stderr и не теряются;
  `config apply` сохраняет их и в JSON.
- `doctor --local` строит отчёт из локальных проб и выдаёт код 0 только для
  здоровой системы. На машине без службы и загруженного драйвера он ожидаемо
  возвращает 1; кроме того, проверка `fail_open` при `AdapterNotRunning` или
  `Unknown` даёт warning, поэтому даже без прочих ошибок вердикт будет
  `degraded`, а exit code — 1. Локально fail-open и загруженный драйвер не
  подтверждаются.

Бюджет ожидания ответа CLI — 15 s. Худший штатный ответ службы — control-loop
до 5 s плюс запись ответа до 5 s; бюджет строго больше этой суммы. Чтение идёт
по одному абсолютному дедлайну, поэтому медленный заголовок не продлевает
ожидание. Таймаут (`timed out ... the command outcome is unknown`, exit code 1)
не выглядит закрытым каналом; после снятия задержки свежее подключение снова
обслуживается.

### 2.2 Что не работает и не должно выглядеть успешным

- `config apply` — реальное применение control-plane-кандидата через
  FileConfigStore: служба атомарно публикует policy, version и skipped_rules,
  возвращает `scope=control_plane`, `pipeline_attached` и версии, а
  `applied=true` — только после того, как packet thread установил новый
  snapshot. Пока snapshot pending, `applied=false`; невалидный кандидат не
  меняет активный snapshot. CLI проверяет TOML локально до IPC: неверный
  кандидат даёт exit 2 и `invalid_config`, не доходя до службы. Отказ службы
  (`invalid_config`, `config_unreadable`) относится к кандидату, который дошёл
  до IPC, например если файлы изменились между проверкой и применением.
- `probe` отвечает `probe_unavailable`: при прикреплённом pipeline не
  подключён live per-domain probe; `config apply` уже подключён.
- `install`, `start`, `stop`, `uninstall` — реальные локальные SCM-команды,
  а не заглушки. Они выполнены в окне live-20261201200724 (кандидат 3c74a12);
  на текущем коммите повторно не прогонялись. `uninstall` не требует соседних `adpi-service.exe`/TOML —
  он работает по `install.json`; `install` требует полный набор файлов рядом
  с CLI.
- `update` и `update --check` подключены: нужен `ADPI_INSTALL_ROOT`, ключ
  закреплён, подпись проверяется через CNG. Без опубликованного релиза команда
  завершается `update_failed`; живой прогон против релиза не выполнялся.
- Браузерные проверки 2026-12-05 выполнены вручную (YouTube, x.com, discord.com).
  Формальный control-site A/B, полный journey (voice, GitHub clone), soak и
  аварийный stop/kill остаются **NOT RUN / BLOCKED**: локальные тесты IPC и
  драйверное окно этого не заменяют.

### 2.3 Что проверяет служба

- `WindowsLifecycle::start_bound` переводит `ServiceHost` в Running до старта
  IPC-потока: первый клиент никогда не видит Stopped-хост.
- Сервер использует `run_until`: предикат остановки проверяется только после
  записи кадра ответа, поэтому ack на `shutdown` уходит клиенту до остановки
  accept-loop.
- DACL канала разрешает ровно SID владельца и Administrators, наследование ACE
  запрещено, удалённые клиенты отклоняются, identity клиента проверяется
  impersonation token. Мутирующие команды требуют Administrators; владение
  каналом само по себе прав не даёт.

## 3. Mock/replay suite

Требования, которые проверяются без драйвера, закрываются конкретным тестом.
Browser-доступность проверена вручную 2026-12-05; формальный A/B и driver-level
поведение этими тестами не закрываются и остаются **BLOCKED / NOT RUN**. Полный набор:

```powershell
cargo test --workspace --all-targets --locked
```

| Требование | Тест | Команда |
|---|---|---|
| Неизвестный домен идёт direct | `unknown_domain_passes_without_mutation` | `cargo test -p adpi-core --test replay -- unknown_domain_passes_without_mutation` |
| Malformed-пакеты не теряются | `malformed_packets_are_forwarded_not_dropped` | `cargo test -p adpi-core --test replay -- malformed_packets_are_forwarded_not_dropped` |
| HTTP Host распознаётся и мутируется только для allowlist | `known_domain_is_mutated_and_injected` | `cargo test -p adpi-core --test replay -- known_domain_is_mutated_and_injected` |
| TLS SNI извлекается без расшифровки (парсер Task 5) | `sni_is_extracted_without_decryption` | `cargo test -p adpi-core --test classifier -- sni_is_extracted_without_decryption` |
| Непрерывный segmented ClientHello делит только последний фрагмент | `segmented_client_hello_transforms_only_the_contiguous_final_fragment` | `cargo test -p adpi-core --test pipeline -- segmented_client_hello_transforms_only_the_contiguous_final_fragment` |
| Реальный Pipeline измеряет inert handshake rate на replay corpus | `real_pipeline_replay_measurement` | `cargo test -p adpi-core --test replay real_pipeline_replay_measurement -- --exact --nocapture` |
| Duplicate не роняет счётчики | `duplicate_packets_are_replayed_without_drops` | `cargo test -p adpi-core --test replay -- duplicate_packets_are_replayed_without_drops` |
| Out-of-order сохраняет порядок захвата | `out_of_order_packets_keep_capture_order` | `cargo test -p adpi-core --test replay -- out_of_order_packets_keep_capture_order` |
| UDP без opt-in только распознаётся, не мутируется | `udp_is_parsed_for_exclusion_only` | `cargo test -p adpi-packet --test parse -- udp_is_parsed_for_exclusion_only` |
| UDP проходит pipeline байт в байт | `udp_packet_is_forwarded_byte_for_byte` | `cargo test -p adpi-core --test pipeline -- udp_packet_is_forwarded_byte_for_byte` |
| Production-фильтр ловит outbound DstPort и inbound SrcPort 80/443, входящие сразу direct, UDP/loopback/impostor исключены | `default_filter_excludes_loopback_impostor_and_udp` и `filter_is_a_direction_union_without_a_global_direction_predicate` | `cargo test -p adpi-win --test filter` |
| Loopback/impostor уходят direct | `impostor_and_loopback_packets_are_reinjected_direct` | `cargo test -p adpi-win --test mock_ffi -- impostor_and_loopback_packets_are_reinjected_direct` |
| Queue overflow уходит direct | `queue_limit_reinjects_the_overflow_packet_direct` | `cargo test -p adpi-win --test mock_ffi -- queue_limit_reinjects_the_overflow_packet_direct` |
| Fake/impostor не теряет ожидающий оригинал | `impostor_fake_does_not_forget_the_pending_original` | `cargo test -p adpi-win --test mock_ffi -- impostor_fake_does_not_forget_the_pending_original` |
| Watchdog-close ждёт выхода recv из FFI | `watchdog_close_from_send_waits_for_the_in_flight_recv` | `cargo test -p adpi-win --test shutdown -- watchdog_close_from_send_waits_for_the_in_flight_recv` |
| Close после таймаута довершается, поздний пакет не теряется | `recv_returning_after_the_close_timeout_finishes_the_close` | `cargo test -p adpi-win --test shutdown -- recv_returning_after_the_close_timeout_finishes_the_close` |
| Stop/kill не теряет пакеты | `pending_packets_are_reinjected_before_shutdown_and_close` | `cargo test -p adpi-win --test shutdown -- pending_packets_are_reinjected_before_shutdown_and_close` |

Все команды используют mock-биндинг WinDivert и синтетические пакеты: драйвер не
загружается, пользовательский трафик не читается.

### 3.1 Real Pipeline replay measurement

Команда использует общий `tests/fixtures/generate.rs` и реальный `Pipeline`,
а не `StandInPipeline`; сеть, драйвер и служба не участвуют:

```powershell
cargo test -p adpi-core --test replay real_pipeline_replay_measurement -- --exact --nocapture
```

Корпус: full allowed TLS, contiguous segmented TLS, out-of-order, duplicate,
overlap, truncated, trailing record, unsupported strategy, unknown TLS direct,
malformed control и UDP control. TLS handshake flow — это один синтетический
ClientHello вместе с SYN; control-пакеты исключены из handshake denominators.
Input handshake packets включает SYN и все фрагменты ClientHello.

Отношения:

- `inert_handshake_rate = direct_unsupported_flows / reassembled_flows`;
- `tail_transform_rate = reassembled_tail_transformed_flows / reassembled_flows`;
- `abandonment_rate = abandonment_count / input_handshake_flows`;
- `transform_rate = transformed_flows / input_handshake_flows`.

Детерминированный результат corpus: 35 input packets, 9 handshake flows,
33 handshake packets, 6 reassembled flows, 2 transformed flows, 1 tail transform,
5 direct unsupported flows, 1 abandonment; `pipeline.injected=2`,
`pipeline.fail_open.reassembled=5`, `pipeline.fail_open=5`, `adapter.fail_open=5`.
Соответствующие rates: `5/6`, `1/6`, `1/9`, `2/9`.

Это replay Step 1 Task 13, а не live measurement. Production packet loop должен
периодически вызывать `prune_pending_handshakes` для TTL abandonment; вызов
остаётся интеграционным требованием Task 7.

### 3.2 Mock synthetic accounting

```powershell
cargo test -p adpi-core --test live_mock_soak -- --nocapture
```

Тест прогоняет 10 000 синтетических пакетов через чистый pipeline с `FakeClock`,
ограниченной очередью на 128 пакетов, fake source/sink и fake metrics. Нет сна,
потоков, сети, драйвера и пользовательского трафика. Разрешённые пакеты получают
разные source port; перед каждым allowed handshake идёт отдельный SYN, поэтому origin gate
классифицирует поток и injection path срабатывает тысячу раз.
Тест печатает processed, forwarded, injected, sent, заполнение очереди,
`synthetic_p50_us`, `synthetic_p95_us` и `synthetic_throughput_pps`.
Это синтетический учёт (synthetic accounting), а не soak и не benchmark: реальный
`LocalMetrics` живёт в Windows-адаптере и в этот pure target не линкуется.

Фактический вывод на коммите с этим runbook:

```text
synthetic accounting: processed=10000 forwarded=9000 injected=1000 sent=11000 queue=128/128 synthetic_elapsed_ms=40 synthetic_p50_us=4 synthetic_p95_us=6 synthetic_throughput_pps=250000
```

Числа выведены из фиксированной синтетической стоимости пакета (2–6 µs), поэтому
одинаковы на любой машине и описывают фикстуру, а не железо. Заполнение очереди
доказывает только границу, которую держит тестовый producer, а не backpressure
pipeline. Это проверка отсутствия потерь и корректности отчётности, а не
измерение реального драйвера. Driver-level performance/soak gate остаётся
открытым до согласованного окна.

## 4. Что считается результатом

Разрешено сохранять только пять полей: `site`, `phase`, `status`,
`observed_at_utc`, `error_category`.

| Поле | Значения |
|---|---|
| `site` | `discord`, `youtube`, `twitter_x`, `github` |
| `phase` | `baseline`, `adaptive` |
| `status` | `pass`, `fail`, `not_run` |
| `observed_at_utc` | RFC 3339 UTC, ровно `YYYY-MM-DDTHH:MM:SSZ` |
| `error_category` | `none`, `dns`, `tls`, `timeout`, `http_status`, `navigation`, `unknown` |

Правила согласованности (проверяются тестами матрицы):

- `pass` и `not_run` допускают только `error_category=none`;
- `fail` требует конкретную категорию, `none` запрещён;
- `not_run` означает, что попытка не выполнялась, и не закрывает покрытие.

Запрещено сохранять: cookies, токены, заголовки авторизации, localStorage, HAR,
содержимое страниц, скриншоты ленты или профиля, URL с параметрами сессии.
Логин и 2FA не выполняются. Стена логина не делает строку `not_run`: правило
одно и описано в 4.1 — загруженная страница входа считается `pass` за
доступность, а непроверенный контент за ней помечается `not_run` отдельно в
отчёте.

Комментарии в evidence-файле запрещены: строки, начинающиеся с `#`, отклоняются
парсером, а не игнорируются. Файл содержит только строки с пятью полями.

### 4.1 Правило стены логина

Стена логина — одна ситуация и одно правило. Одна и та же попытка не может быть
записана одновременно как `pass` и как `not_run`.

- Навигация на probe URL загрузила основной документ, но вместо ленты показала
  форму входа, cookie-consent или interstitial. Доступность (reachability)
  подтверждена: строка evidence получает `status=pass`, `error_category=none`.
  Содержимое за стеной в этом прогоне не проверялось.
- Контент за аутентификацией (лента, профиль, поиск) не проверяется никогда:
  логин, 2FA и капча не выполняются. Это отдельное наблюдение; в отчёте оно
  помечается `not_run` в колонке покрытия контента, а не в evidence-строке.
- Если не загрузилась даже страница входа (DNS, TLS, timeout, 4xx/5xx,
  navigation), строка получает `fail` с конкретной категорией.
- `not_run` в evidence-строке остаётся только для случая, когда попытка
  навигации не выполнялась вообще: нет approval, нет MCP, окно не открыто.

Итог: `pass` (reachability) и отдельная пометка `not_run` (authenticated
content) относятся к разным наблюдениям и не противоречат друг другу. Если
наблюдение одно и то же, записывается ровно один статус.

### 4.2 Provenance

Гейт `live_browser_baseline` проверяет форму, полноту и здоровый baseline, но
не подлинность: вручную составленный файл с теми же полями пройдёт проверку.
Поэтому к каждому реальному результату оператор прикладывает в отчёте:

- `window_id` — идентификатор согласованного окна (или явная пометка, что
  browser-baseline выполнялся без драйвера);
- `mcp_log` — путь к журналу Browser MCP и его SHA-256;
- `evidence_sha256` — SHA-256 самого evidence-файла;
- `operator` и `recorded_at_utc` — кто и когда перенёс данные в отчёт.

Эти вложения проверяет человек при review. Без них browser-строка считается
неподтверждённой, даже если тест зелёный.

## 5. Browser A/B: порядок

Порядок целей фиксирован: Discord → YouTube → Twitter/X → GitHub. Для каждой
цели используется URL из матрицы (`tests/live/site_matrix.rs`).

### 5.1 Baseline (AdaptiveDPI выключен)

1. Убедиться, что служба AdaptiveDPI отсутствует: `sc.exe query AdaptiveDPI`
   сообщает «служба не установлена» (контракт окна требует отсутствия;
   `STOPPED` для окна — неготовое состояние, см. maintenance-window §2.2).
2. Зафиксировать UTC-время начала фазы.
3. Для каждой цели: открыть URL в новой вкладке, дождаться завершения навигации,
   определить статус, записать строку evidence, закрыть вкладку.
4. При `fail` повторить попытку один раз в течение двух минут. Повторный `fail`
   фиксируется с той же категорией.
5. Не использовать кэш, кнопки назад/вперёд и сохранённую сессию.

Критерии:

- `pass` — навигация завершилась, основной документ отдан с 2xx/3xx, нет
  error-page, certificate warning или таймаута. Стена логина или cookie-consent
  сама по себе не является сетевым отказом: страница загрузилась, значит `pass`
  за доступность. Контент за стеной не проверяется и помечается отдельно (4.1).
- `fail` — DNS-ошибка, TLS-ошибка, таймаут, 4xx/5xx на основном документе или
  навигационная ошибка браузера.
- `not_run` — попытка навигации не выполнялась (нет MCP, нет approval, окно не
  открыто). Требование логина само по себе не делает строку `not_run`: по 4.1
  загруженная стена логина — `pass`, а непроверенный контент — отдельная
  пометка `not_run` в отчёте.

### 5.2 Adaptive (AdaptiveDPI включён)

Выполняется только внутри согласованного окна, после шагов из
[maintenance-window.md](maintenance-window.md), по тому же порядку и тем же
критериям. Перед началом — контрольный ping/HTTPS. Если контроль не проходит,
фаза не начинается.

### 5.3 Сравнение

Сравнивается только доступность:

- `adaptive` не хуже `baseline` — кандидат на продолжение, но не доказательство
  packet-level корректности;
- `adaptive` хуже `baseline` хотя бы на двух целях — stop condition, rollback;
- любые `not_run` в evidence-строках — покрытие неполное, driver-level и
  browser-level gate открыты. Отдельная пометка «authenticated content:
  `not_run`» в отчёте не блокирует сравнение доступности, но и не позволяет
  утверждать, что контент за логином работает.

## 6. Evidence-файл

Файл создаётся вручную после прогона и хранится вне репозитория (например,
`%TEMP%\adpi-live-evidence.txt`). В git попадает только агрегат без пользовательских
данных.

Шаблон (угловые скобки заменяются значениями, строки с `<` не являются
доказательством; комментарии запрещены, поэтому в файле только строки полей):

```text
site=discord phase=baseline status=<pass|fail|not_run> observed_at_utc=<YYYY-MM-DDTHH:MM:SSZ> error_category=<none|dns|tls|timeout|http_status|navigation|unknown>
site=discord phase=adaptive status=<...> observed_at_utc=<...> error_category=<...>
site=youtube phase=baseline status=<...> observed_at_utc=<...> error_category=<...>
site=youtube phase=adaptive status=<...> observed_at_utc=<...> error_category=<...>
site=twitter_x phase=baseline status=<...> observed_at_utc=<...> error_category=<...>
site=twitter_x phase=adaptive status=<...> observed_at_utc=<...> error_category=<...>
site=github phase=baseline status=<...> observed_at_utc=<...> error_category=<...>
site=github phase=adaptive status=<...> observed_at_utc=<...> error_category=<...>
```

Проверка файла:

```powershell
$env:ADPI_LIVE_EVIDENCE = "$env:TEMP\adpi-live-evidence.txt"
cargo test -p adpi-core --test live_browser_baseline -- --ignored
Remove-Item Env:\ADPI_LIVE_EVIDENCE
```

Без переменной окружения оба ignored-теста падают с сообщением `BLOCKED: no live
evidence supplied`. Это ожидаемое поведение: scaffolding не должен проходить
молча.

Гейт требует:

- полную матрицу 4×2 без дублей;
- отсутствие `not_run` в evidence-строках — отложенный шаг не закрывает покрытие;
- здоровый baseline: каждая baseline-строка обязана быть `pass` с
  `error_category=none`. Baseline с `fail`/timeout не является контролем:
  сравнивать не с чем, поэтому файл отклоняется, а не читается как «adaptive
  лучше». Исключения «valid network control» в схеме нет — для него нужно
  отдельное поле, и оно не принимается из комментария или свободного текста.

Baseline-only прогон (без согласованного окна) проверяется отдельным
ignored-тестом `live_baseline_only_evidence_covers_all_four_targets`
(helper `ensure_baseline_is_usable`): он требует по одной baseline-строке на
каждый из четырёх сайтов и здоровый baseline (`pass`/`none`). Baseline с
`fail` или `not_run` отклоняется. Этот тест не заменяет A/B-гейт.

```powershell
$env:ADPI_LIVE_EVIDENCE = "$env:TEMP\adpi-baseline-only.txt"
cargo test -p adpi-core --test live_browser_baseline -- --ignored --exact live_baseline_only_evidence_covers_all_four_targets
Remove-Item Env:\ADPI_LIVE_EVIDENCE
```

Файл содержит только четыре `baseline`-строки; A/B-тесты при таком файле
ожидаемо падают, поэтому запускается только baseline-тест по точному имени.

Ошибки парсера называют известное поле или позицию токена; значения и имена
неизвестных полей редактируются. Случайно вставленный токен не попадёт в лог
или CI-транскрипт. Зелёный тест подтверждает форму, полноту и здоровый baseline,
но не подлинность: provenance-вложения из раздела 4.2 обязательны.

Provenance-блок заполняется в отчёте (не в evidence-файле). Без вложений из
раздела 4.2 browser-строка считается неподтверждённой.

```text
window_id=<id согласованного окна или no-driver baseline>
window_utc=<начало>..<конец>
evidence_sha256=<sha256 evidence-файла>
mcp_log=<путь> sha256=<sha256 журнала>
operator=<имя/роль> recorded_at_utc=<YYYY-MM-DDTHH:MM:SSZ>
```

Итоговая таблица для отчёта:

| Сервис | Baseline (UTC) | Baseline status | Adaptive (UTC) | Adaptive status | Вывод |
|---|---|---|---|---|---|
| Discord | | | | | |
| YouTube | | | | | |
| Twitter/X | | | | | |
| GitHub | | | | | |

Формулировки вывода ограничены: «доступность не изменилась», «доступность ухудшилась»,
«не проверено». Писать «fail-open подтверждён» по browser-результату запрещено.

## 7. Stop conditions

Остановиться немедленно, зафиксировать UTC и причину, при активном драйвере —
выполнить rollback из maintenance-window.md:

1. Контрольный `ping` или HTTPS не проходит два раза подряд.
2. `adaptive` падает на двух и более целях, где `baseline` был `pass`.
3. Браузер показывает ошибку сертификата, подмену страницы или captive portal.
4. Служба AdaptiveDPI не вернулась к отсутствию после окна за 30 секунд
   (`sc.exe query` всё ещё показывает службу) или показывает промежуточное
   состояние. Контракт окна требует отсутствия службы после pass-окна
   (см. maintenance-window §7); `STOPPED` — признак не-pass окна, а не успеха.
5. Растут queue drops, CPU занят на 100% дольше минуты, появляются BSOD/зависания.
6. Потеряна связь с владельцем или истекло согласованное окно.

Стена логина сама по себе не является stop condition: по правилу 4.1 загруженная
страница входа даёт `pass` за доступность, контент за ней помечается `not_run`,
а логин, 2FA и капча не вводятся.

После любого stop condition новые попытки не выполняются до отдельного approval.

## 8. Post-run

- Вернуть исходное состояние: AdaptiveDPI не установлен (контракт окна §7),
  zapret работает.
- Повторить `ping` и HTTPS-контроль, записать результат.
- Проверить `git status --short`: `config/` не изменён.
- Заполнить отчёт: что выполнено, что `not_run`, что BLOCKED.
- Удалить evidence-файл после переноса агрегата в отчёт.

## 9. Ограничения

- Browser-проверка не измеряет RST/retransmission и не видит, какие пакеты ушли
  изменёнными.
- Mock synthetic accounting измеряет только чистый pipeline на синтетике; его
  p50/p95 и throughput нельзя приводить как driver-level или сетевые показатели.
- IP-блокировки не обходятся, ECH скрывает SNI, QUIC-контур opt-in и по умолчанию выключен.
- Пока реальное окно не выполнено, продукт остаётся alpha.

## 10. Task 14: реальные journey и ограниченный soak

Код подготовлен, но ни один live-шаг Task 14 не выполнялся: результаты ниже
помечены BLOCKED. Раздел 4 задаёт схему browser A/B из пяти полей; этот раздел
задаёт вторую, отдельную схему JSON для journey/soak. Они не заменяют друг
друга и не закрывают driver-level gate.

### 10.1 Что делает код и что делает оператор

tests/live/journey_soak.rs содержит:

- чистый план из шести шагов: control baseline плюс пять journey;
- расчёт p50/p95 nearest-rank, throughput, stop-решения и валидатор JSON;
- обязательную фазу результата: control = `baseline`, journey = `adaptive`;
- три ignored/env-gated теста: бюджет, HTTPS-control-проба и гейт готового JSON.

Файл подключён отдельным test target:
`cargo test -p adpi-core --test live_journey_soak`. Task 10 команды
(`--test live_site_matrix`, `--test live_browser_baseline` и `--test site_matrix`
в adpi-win) больше не компилируют и не запускают Task 14 тесты.

Target собирает и модуль Task 10 через `#[path = "site_matrix.rs"]`, поэтому
он содержит и live-кейсы Task 10. Запуск с `--ignored` **без** `--exact`
выполнит их из soak-target: все команды 10.3 используют `--exact`. Обычный
прогон без `--ignored` даёт 5 ignored (3 Task 14 + 2 Task 10), не открывает
сокеты, не трогает драйвер и не запускает браузер. Control-проба — единственный сетевой путь в коде Task 14 —
выполняет один HTTPS/443 запрос через системный `curl` (тот же TLS-путь, что у
браузерных journey) и принимает только строку статуса 2xx/3xx. Отдельная
TCP-проба не используется: ошибка TLS, таймаут, 4xx/5xx, неразбираемый ответ
или отсутствие `curl` означают потерю control и BLOCKED. Остальные journey
выполняет оператор вручную: Discord connect/voice, YouTube playback и X feed
требуют браузера и визуального подтверждения; GitHub clone выполняется
фиксированной командой. Код не сохраняет тело ответа, заголовки, cookie, токены
и URL с параметрами сессии.

### 10.2 Owner approval до запуска

Без approval поля остаются not_run/blocked, а live-тесты не запускаются.
Владелец фиксирует в отчёте:

```text
window_id=<идентификатор окна: латиница, цифры, - _ .; без пробелов>
owner_approver=<роль> approved_at_utc=<YYYY-MM-DDTHH:MM:SSZ>
candidate_commit=<полный git rev-parse HEAD, 40 hex> config_version=<токен> filter_id=<токен>
window_utc=<начало>..<конец>
budget_seconds=<470..900>
adapter=<реальный адаптер> owner_of_session=<роль оператора>
```

Бюджет по умолчанию, когда `ADPI_SOAK_SECONDS` не задан, — 600 с. Нижняя
граница согласованного бюджета — 470 с: гейт в
`tests/live/journey_soak.rs` (`verify_soak_budget` и
`parse_soak_budget`) отвергает всё, что ниже, включая 120 и 300 с; верхняя
граница — 900 с. Число 470 — арифметика констант харнесса (пять journey по
30 с, два полных control-наблюдения по десять проб с `--max-time` 10 с
каждое и 120 с накладных расходов), а не доказательство, что рецепты 10.3
укладываются в бюджет: сам раздел 10.3 помечен BLOCKED/redesign.

window_id, operator, config_version, filter_id — только токены из
[A-Za-z0-9._-], не длиннее 128 символов; слова bearer, token, secret, cookie,
password, credential, authorization, session отклоняются. candidate_commit —
ровно 40 hex, то есть полный SHA из `git rev-parse HEAD`. Короткие формы
допустимы только в тестовых fixtures: гейт их отклоняет, потому что короткий
SHA нельзя сравнить с HEAD. На гейте обязателен `ADPI_CANDIDATE_COMMIT` с тем
же значением: отсутствие переменной,
расхождение с evidence или с текущим HEAD — incomplete/BLOCKED. Попытка
записать credential вместо токена приводит к отказу, а значение не попадает в
сообщение об ошибке.

### 10.3 Точная процедура (строгий порядок)

> **BLOCKED / REDESIGN.** Приведённые ниже «точные» PowerShell-рецепты
> измерения — непроверенный набросок, **не live-гейт**. Ни один из них не
> выполнялся и не может служить основанием для результата Task 14.
> Измерение latency, throughput, CPU и памяти переносится в Rust-харнесс
> (`tests/live/journey_soak.rs`), где его можно проверять default-тестами до
> согласованного окна; этот раздел сохраняется только как описание намерения.
> Утверждения, что описанная здесь процедура укладывается в худший случай
> 470 с и что CPU-выборка покрывает весь шаг, **сняты как недоказанные**:
> 470 с — арифметика констант кода, а не измерение рецептов, а фоновый сбор
> с `-MaxSamples $iterations` при интервале 1 с даёт не более 10 с выборки
> для шага длительностью до 30 с. Пока измерение не перенесено, раздел
> остаётся BLOCKED.

Шаги выполняются по порядку. Пропуск шага не компенсируется более поздним
измерением; повтор после отказа возможен только с новым approval.

1. Pre-check и кандидат. Из корня репозитория прогнать pre-check раздела 2,
   подтвердить чистый `git status --short`. Зафиксировать полный SHA:
   `$candidate = (git rev-parse HEAD).Trim()` и записать его в отчёт.
2. Исходное состояние. AdaptiveDPI не установлен (`sc.exe query AdaptiveDPI`
   сообщает «служба не установлена»; `STOPPED` для окна — неготовое состояние,
   см. maintenance-window §2.2); zapret работает как обычно (записать
   `zapret_before=working` в provenance 10.6).
3. Control baseline (фаза `baseline`, AdaptiveDPI выключен). Выполнить HTTPS-
   проверку вне allowlist Task 10 **тем же запросом, что и ignored-гейт**
   (`control_https_probe` в `tests/live/journey_soak.rs`): HEAD,
   `--proto =https`, без следования редиректам (`--max-redirs 0`), таймауты
   подключения 5 с и полный 10 с, разбор первой строки ответа и приём только
   2xx/3xx:

   ```powershell
   $head = curl.exe --silent --show-error --head --proto "=https" --max-redirs 0 --connect-timeout 5 --max-time 10 https://example.com/
   $statusLine = ($head | Select-Object -First 1)
   if ($statusLine -notmatch '^HTTP/[0-9.]+ (\d{3})') { $stopReason = "network_loss" }
   else {
     $status = [int]$Matches[1]
     if ($status -lt 200 -or $status -ge 400) { $stopReason = "network_loss" }
   }
   ```

   `-L` не используется: 3xx принимается как есть, без перехода. Любой другой
   код, ошибка TLS, таймаут, неразбираемая строка или отсутствие `curl` —
   `stop_reason=network_loss` и BLOCKED; journey не начинаются. Заголовки
   ответа не сохраняются и не попадают в отчёт.

   **Control-строка evidence JSON строится только из этого наблюдения шага 3.**
   Повторить ту же HEAD-пробу `$iterations` раз (в примере 10); каждая
   итерация измеряется `Stopwatch`, полное время шага — вторым `Stopwatch`:

   ```powershell
   $iterations = 10
   $latencies = [System.Collections.Generic.List[double]]::new()
   $run = [System.Diagnostics.Stopwatch]::StartNew()
   for ($i = 1; $i -le $iterations; $i++) {
     $probe = [System.Diagnostics.Stopwatch]::StartNew()
     $head = curl.exe --silent --show-error --head --proto "=https" --max-redirs 0 --connect-timeout 5 --max-time 10 https://example.com/
     $probe.Stop()
     $statusLine = ($head | Select-Object -First 1)
     if ($statusLine -notmatch '^HTTP/[0-9.]+ (\d{3})') { throw 'network_loss' }
     $status = [int]$Matches[1]
     if ($status -lt 200 -or $status -ge 400) { throw 'network_loss' }
     $latencies.Add($probe.Elapsed.TotalMilliseconds)
   }
   $run.Stop()
   $elapsedMs = [int64]$run.Elapsed.TotalMilliseconds
   $sorted = @($latencies | Sort-Object)
   $rank50 = [int][math]::Max(1, [math]::Ceiling($sorted.Count * 50 / 100))
   $rank95 = [int][math]::Max(1, [math]::Ceiling($sorted.Count * 95 / 100))
   $p50us = [int64][math]::Round($sorted[$rank50 - 1] * 1000)
   $p95us = [int64][math]::Round($sorted[$rank95 - 1] * 1000)
   $throughput = [int][math]::Floor($iterations * 60000 / $elapsedMs)
   ```

   `iterations` — число завершённых HEAD-проб (`$iterations = 10`, минимум 10);
   `latency.samples = $iterations` (число sample-ов; для pass-строки равенство
   обязательно); p50/p95 — nearest-rank (ранг `ceil(n*p/100)`, минимум 1), в
   JSON в микросекундах; `throughput_ops_per_minute` — целочисленное деление.
   Процесс control-строки — `curl.exe`, но CPU и memory для неё **не
   измеряются**: AdaptiveDPI выключен, строка описывает только доступность
   сети. В JSON пишется `cpu_peak_percent = 0`, `memory_peak_mb = 0`
   (неприменимо, а не «нулевая нагрузка») и `queue_drops = 0`: источника
   счётчика при выключенном AdaptiveDPI нет. Любые ненулевые
   `cpu_peak_percent`/`memory_peak_mb` в control-строке сфабрикованы
   (измерить их нечем: служба остановлена) — гейт такой JSON отклоняет как
   incomplete/BLOCKED. Завершённый pass-шаг с любым положительным delta всё
   равно даёт `metrics_unavailable`/BLOCKED, и гейт такой JSON не примет.
4. Вход в согласованное окно Task 9. `config_version` и `filter_id` из approval —
   только ожидания оператора (`--config-version`/`--filter-id` окна): контракт
   связывает версию и filter id, наблюдаемые в `adpi-cli status --json`, и падает
   fail-closed при расхождении; значения approval не применяются к службе и не
   выдаются за наблюдаемые. Службу запускает само окно (`adpi-cli start` внутри
   контроллера); вручную `sc.exe start` не выполняется. `RUNNING` проверяется по
   status-документу окна (`pipeline=attached`, `state=running`, `applied=true`),
   а не по `sc.exe query`. Если окно не открыто владельцем — шаг `not_run` и
   прогон не продолжается.
5. Status pipeline attached и захват provenance. До первого journey выполнить
   `adpi-cli status --json`, убедиться, что в выводе есть pipeline и
   `metrics.snapshot` (latency, queue_drops), и сохранить вывод в файл —
   этот файл войдёт в provenance 10.6:

   ```powershell
   $statusBeforePath = Join-Path $env:TEMP "adpi-status-before.json"
   adpi-cli status --json > $statusBeforePath
   (Get-FileHash -Algorithm SHA256 -Path $statusBeforePath).Hash
   ```

   Нет источника метрик — `stop_reason=metrics_unavailable`, BLOCKED; нули не
   подставляются. Журнал Browser MCP за окно оператор сохраняет вручную в
   `%TEMP%\adpi-mcp.log` (транскрипт сессии за шаги 3–9) и фиксирует SHA-256:

   ```powershell
   $mcpLog = Join-Path $env:TEMP "adpi-mcp.log"
   (Get-FileHash -Algorithm SHA256 -Path $mcpLog).Hash
   ```

   Оба файла — вне репозитория, рядом с evidence JSON шага 8.
6. Journeys в фиксированном порядке. Измерение CPU/памяти переносится в
   Rust-харнесс; блок PowerShell ниже — непроверенный набросок, не live-гейт.
   В нём один `Start-Job` с `-MaxSamples $iterations` стартует до часов,
   но при интервале 1 с и десяти итерациях выборка покрывает не более 10 с,
   тогда как шаг может длиться до 30 с: **CPU-колонка не покрывает весь
   шаг**. Утверждение об обратном снято как недоказанное. Memory в наброске —
   максимум `WorkingSet64 / 1MB` по итерациям. Для каждого шага:

   `t_before` — UTC и `queue_drops_before` из свежего `adpi-cli status --json`;
   выполнить действие из таблицы; `t_after` и `queue_drops_after` из нового
   вызова `status --json` после остановки часов;
   `delta = after - before` (счётчик кумулятивный, в JSON пишется delta, не
   абсолютное значение). Если `after < before` — счётчик сброшен, это
   `metrics_unavailable`. Если `delta > 0` — рост дропов за шаг, это
   failure/`metrics_unavailable`, прогон останавливается.
   Процесс для всех пяти service-строк — `adpi-service` (служба
   AdaptiveDPI); другой процесс не подставляется. Точные команды на шаг
   (English Windows; ниже fallback для локализованной):

   ```powershell
   $iterations = 10
   $latencies = [System.Collections.Generic.List[double]]::new()
   $proc = Get-Process -Name adpi-service -ErrorAction Stop | Select-Object -First 1
   $memPeakMb = 0

   $counter = '\Process(adpi-service)\% Processor Time'
   try { $null = Get-Counter -Counter $counter -MaxSamples 1 -SampleInterval 1 -ErrorAction Stop }
   catch {
     # Локализованная Windows: перевести English-имена через тот же Perflib,
     # которым пользуется Get-Counter, и проверить набор через -ListSet.
     $perflib = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib'
     $loc = @{}
     $raw = (Get-ItemProperty -Path (Join-Path $perflib 'CurrentLanguage') -Name Counter).Counter
     for ($i = 0; $i + 1 -lt $raw.Count; $i += 2) {
       $id = 0
       if ([int]::TryParse([string]$raw[$i], [ref]$id) -and $raw[$i + 1]) { $loc[$id] = [string]$raw[$i + 1] }
     }
     $en = @{}
     $rawEn = (Get-ItemProperty -Path (Join-Path $perflib '009') -Name Counter).Counter
     for ($i = 0; $i + 1 -lt $rawEn.Count; $i += 2) {
       $id = 0
       if ([int]::TryParse([string]$rawEn[$i], [ref]$id) -and $rawEn[$i + 1]) { $en[[string]$rawEn[$i + 1]] = $id }
     }
     $cpuName = $loc[$en['% Processor Time']]
     $procSetName = $loc[$en['Process']]
     if (-not $cpuName -or -not $procSetName) { throw 'metrics_unavailable: no localized counter names' }
     if (-not (Get-Counter -ListSet $procSetName -ErrorAction SilentlyContinue)) { throw 'metrics_unavailable: Process counter set missing' }
     $counter = "\$procSetName(adpi-service)\$cpuName"
   }
   # Непроверенный набросок: выборка идёт параллельно действиям, но
   # -MaxSamples $iterations при интервале 1 с покрывает только ~10 с,
   # а не весь шаг до 30 с. Не является live-гейтом; измерение переходит
   # в Rust-харнесс.
   $job = Start-Job -ScriptBlock {
     param($c, $n)
     Get-Counter -Counter $c -SampleInterval 1 -MaxSamples $n -ErrorAction Stop |
       ForEach-Object { $_.CounterSamples[0].CookedValue }
   } -ArgumentList $counter, $iterations
   try {
     $queueBefore = (adpi-cli status --json | ConvertFrom-Json).metrics.snapshot.queue_drops
     $tBefore = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
     $run = [System.Diagnostics.Stopwatch]::StartNew()
     for ($i = 1; $i -le $iterations; $i++) {
       $probe = [System.Diagnostics.Stopwatch]::StartNew()
       # <действие строки из таблицы: Discord / YouTube / X / GitHub>
       $probe.Stop()
       $latencies.Add($probe.Elapsed.TotalMilliseconds)
       $proc.Refresh()
       $memPeakMb = [math]::Max($memPeakMb, [int64][math]::Ceiling($proc.WorkingSet64 / 1MB))
     }
     $run.Stop()  # часы останавливаются здесь: остановка и разбор фонового
                   # сбора в измеренное время не входят
     $elapsedMs = [int64]$run.Elapsed.TotalMilliseconds
     $queueAfter = (adpi-cli status --json | ConvertFrom-Json).metrics.snapshot.queue_drops
     $tAfter = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
   }
   finally {
     Stop-Job $job | Out-Null
     $cpuValues = @(Receive-Job $job -ErrorAction SilentlyContinue)
     Remove-Job $job -Force | Out-Null
   }
   $cpuRawPeak = ($cpuValues | Measure-Object -Maximum).Maximum
   $cpuPeak = [int][math]::Min(100, [math]::Round($cpuRawPeak / [Environment]::ProcessorCount))
   $sorted = @($latencies | Sort-Object)
   $rank50 = [int][math]::Max(1, [math]::Ceiling($sorted.Count * 50 / 100))
   $rank95 = [int][math]::Max(1, [math]::Ceiling($sorted.Count * 95 / 100))
   $p50us = [int64][math]::Round($sorted[$rank50 - 1] * 1000)
   $p95us = [int64][math]::Round($sorted[$rank95 - 1] * 1000)
   $throughput = [int][math]::Floor($iterations * 60000 / $elapsedMs)
   ```

   `cpu_peak_percent` — максимум фоновой выборки за шаг, делённый на
   `[Environment]::ProcessorCount` и округлённый; `memory_peak_mb` — максимум
   `WorkingSet64 / 1MB` по итерациям; `elapsed_ms` — только время цикла
   действий (остановка и разбор фонового сбора после остановки часов в него
   не входят, поэтому throughput считается из чистого времени действий);
   `latency.samples` — число sample-ов: для pass-строки равно `iterations`
   (по одному latency-sample на итерацию), при этом `iterations >= 10`.
   Сумма `elapsed_ms` всех шести строк не должна превышать ни
   `duration_budget_seconds*1000`, ни `span*1000`, где span — measurement span
   (`ended_at_utc - started_at_utc`, шаги 3–8); span обязан быть больше нуля.
   Сумма длительностей всех шести шагов плюс накладные расходы (запуск службы,
   `status --json`, повторный control, запись JSON и сам гейт) обязана
   укладываться в `duration_budget_seconds`, иначе гейт возвращает BLOCKED;
   нижняя граница бюджета — 470 с, проверяется кодом. Число 470 — оценка
   констант (`JOURNEY_STEP_CAP_SECONDS`, `CONTROL_OBSERVATIONS`,
   `CONTROL_PROBE_ITERATIONS`, `CONTROL_PROBE_MAX_SECONDS`,
   `SOAK_OVERHEAD_SECONDS`) функцией `worst_case_soak_seconds` в
   `tests/live/journey_soak.rs`, а **не** измерение или доказательство, что
   рецепты этого раздела укладываются в 600 с по умолчанию. Гейт харнесса
   отвергает завершённый документ с мёртвой CPU-колонкой (все пять
   service-строк с `cpu_peak_percent = 0`) как incomplete/BLOCKED: это
   требование к будущему измерению в Rust, а не к непроверенному блоку выше.
   Control-строка при этом всегда 0/0: AdaptiveDPI выключен, измерять нечего.
   После последнего journey сохранить финальный вывод статуса для provenance:

   ```powershell
   $statusAfterPath = Join-Path $env:TEMP "adpi-status-after.json"
   adpi-cli status --json > $statusAfterPath
   (Get-FileHash -Algorithm SHA256 -Path $statusAfterPath).Hash
   ```
7. Stop и повтор control. Остановить службу AdaptiveDPI: этим закрывается окно
   Task 9 (адаптивных измерений и доступа к драйверу больше нет), но
   согласованное окно Task 14 остаётся открытым. Оно покрывает повторный
   control здесь и гейт шага 9 и закрывается только после шага 9.
   Повторить то же десятипробное HTTPS-наблюдение из шага 3 (тот же цикл на
   `$iterations = 10`, тот же HEAD-запрос, то же правило 2xx/3xx, тот же запрет
   редиректов; в худшем случае — вторые ~100 с из расчёта ~470 с) и записать
   UTC и `post_run_control=<pass|fail>` в provenance раздела 10.6. Этот повтор —
   **только provenance**: он не добавляет вторую control-строку в evidence
   JSON, не участвует в расчёте `iterations`, latency, p50/p95 и throughput
   control-строки и не заменяет наблюдение шага 3. При не-2xx/3xx после
   останова записать fail и выполнить rollback по maintenance-window.md;
   новый прогон — только с новым approval по 10.2.
8. Evidence. Записать JSON по схеме 10.4 **вне репозитория** (например,
   `%TEMP%\adpi-task14-soak.json`) в кодировке UTF-8 **без BOM**. Явно задать
   кодировку через .NET: `Out-File -Encoding UTF8` в PowerShell 5.1 добавляет
   BOM, а гейт принимает только чистый UTF-8.

   ```powershell
   $evidencePath = Join-Path $env:TEMP "adpi-task14-soak.json"
   $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
   [System.IO.File]::WriteAllText($evidencePath, $json, $utf8NoBom)
   $bytes = [System.IO.File]::ReadAllBytes($evidencePath)
   if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { throw 'evidence must be UTF-8 without BOM' }
   $sha = (Get-FileHash -Algorithm SHA256 -Path $evidencePath).Hash
   ```

   Гейт читает файл как UTF-8; BOM или некорректная кодировка дают
   `soak evidence is not valid UTF-8 JSON`. Ошибка кодировки — это тоже
   `BadJson`, а не ошибка чтения: нечитаемый файл даёт `Unreadable`, а
   байты, не являющиеся валидным UTF-8, — `BadJson`. Все артефакты прогона —
   evidence JSON, оба вывода `status --json` (шаги 5–6), журнал Browser MCP и
   временный каталог клона — создаются вне рабочего дерева. Файл внутри
   репозитория делает `git status --porcelain` непустым, и гейт шага 9 вернёт
   incomplete/BLOCKED — даже если путь покрыт ignore-правилами: каноническая
   проверка местоположения не зависит от git-статуса.
   В git попадает только агрегат без данных.
9. Гейт (в пределах согласованного окна Task 14, после измерений; служба уже
   остановлена, драйвер не активен). Перед гейтом `git status --porcelain`
   обязан быть пустым: любой изменённый или неотслеженный файл, включая
   артефакты прогона внутри репозитория, даёт incomplete/BLOCKED.
   Дополнительно сам гейт отклоняет evidence-путь внутри репозитория по
   канонизированному префиксу (`reject_evidence_inside_repo`):
   `git status --porcelain` не видит ignored-пути, поэтому проверка
   местоположения не зависит от git-статуса и ignore-правил. Тесты
   запускаются по одному, в указанном порядке, с `--test-threads=1` и
   `--exact`; иначе фильтр может захватить чужие тесты, а параллельный запуск
   смешает шаги:

```powershell
$env:ADPI_LIVE_SITE_MATRIX="1"
$env:ADPI_LIVE_JOURNEYS="1"
$env:ADPI_SOAK_SECONDS="600"
$env:ADPI_SOAK_EVIDENCE=Join-Path $env:TEMP "adpi-task14-soak.json"
$env:ADPI_CANDIDATE_COMMIT=(git rev-parse HEAD).Trim()
if (git status --porcelain) { throw 'BLOCKED: git status --porcelain is not empty' }
cargo test -p adpi-core --test live_journey_soak -- --ignored --test-threads=1 --exact task14_live_soak_budget_env_value_is_valid
cargo test -p adpi-core --test live_journey_soak -- --ignored --test-threads=1 --exact task14_live_control_probe_marks_loss_as_blocked
cargo test -p adpi-core --test live_journey_soak -- --ignored --test-threads=1 --exact task14_live_journey_soak_evidence_is_complete_and_unblocked
Remove-Item Env:ADPI_LIVE_SITE_MATRIX, Env:ADPI_LIVE_JOURNEYS, Env:ADPI_SOAK_SECONDS, Env:ADPI_SOAK_EVIDENCE, Env:ADPI_CANDIDATE_COMMIT
```

   `ADPI_SOAK_SECONDS` должен совпадать с `metadata.duration_budget_seconds`:
   гейт сравнивает их и при расхождении даёт incomplete; значения ниже
   `worst_case_soak_seconds()` (470 с) и выше 900 с отклоняются. Первый тест
   проверяет значение env без сети: оно принято, не меньше 470 с и равно тому,
   что видит гейт; агрегатную проверку суммы elapsed и span делает третий тест.
   Второй делает один
   HTTPS-запрос к control тем же HEAD-методом и правилом 2xx/3xx, что и шаг 3,
   и при не-2xx/3xx падает с BLOCKED. Третий связывает evidence с
   `ADPI_SOAK_SECONDS`, `ADPI_CANDIDATE_COMMIT`, текущим HEAD и чистым
   `git status --porcelain` (грязный checkout — incomplete), отклоняет
   evidence-путь внутри репозитория по канонизированному префиксу даже при
   игнорировании git, затем проверяет полноту, фазы, фиксированный порядок
   services, сумму elapsed, span окна (`span > 0` и `sum(elapsed_ms) <=
   span*1000`), нулевые `queue_drops` в завершённых pass-строках, равенство
   `samples == iterations` и `iterations >= 10` в pass-строках, control 0/0
   (ненулевые control-ресурсы сфабрикованы), живую CPU-колонку (не все нули),
   отсутствие пары 0/0 в service-строках, `p50 <= p95 <= elapsed_ms*1000`
   и здоровье control. Неверная граница `samples*p50_us <= elapsed_ms*1000`
   удалена: nearest-rank p50 — пятая из десяти проб, поэтому сумма проб
   больше шести p50, и умножать медиану на все десять проб нельзя.
   Без гейтов тесты остаются ignored; отсутствие evidence — ошибка, а не
   проход.
10. Rollback. Согласованное окно Task 14 закрывается в конце шага 9; этот шаг
    выполняется после закрытия и не даёт измерений. Если драйвер был активен,
    вернуть исходное состояние по maintenance-window.md: служба отсутствует
    (контракт окна §7), zapret работает (записать `zapret_after=<working|restored>` в provenance
    10.6), control повторён, UTC записан. Проверить
    `git status --short`: `config/` не изменён.

| Journey | slug | Действие в окне | Подтверждение |
|---|---|---|---|
| Discord connect | `discord_connect` | `https://discord.com/app`, основной документ загружен | доступность; за стеной логина — отдельная пометка по 4.1 |
| Discord voice | `discord_voice` | тот же URL, оператор подключается к согласованному голосовому каналу и слышит звук | визуально/на слух оператором; логин и 2FA не вводятся |
| YouTube playback | `youtube_playback` | `https://www.youtube.com/`, публичное видео запущено и воспроизведение продолжается | оператор подтверждает ход воспроизведения |
| X feed | `twitter_feed` | `https://x.com/`, лента загружена | по 4.1 стена логина = pass доступности, контент за ней — not_run отдельно |
| GitHub clone | `github_clone` | `git clone --depth 1 https://github.com/octocat/Hello-World.git <temp dir>`, затем удалить только созданный каталог | код возврата 0 и завершение клона |

### 10.4 Схема evidence JSON

`started_at_utc..ended_at_utc` — это measurement span: начало шага 3 (первое
control-измерение) и конец шага 8 (запись JSON). Согласованное окно Task 14
шире: оно открывается в начале шага 3 и закрывается только после гейта шага 9;
шаг 10 выполняется после закрытия и измерений не даёт. Гейт шага 9
выполняется внутри согласованного окна, но вне measurement span — его время в
`elapsed_ms` строк не входит, а границы окна фиксируются в provenance
(`window_utc` в 10.6). Состояние zapret в evidence не пишется: оно фиксируется
только в provenance (`zapret_before` из шага 2, `zapret_after` из шага 10).

Верхний уровень (ровно эти 12 ключей, лишние отклоняются):

| Поле | Тип | Правило |
|---|---|---|
| schema_version | string | только task14-journey-soak-v2 |
| window_id | string | токен approval |
| operator | string | токен роли |
| candidate_commit | string | ровно 40 hex (полный HEAD), равен ADPI_CANDIDATE_COMMIT и текущему HEAD; короткие формы — только fixtures |
| config_version | string | токен |
| filter_id | string | токен |
| started_at_utc | string | measurement span, начало шага 3 |
| ended_at_utc | string | measurement span, конец шага 8; строго позже начала (span > 0), span <= бюджета и span*1000 >= суммы elapsed_ms |
| duration_budget_seconds | number | 1..=900, равен ADPI_SOAK_SECONDS |
| stop_reason | string | completed, network_loss, duration_exceeded, metrics_unavailable, owner_abort |
| control | object | результат control baseline, 9 ключей ниже, phase=baseline, resources всегда 0/0 |
| services | array | ровно пять объектов, по одному на journey slug, в фиксированном порядке таблицы, phase=adaptive |

Объект результата (ровно 9 ключей; control и каждый элемент services):

| Поле | Тип | Правило |
|---|---|---|
| journey | string | control_baseline, discord_connect, discord_voice, youtube_playback, twitter_feed, github_clone |
| phase | string | baseline только для control_baseline, adaptive только для пяти services |
| status | string | pass, fail, not_run, blocked |
| error_category | string | none, dns, tls, timeout, http_status, navigation, unknown; fail требует не-none, остальные — none |
| iterations | number | завершённые циклы; для pass-строк `>= 10` (полный цикл шагов 3 и 6) |
| elapsed_ms | number | длительность шага, > 0 для pass; сумма по шести объектам <= budget*1000 и <= span*1000 (span — measurement span) |
| latency.samples | number | для pass-строк равен `iterations` (по одному sample на итерацию) |
| latency.p50_us | number | nearest-rank p50 в микросекундах, > 0 для pass, <= p95 <= elapsed_ms*1000; границы `samples*p50_us <= elapsed_ms*1000` больше нет (p50 — пятая из десяти проб) |
| latency.p95_us | number | nearest-rank p95 в микросекундах, > 0 для pass, <= elapsed_ms*1000 |
| throughput_ops_per_minute | number | ровно iterations * 60000 / elapsed_ms, целочисленное деление; время фонового CPU-сбора в `elapsed_ms` не входит |
| resources.cpu_peak_percent | number | 0..=100, нормализовано на число логических ядер; для service-строк ожидается максимум выборки процесса adpi-service из Rust-харнесса (набросок 10.3 не покрывает весь шаг); 0 допустим в отдельной строке только при измеренном memory > 0, но не во всех пяти строках сразу (мёртвая колонка — incomplete); для control всегда 0 = not applicable, ненулевое значение сфабриковано |
| resources.memory_peak_mb | number | MiB, 0..=1048576; для service-строк WorkingSet64 adpi-service и строго > 0; пара 0/0, скопированная из control-строки, даёт incomplete; для control всегда 0 = not applicable, ненулевое значение сфабриковано |
| resources.queue_drops | number | прирост счётчика за шаг (after - before), не абсолютное значение; для `stop_reason=completed` и status=pass ровно 0, любое положительное значение — incomplete/BLOCKED |

Пример формы (не результат; значения вымышлены):

```json
{
  "schema_version": "task14-journey-soak-v2",
  "window_id": "window-2026-11-30-01",
  "operator": "owner",
  "candidate_commit": "bada87e0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6",
  "config_version": "config-v3",
  "filter_id": "filter-v2",
  "started_at_utc": "2026-11-30T10:00:00Z",
  "ended_at_utc": "2026-11-30T10:08:00Z",
  "duration_budget_seconds": 600,
  "stop_reason": "completed",
  "control": {
    "journey": "control_baseline",
    "phase": "baseline",
    "status": "pass",
    "error_category": "none",
    "iterations": 10,
    "elapsed_ms": 6000,
    "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
    "throughput_ops_per_minute": 100,
    "resources": { "cpu_peak_percent": 0, "memory_peak_mb": 0, "queue_drops": 0 }
  },
  "services": []
}
```

В реальном файле services содержит пять таких же объектов, по одному на
каждый slug в фиксированном порядке таблицы. Control в примере — 0/0: любые
ненулевые control-ресурсы были бы сфабрикованы (AdaptiveDPI выключен,
измерить нечем), гейт их отклоняет. Measurement span примера
(10:00:00Z..10:08:00Z, 480 с) покрывает измерения шагов 3–8; гейт шага 9
выполняется следом внутри согласованного окна, границы которого фиксируются в
provenance (`window_utc` в 10.6) и закрываются в пределах бюджета 600 с.
Запрещены дополнительные ключи, комментарии, произвольный текст,
URL с параметрами, HAR, скриншоты, содержимое страниц и заголовки. Ошибки
парсера называют известное поле или позицию, но не значение.

### 10.5 Stop conditions и BLOCKED

Прогон помечается BLOCKED и останавливается немедленно, если:

1. HTTPS-control вернул не 2xx/3xx, ошибку TLS, таймаут или `curl` недоступен:
   `stop_reason=network_loss`; journey не начинаются. Повтор возможен только с
   новым approval.
2. Источник метрик недоступен, счётчик `queue_drops` уменьшился или вырос за
   шаг (`delta > 0`), CPU нормализованно держится на 100% дольше минуты,
   появились BSOD/зависания: `stop_reason=metrics_unavailable`.
3. Истёк согласованный бюджет (`duration_exceeded`) или владелец прервал окно
   (`owner_abort`).
4. Повторилась любая из stop conditions раздела 7.

После остановки новые journey не выполняются. При активном драйвере — rollback
по maintenance-window.md, повторный control (только provenance) и запись UTC.
Гейт принимает только `stop_reason=completed`, healthy control pass/none с
phase=baseline и control 0/0, пять сервисов pass/none с phase=adaptive в
фиксированном порядке таблицы, сумму elapsed и measurement span в пределах
бюджета, `span > 0` с `sum(elapsed_ms) <= span*1000`, `samples == iterations` и
`iterations >= 10` в pass-строках, живую CPU-колонку (не все нули) и
`resources.queue_drops == 0` в каждой pass-строке.
Control-строка считается по шагу 3 (iterations, latency, nearest-rank p50/p95,
throughput); повторный control из шага 7 — второе полное десятипробное
наблюдение только для provenance, в статистику control-строки он не входит.
not_run, fail, blocked, неполный набор, неверный порядок, неверная фаза,
сфабрикованные control-ресурсы, мёртвая CPU-колонка и положительные дропы не
закрывают покрытие. Результат из replay, synthetic loopback или mock-soak не
подходит ни для одной строки JSON.

### 10.6 Provenance отчёта

В отчёте рядом с JSON (но не внутри evidence-файла) фиксируются:

```text
window_id=<id из approval> window_utc=<начало>..<конец>
candidate_commit=<полный SHA> env_candidate_commit=<ADPI_CANDIDATE_COMMIT>
evidence_path=%TEMP%\adpi-task14-soak.json evidence_sha256=<sha256>
adpi_status_before=%TEMP%\adpi-status-before.json sha256=<sha256 из шага 5>
adpi_status_after=%TEMP%\adpi-status-after.json sha256=<sha256 из шага 6>
mcp_log=%TEMP%\adpi-mcp.log sha256=<sha256 журнала>
zapret_before=<working> zapret_after=<working|restored>
operator=<роль> recorded_at_utc=<YYYY-MM-DDTHH:MM:SSZ>
post_run_control=<pass|fail> git_status=<чистый|изменения>
```

`window_utc` — границы согласованного окна: открывается в начале шага 3,
закрывается после гейта шага 9. Все перечисленные артефакты — evidence JSON,
оба вывода `status --json` (до первого journey из шага 5 и после последнего из
шага 6) и журнал Browser MCP — пишутся вне репозитория, например в `%TEMP%`.
Точные команды захвата — в шагах 5–6: `adpi-cli status --json >` файл и
`Get-FileHash -Algorithm SHA256`. В рабочем дереве не должно появляться файлов
прогона: `git status --porcelain` в шаге 9 обязан быть пустым, иначе гейт
возвращает incomplete/BLOCKED; evidence-путь внутри репозитория отклоняется
дополнительно по канонизированному префиксу.

`zapret_before` фиксируется в шаге 2 (zapret работает), `zapret_after` — в
шаге 10 после rollback; расхождение требует отдельного разбора до закрытия
отчёта. `post_run_control` — итог повторного десятипробного наблюдения шага 7:
provenance о доступности сети после останова, а не вторая control-строка и не
источник её статистики. `git_status` фиксируется вручную в шаге 1; третий гейт
дополнительно отклоняет грязный checkout через `git status --porcelain`.

Эти вложения проверяет человек: зелёный гейт подтверждает форму, бюджет,
кандидата, чистоту checkout и полноту, но не подлинность измерений. До
согласованного окна все строки таблицы раздела 10 остаются BLOCKED, а продукт —
alpha.
