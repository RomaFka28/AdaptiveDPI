# Live-runbook: baseline и browser A/B

Документ описывает, как получить live-доказательства Task 14 без драйвера и как
выполнить browser A/B, не сохраняя пользовательские данные. Реальный WinDivert
описан отдельно в [maintenance-window.md](maintenance-window.md).

## Текущий статус

Дата фиксации: 2026-11-29.

| Шаг | Статус |
|---|---|
| Baseline Discord, YouTube, Twitter/X, GitHub через Browser MCP | **BLOCKED** — live-прогон не выполнялся, доказательств нет |
| Browser A/B с включённым AdaptiveDPI | **NOT RUN** — нужен согласованный драйверный прогон |
| Control-site baseline (example.com, AdaptiveDPI выключен) | **BLOCKED** — живой прогон не выполнялся |
| Journey: Discord connect/voice, YouTube playback, X feed, GitHub clone | **BLOCKED** — живой прогон не выполнялся |
| Journey/soak harness и схема JSON в коде | подготовлены, обычные тесты зелёные; live-кейсы ignored + env-gated |
| IPC/CLI-контур (real named pipe, doctor producer) | выполнен локально: focused-тесты зелёные, реальная SCM-служба не устанавливалась |
| Mock/replay suite | выполняется локально и в CI, команды ниже |
| Реальный WinDivert | **NOT RUN** — окно не согласовано |
| Установка/запуск/остановка/удаление службы | **NOT RUN** — install/start/stop/uninstall реализованы как локальные SCM-команды и покрыты детерминированными тестами, но на этой машине не выполнялись (нужно подтверждение владельца) |
| Обновление службы | **BLOCKED** — update требует pinned release transport и verifier |

Browser-результат подтверждает только доступность сайта в конкретный момент. Он
не доказывает packet-level корректность, fail-open, отсутствие BSOD и работу SCM.
Поэтому строка `pass` в browser-отчёте никогда не закрывает driver-level gate.

Состояние IPC/CLI на этом коммите описано честно: транспорт подключён,
production data path входит в службу, но реальный WinDivert не загружался и
live-прогон не выполнялся. Status показывает `pipeline=attached` только при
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
  а не заглушки. На этой машине они не выполнялись: это **NOT RUN**, а не
  доказанный успех. `uninstall` не требует соседних `adpi-service.exe`/TOML —
  он работает по `install.json`; `install` требует полный набор файлов рядом
  с CLI.
- `update` и `update --check` требуют pinned release transport (и verifier),
  которых в сборке нет: exit 1, `update_unavailable`.
- Реальная SCM-служба, загрузка WinDivert, browser A/B и сетевые измерения
  остаются **NOT RUN / BLOCKED**: локальные тесты IPC этого не заменяют.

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
Browser-доступность и driver-level поведение этими тестами не закрываются и
остаются **BLOCKED / NOT RUN**. Полный набор:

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
| UDP только распознаётся, не мутируется | `udp_is_parsed_for_exclusion_only` | `cargo test -p adpi-packet --test parse -- udp_is_parsed_for_exclusion_only` |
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

1. Убедиться, что служба AdaptiveDPI остановлена: `sc.exe query AdaptiveDPI`
   показывает `STOPPED` (или служба не установлена).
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
4. Служба AdaptiveDPI не остановилась за 30 секунд или `sc.exe query` показывает
   промежуточное состояние.
5. Растут queue drops, CPU занят на 100% дольше минуты, появляются BSOD/зависания.
6. Потеряна связь с владельцем или истекло согласованное окно.

Стена логина сама по себе не является stop condition: по правилу 4.1 загруженная
страница входа даёт `pass` за доступность, контент за ней помечается `not_run`,
а логин, 2FA и капча не вводятся.

После любого stop condition новые попытки не выполняются до отдельного approval.

## 8. Post-run

- Вернуть исходное состояние: AdaptiveDPI остановлен, zapret работает.
- Повторить `ping` и HTTPS-контроль, записать результат.
- Проверить `git status --short`: `config/` не изменён.
- Заполнить отчёт: что выполнено, что `not_run`, что BLOCKED.
- Удалить evidence-файл после переноса агрегата в отчёт.

## 9. Ограничения

- Browser-проверка не измеряет RST/retransmission и не видит, какие пакеты ушли
  изменёнными.
- Mock synthetic accounting измеряет только чистый pipeline на синтетике; его
  p50/p95 и throughput нельзя приводить как driver-level или сетевые показатели.
- IP-блокировки не обходятся, ECH скрывает SNI, QUIC в MVP не обрабатывается.
- Пока реальное окно не выполнено, продукт остаётся alpha.

## 10. Task 14: реальные journey и ограниченный soak

Код подготовлен, но ни один live-шаг Task 14 не выполнялся: результаты ниже
помечены BLOCKED. Раздел 4 задаёт схему browser A/B из пяти полей; этот раздел
задаёт вторую, отдельную схему JSON для journey/soak. Они не заменяют друг
друга и не закрывают driver-level gate.

### 10.1 Что делает код и что делает оператор

tests/live/site_matrix.rs содержит:

- чистый план из шести шагов: control baseline плюс пять journey;
- расчёт p50/p95 nearest-rank, throughput, stop-решения и валидатор JSON;
- три ignored/env-gated теста: проверка бюджета, control-проба с реальным
  HTTP-запросом и гейт готового JSON.

Обычный прогон cargo test -p adpi-core --test live_site_matrix не открывает
сокеты, не трогает драйвер и не запускает браузер: live-тесты пропущены как
ignored. Control-проба — единственный сетевой путь в коде Task 14 — работает
только при двух одновременно выставленных гейтах. Остальные journey выполняет
оператор вручную в согласованном окне: Discord connect/voice, YouTube playback
и X feed требуют браузера и визуального подтверждения; GitHub clone выполняется
фиксированной командой. Код не сохраняет тело ответа, заголовки, cookie, токены
и URL с параметрами сессии.

### 10.2 Owner approval до запуска

Без approval поля остаются not_run/blocked, а live-тесты не запускаются.
Владелец фиксирует в отчёте:

```text
window_id=<идентификатор окна: латиница, цифры, - _ .; без пробелов>
owner_approver=<роль> approved_at_utc=<YYYY-MM-DDTHH:MM:SSZ>
candidate_commit=<hex 7..40> config_version=<токен> filter_id=<токен>
window_utc=<начало>..<конец>
budget_seconds=<1..900>
adapter=<реальный адаптер> owner_of_session=<роль оператора>
```

window_id, operator, config_version, filter_id — только токены из
[A-Za-z0-9._-], не длиннее 128 символов; слова bearer, token, secret, cookie,
password, credential, authorization, session отклоняются. candidate_commit —
hex 7..40. Попытка записать credential вместо токена приводит к отказу, а
значение не попадает в сообщение об ошибке.

### 10.3 Точная процедура

1. Из корня репозитория на зафиксированном коммите прогнать pre-check из раздела
   2 и подтвердить чистый git status --short.
2. Убедиться, что AdaptiveDPI остановлен: sc.exe query AdaptiveDPI даёт
   STOPPED либо служба не установлена. zapret работает как обычно.
3. Control baseline: открыть `https://example.com/` (домен вне allowlist
   Task 10), зафиксировать доступность и время UTC. Допустима проверка без
   сохранения тела: `curl.exe -sS -o NUL -w "%{http_code}" https://example.com/`.
   Любой отказ control означает BLOCKED: journey не начинаются.
4. Для каждой journey из таблицы сделать один цикл в рамках бюджета. Один цикл =
   один sample latency (мс) и одна пара cpu/memory/queue-drops. Повтор после
   отказа не выполняется без нового approval.

| Journey | slug | Действие в окне | Подтверждение |
|---|---|---|---|
| Discord connect | `discord_connect` | `https://discord.com/app`, основной документ загружен | доступность; за стеной логина — отдельная пометка по 4.1 |
| Discord voice | `discord_voice` | тот же URL, оператор подключается к согласованному голосовому каналу и слышит звук | визуально/на слух оператором; логин и 2FA не вводятся |
| YouTube playback | `youtube_playback` | `https://www.youtube.com/`, публичное видео запущено и воспроизведение продолжается | оператор подтверждает ход воспроизведения |
| X feed | `twitter_feed` | `https://x.com/`, лента загружена | по 4.1 стена логина = pass доступности, контент за ней — not_run отдельно |
| GitHub clone | `github_clone` | `git clone --depth 1 https://github.com/octocat/Hello-World.git <temp dir>`, затем удалить только созданный каталог | код возврата 0 и завершение клона |

5. Метрики: CPU (% процессора) и memory (MiB working set) снимаются для
   согласованного процесса через Get-Counter/Get-Process, queue drops — из
   `adpi-cli status --json`, поле `metrics.snapshot.queue_drops`.
   Service-side p50/p95 из metrics.snapshot.latency можно записать только как
   перекрёстную проверку в отчёте, не вместо journey-latency. Если источник
   недоступен — stop_reason=metrics_unavailable, прогон BLOCKED; нули не
   подставляются.
6. Записать JSON в файл вне репозитория (например, adpi-task14-soak.json в
   %TEMP%) и посчитать SHA-256. В git попадает только агрегат без данных.
7. Гейт (только внутри окна, после измерений):

```powershell
$env:ADPI_LIVE_SITE_MATRIX="1"
$env:ADPI_LIVE_JOURNEYS="1"
$env:ADPI_SOAK_SECONDS="120"
$env:ADPI_SOAK_EVIDENCE=Join-Path $env:TEMP "adpi-task14-soak.json"
cargo test -p adpi-core --test live_site_matrix -- --ignored task14_
Remove-Item Env:ADPI_LIVE_SITE_MATRIX, Env:ADPI_LIVE_JOURNEYS, Env:ADPI_SOAK_SECONDS, Env:ADPI_SOAK_EVIDENCE
```

task14_live_soak_budget_is_bounded требует оба гейта и проверяет бюджет без
сети. task14_live_control_probe_marks_loss_as_blocked делает один реальный
HTTP-запрос к control и падает с BLOCKED при потере связи.
task14_live_journey_soak_evidence_is_complete_and_unblocked читает JSON и
проверяет полноту, здоровье control и отсутствие stop-причин. Без гейтов тесты
остаются ignored; отсутствие ADPI_SOAK_EVIDENCE — ошибка, а не проход.

### 10.4 Схема evidence JSON

Верхний уровень (ровно эти 12 ключей, лишние отклоняются):

| Поле | Тип | Правило |
|---|---|---|
| schema_version | string | только task14-journey-soak-v1 |
| window_id | string | токен approval |
| operator | string | токен роли |
| candidate_commit | string | hex 7..40 |
| config_version | string | токен |
| filter_id | string | токен |
| started_at_utc | string | YYYY-MM-DDTHH:MM:SSZ |
| ended_at_utc | string | тот же формат, не раньше начала |
| duration_budget_seconds | number | 1..=900 |
| stop_reason | string | completed, network_loss, control_unavailable, duration_exceeded, metrics_unavailable, owner_abort |
| control | object | результат control baseline, 8 ключей ниже |
| services | array | ровно пять объектов, по одному на journey slug |

Объект результата (ровно 8 ключей; control и каждый элемент services):

| Поле | Тип | Правило |
|---|---|---|
| journey | string | control_baseline, discord_connect, discord_voice, youtube_playback, twitter_feed, github_clone |
| status | string | pass, fail, not_run, blocked |
| error_category | string | none, dns, tls, timeout, http_status, navigation, unknown; fail требует не-none, остальные — none |
| iterations | number | завершённые циклы, > 0 для pass |
| elapsed_ms | number | длительность шага, не больше бюджета |
| latency.samples | number | число sample-ов, > 0 и не больше iterations |
| latency.p50_us | number | nearest-rank p50 в микросекундах |
| latency.p95_us | number | nearest-rank p95 в микросекундах |
| throughput_ops_per_minute | number | ровно iterations * 60000 / elapsed_ms, целочисленное деление |
| resources.cpu_peak_percent | number | 0..=100 |
| resources.memory_peak_mb | number | MiB, 0..=1048576 |
| resources.queue_drops | number | счётчик дропов за шаг |

Пример формы (не результат; значения вымышлены):

```json
{
  "schema_version": "task14-journey-soak-v1",
  "window_id": "window-2026-11-30-01",
  "operator": "owner",
  "candidate_commit": "bada87ef1c2d",
  "config_version": "config-v3",
  "filter_id": "filter-v2",
  "started_at_utc": "2026-11-30T10:00:00Z",
  "ended_at_utc": "2026-11-30T10:02:00Z",
  "duration_budget_seconds": 120,
  "stop_reason": "completed",
  "control": {
    "journey": "control_baseline",
    "status": "pass",
    "error_category": "none",
    "iterations": 10,
    "elapsed_ms": 6000,
    "latency": { "samples": 10, "p50_us": 1000, "p95_us": 1000 },
    "throughput_ops_per_minute": 100,
    "resources": { "cpu_peak_percent": 12, "memory_peak_mb": 512, "queue_drops": 0 }
  },
  "services": []
}
```

В реальном файле services содержит пять таких же объектов, по одному на
каждый slug. Запрещены дополнительные ключи, комментарии, произвольный текст,
URL с параметрами, HAR, скриншоты, содержимое страниц и заголовки. Ошибки
парсера называют известное поле или позицию, но не значение.

### 10.5 Stop conditions и BLOCKED

Прогон помечается BLOCKED и останавливается немедленно, если:

1. control-проба не дала реальный ответ два раза подряд или потеряна сеть:
   stop_reason=network_loss либо control_unavailable;
2. источник метрик недоступен, queue drops растут, CPU занят на 100% дольше
   минуты, появляются BSOD/зависания: stop_reason=metrics_unavailable;
3. истёк согласованный бюджет (duration_exceeded) или владелец прервал окно
   (owner_abort);
4. повторилась любая из stop conditions раздела 7.

После остановки новые journey не выполняются. При активном драйвере — rollback
по maintenance-window.md, повторный control и запись UTC. Гейт принимает только
stop_reason=completed, healthy control pass/none и пять сервисов со статусом
pass/none; not_run, fail, blocked и неполный набор не закрывают покрытие.
Результат из replay, synthetic loopback или mock-soak не подходит ни для одной
строки JSON.

### 10.6 Provenance отчёта

В отчёте рядом с JSON (но не внутри evidence-файла) фиксируются:

```text
window_id=<id из approval> window_utc=<начало>..<конец>
evidence_path=<путь к файлу вне репозитория> evidence_sha256=<sha256>
mcp_log=<путь> sha256=<sha256 журнала>
operator=<роль> recorded_at_utc=<YYYY-MM-DDTHH:MM:SSZ>
post_run_control=<pass|fail> git_status=<чистый|изменения>
```

Эти вложения проверяет человек: зелёный гейт подтверждает форму и полноту, но
не подлинность измерений. До согласованного окна все строки таблицы раздела 10
остаются BLOCKED, а продукт — alpha.
