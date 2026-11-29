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
| Mock/replay suite | выполняется локально и в CI, команды ниже |
| Реальный WinDivert | **NOT RUN** — окно не согласовано |

Browser-результат подтверждает только доступность сайта в конкретный момент. Он
не доказывает packet-level корректность, fail-open, отсутствие BSOD и работу SCM.
Поэтому строка `pass` в browser-отчёте никогда не закрывает driver-level gate.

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
cargo test -p adpi-win --test filter
cargo test -p adpi-core --test live_site_matrix
cargo test -p adpi-core --test live_browser_baseline
cargo test -p adpi-core --test live_mock_soak
cargo build --workspace --locked --target x86_64-pc-windows-gnu
```

Ожидается: fmt без вывода, clippy без предупреждений, все тесты `ok`, сборка
`Finished`. Тесты `live_browser_baseline` без evidence-файла должны быть `ignored`,
а не `ok`: это защита от тихого «зелёного» прогона без измерений.

Состояние CLI на текущем коммите:

```powershell
cargo run -p adpi-cli -- --help
```

`--help` печатает список реализованных команд (включая `--json`) и завершается
с кодом 0.

Контракт вывода: результат команды идёт в stdout (отчёт `doctor` — при любом
вердикте), ошибки и предупреждения конфигурации — в stderr. В `--json`–режиме
один документ на запуск, а JSON-ошибка сохраняет код:
`{"status":"error","code":"...","message":"..."}`.

Что реально работает без сервиса:

- `config validate config` проверяет поставляемую конфигурацию локально,
  печатает `configuration valid` и возвращает код 0. Предупреждения миграции
  (например, `schema.version_defaulted`) выводятся в stderr и не теряются.
- `doctor --local` строит отчёт из локальных проб и выдаёт код 0 только для
  здоровой системы. Локально fail-open и загруженный драйвер не
  подтверждаются.

Что не работает и не должно выглядеть успешным:

- Команды сервиса (`status`, `doctor`, `domains`, `pause`, `resume`, `log-tail`,
  `shutdown`) в этом бинаре используют закрытый in-memory транспорт:
  печатают `IPC transport is closed` и возвращают код 1. live-проверка — **BLOCKED**.
- `doctor` через IPC ждёт ровно `DoctorReport` от сервиса. Форму
  `ServiceApp::doctor` закрывает Task 13; до этого ответ считается
  нарушением схемы (`doctor_schema_mismatch`, код 1), а не диагнозом.
- `config apply` вызывает сервис, но сервис отвечает
  `config_apply_unavailable`: перезагрузка конфигурации не подключена к pipeline.
- `probe` отвечает `probe_unavailable`: живая стратегия требует packet
  pipeline, который в сборку не встроен.
- `install`, `uninstall`, `update [--check]` не выполняются: первые две
  печатают только безопасный план, `update` требует pinned release transport
  и verifier, которых в сборке нет. Код выхода 1.

Бюджет ожидания ответа CLI — 10 s при серверном write timeout 5 s. Таймаут
сообщает, что исход команды неизвестен, и требует проверки через `adpi status`,
а не повтора вслепую.
Контрактные тесты CLI и конфигурации:

```powershell
cargo test -p adpi-cli --test contract
cargo test -p adpi-config --test schema
```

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
| IPv4 SNI/Host распознаётся и мутируется только для allowlist | `known_domain_is_mutated_and_injected` | `cargo test -p adpi-core --test replay -- known_domain_is_mutated_and_injected` |
| Duplicate не роняет счётчики | `duplicate_packets_are_replayed_without_drops` | `cargo test -p adpi-core --test replay -- duplicate_packets_are_replayed_without_drops` |
| Out-of-order сохраняет порядок захвата | `out_of_order_packets_keep_capture_order` | `cargo test -p adpi-core --test replay -- out_of_order_packets_keep_capture_order` |
| UDP только распознаётся, не мутируется | `udp_is_parsed_for_exclusion_only` | `cargo test -p adpi-packet --test parse -- udp_is_parsed_for_exclusion_only` |
| Production-фильтр исключает UDP/loopback/impostor | `default_filter_excludes_loopback_impostor_and_udp` | `cargo test -p adpi-win --test filter -- default_filter_excludes_loopback_impostor_and_udp` |
| Loopback/impostor уходят direct | `impostor_and_loopback_packets_are_reinjected_direct` | `cargo test -p adpi-win --test mock_ffi -- impostor_and_loopback_packets_are_reinjected_direct` |
| Queue overflow уходит direct | `queue_limit_reinjects_the_overflow_packet_direct` | `cargo test -p adpi-win --test mock_ffi -- queue_limit_reinjects_the_overflow_packet_direct` |
| Stop/kill не теряет пакеты | `pending_packets_are_reinjected_before_shutdown_and_close` | `cargo test -p adpi-win --test shutdown -- pending_packets_are_reinjected_before_shutdown_and_close` |

Все команды используют mock-биндинг WinDivert и синтетические пакеты: драйвер не
загружается, пользовательский трафик не читается.

### 3.1 Mock performance/soak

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

Фактический вывод на коммите с этим runbook:

```text
mock soak: processed=10000 forwarded=9000 injected=1000 sent=11000 queue=128/128 synthetic_elapsed_ms=40 synthetic_p50_us=4 synthetic_p95_us=6 synthetic_throughput_pps=250000
```

Числа выведены из фиксированной синтетической стоимости пакета (2–6 µs), поэтому
одинаковы на любой машине. Заполнение очереди доказывает только границу,
которую держит тестовый producer, а не backpressure pipeline. Это проверка
отсутствия потерь и корректности отчётности, а не измерение реального драйвера.
Driver-level performance/soak gate остаётся открытым до согласованного окна.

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
Логин и 2FA не выполняются. Если сайт требует вход, проверка для него
записывается как `not_run` и выносится в отчёт как BLOCKED.

Комментарии в evidence-файле запрещены: строки, начинающиеся с `#`, отклоняются
парсером, а не игнорируются. Файл содержит только строки с пятью полями.

### 4.1 Provenance

Гейт `live_browser_baseline` проверяет только форму и полноту матрицы. Он не
может доказать, что строки получены из реального прогона: вручную составленный
файл с теми же полями пройдёт проверку. Поэтому к каждому реальному результату
оператор прикладывает в отчёте:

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
  сама по себе не является сетевым отказом: страница загрузилась, значит `pass`.
- `fail` — DNS-ошибка, TLS-ошибка, таймаут, 4xx/5xx на основном документе или
  навигационная ошибка браузера.
- `not_run` — попытка не выполнялась (нет MCP, нет approval, требуется логин).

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
- любые `not_run` — покрытие неполное, driver-level и browser-level gate открыты.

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
молча. С `not_run`-строками второй тест также падает — покрытие неполное.
Зелёный тест подтверждает форму и полноту, но не подлинность: provenance-вложения
из раздела 4.1 обязательны.

Provenance-блок заполняется в отчёте (не в evidence-файле):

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
4. Сайт требует логин, 2FA или капчу — данные не вводить, цель помечается `not_run`.
5. Служба AdaptiveDPI не остановилась за 30 секунд или `sc.exe query` показывает
   промежуточное состояние.
6. Растут queue drops, CPU занят на 100% дольше минуты, появляются BSOD/зависания.
7. Потеряна связь с владельцем или истекло согласованное окно.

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
- Mock soak измеряет только чистый pipeline на синтетике; его p50/p95 и throughput
  нельзя приводить как driver-level или сетевые показатели.
- IP-блокировки не обходятся, ECH скрывает SNI, QUIC в MVP не обрабатывается.
- Пока реальное окно не выполнено, продукт остаётся alpha.
