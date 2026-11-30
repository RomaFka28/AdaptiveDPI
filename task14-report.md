# Task 14 report — реальные journey и soak (code-only preparation)

Branch: feature/task-14-soak. Base: bada87e (merge: TTL DNS resolver and site matrix, Task 10).
Статус live-прогона: BLOCKED — согласованное окно не предоставлялось, сетевые,
драйверные, admin-, firewall-, route-, DNS-, zapret- и сервисные действия не
выполнялись. Все live-кейсы остаются ignored и env-gated.

## Что подготовлено

- tests/live/site_matrix.rs: план control baseline + Discord connect/voice,
  YouTube playback, X feed, GitHub clone; чистые расчёты p50/p95 nearest-rank,
  throughput, stop-решения, QA-валидатор JSON-схемы. Три ignored/env-gated
  теста: бюджет, control-проба с реальным HTTP-запросом при двух гейтах,
  гейт готового evidence JSON. Схема хранит только токены и числа; тела,
  заголовки, cookie, токены и URL с параметрами не имеют полей.
- docs/testing/live-runbook.md: раздел 10 с approval-полями, точной
  процедурой, таблицей journey, schema JSON, stop conditions, provenance.
- Контракты Task 10 (SiteId, STATUS_FIELDS, StatusRecord, два live-теста и
  гейт ADPI_LIVE_SITE_MATRIX) не изменены. Зависимости не добавлены:
  используется уже объявленный dev-dependency serde_json.

## Проверка на этом коммите

Переменные: CARGO_TARGET_DIR=%LOCALAPPDATA%/Temp/opencode/adpi-target-task14,
CARGO_INCREMENTAL=0, CARGO_PROFILE_DEV_DEBUG=0.

| Проверка | Exit | Результат |
|---|---|---|
| cargo fmt --all -- --check | 0 | без вывода |
| cargo clippy --workspace --all-targets --locked -- -D warnings | 0 | без предупреждений |
| cargo test -p adpi-core --test live_site_matrix | 0 | 31 passed, 0 failed, 5 ignored |
| cargo test --workspace --all-targets --locked | 0 | 80 suites, 1481 passed, 0 failed, 21 ignored |
| cargo +1.83 check --workspace --all-targets --locked | 0 | MSRV 1.83 |
| cargo check --workspace --release --locked | 0 | release check |

Evidence: evidence/task14-final-*.log (fmt, clippy, site-matrix, workspace-test,
msrv, release). Ни один live-тест не запускался.

## Отложено до согласованного окна

- Control baseline example.com с AdaptiveDPI выключен.
- Discord connect и voice, YouTube playback, X feed, GitHub clone с
  AdaptiveDPI; замеры latency, throughput, CPU, memory, queue drops.
- Заполнение JSON по схеме раздела 10, SHA-256, MCP-журнал, provenance,
  post-run control и rollback при остановке.
- review-протокол DeepSeek → HungerG → Hy4 с двумя чистыми ревью после
  последней правки.

## Конфликты с Task 7/9

Продакшн-код не тронут: Task 7 по-прежнему владеет production data path и
периодическим вызовом prune_pending_handshakes; Task 9 — driver window,
кандидатом и filter/config versioning. Новая схема только читает токены
окна из отчёта и не меняет IPC, service, CLI, config или filter. При
интеграции требуется связать window_id/candidate_commit/config_version/
filter_id с реальным окном Task 9; это делается владельцем окна, а не кодом
Task 14. Конфликтующих правок в этой ветке нет.
