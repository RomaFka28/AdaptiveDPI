# AdaptiveDPI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Создать локальный Windows non-VPN DPI-сервис, который выборочно обрабатывает разрешённые домены, автоматически выбирает устойчивую стратегию и не мешает остальному трафику.

**Architecture:** Один WinDivert handle и один сервисный процесс. Чистое Rust-ядро отделено от Windows-адаптера; решения принимаются по FlowKey и домену, преобразования пакетов являются чистыми функциями, а любой сбой переводит поток в passthrough.

**Tech Stack:** Rust 1.83+, локальный target x86_64-pc-windows-gnu + MinGW, Tokio, windows-service, официальный WinDivert 2.2 (binding фиксируется ADR Task 9), serde/serde_json, thiserror, proptest, insta, GitHub Actions на Windows. MSVC — best-effort CI target (`continue-on-error`), не обязателен для локальной разработки и не блокирует merge (принятое решение ADR Task 9).

**Spec:** [docs/spec.md](spec.md)

## Global Constraints

- MVP работает только на Windows 10/11 x64.
- Основная сеть для live-проверок: Дом.ру; целевые сервисы: Discord, YouTube, Twitter/X и GitHub.
- MVP обрабатывает только IPv4 TCP 80/443. UDP, QUIC и IPv6 исключены.
- Служба устанавливается в demand start. Автозапуск при загрузке Windows запрещён.
- Пользовательский интерфейс — только CLI, без tray/GUI.
- Live-проверки сайтов выполняются через browser MCP и не заменяют packet/driver tests.
- Изолированной VM сейчас нет. Реальный WinDivert на основной машине допускается только в отдельно согласованное окно с pause, rollback и контролем сети.
- Запрещены VPN, TUN/WinTun, удалённые proxy, MITM и шифрование всего трафика.
- Допустим один WinDivert handle и один сервисный процесс.
- Неизвестный домен, malformed packet и исключённый трафик всегда идут direct.
- Любая ошибка классификации, стратегии или отправки не должна приводить к drop исходного пакета.
- UDP, QUIC и игровые порты в MVP не изменяются.
- WinDivert не загружается на hosted CI. На основной машине он загружается только в отдельно согласованном окне с rollback.
- Реальные драйверные тесты выполняются только в отдельно согласованном окне с pause, rollback и контролем сети. Hosted CI никогда не загружает WinDivert.
- В git не попадают секреты, логи, драйверы, сертификаты и release-бинарники.
- Код, имена файлов, ветки и коммиты — на английском; документация — на русском.
- Новые зависимости требуют явного согласия владельца до добавления.
- Автообновление идёт только через GitHub Releases, с проверкой целостности и rollback. WinDivert автоматически не обновляется.
- Лицензия проекта — MIT. Официальный WinDivert скачивается установщиком и не коммитится в git.
- Visual Studio Build Tools/MSVC не устанавливаются без отдельного решения. Локальная разработка использует уже имеющийся GNU toolchain.
- Cargo.lock коммитится, потому что проект поставляет бинарники.
- Агентам прямые push в main и force-push запрещены. Владелец может делать прямые коммиты только для мелких docs-исправлений.

## Review Focus

- **Malformed/unknown packet:** пакет должен пройти без изменений и без panic; закрепляется тестом `malformed_packet_fails_open` в Task 2 и property-тестом Task 8.
- **TCP segmentation/reordering:** SNI должен извлекаться из разделённого ClientHello без двойной мутации; закрепляется тестами Task 5 и Task 8.
- **Queue overflow/in-flight shutdown:** перегрузка и закрытие handle не должны оставлять пользователя без сети; закрепляется mock-тестами Task 10 и тестами согласованного окна Task 14.
- **False failure signals/flapping:** RST, retransmission и timeout не должны вызывать бесконечные переключения; закрепляется симуляционными тестами Task 7.
- **Service crash/conflicting filter:** остановка сервиса или конфликт с другим WinDivert/WFP-фильтром должны обнаруживаться doctor и оставлять трафик рабочим; закрепляется Task 11, Task 13 и Task 14.

## Execution Model

- Subagent-driven development.
- Одна задача — одна ветка `feature/task-N` — один worktree внутри `.worktrees/task-N`.
- Wave 0 фиксирует общие контракты. После Task 1 сначала выполняются Task 2 → Task 3: packet parser и replay harness дают самый дешёвый цикл обратной связи. Затем Wave 1 распараллеливается по независимым файлам. Wave 2 интегрирует модули. Wave 3 добавляет Windows-адаптеры. Wave 4 выполняет Task 14: live-проверки и согласованное WinDivert-окно. Wave 5 выполняет Task 15–16: автообновление, packaging, security review и release gates.
- Каждая задача заканчивается тестами, отдельным review и squash-merge в main после зелёного CI.
- Файлы `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/main.rs`, общие `mod.rs`, workflows и этот план имеет один владелец-интегратор.

---

## Phase 0 — Repository и измерения

### Task 0: Repository bootstrap и baseline

**Files:**
- Create: `README.md`, `CONTRIBUTING.md`, `LICENSE`, `.gitignore`
- Create: `docs/spec.md`, `docs/implementation-plan.md`, `docs/parallel-workflow.md`, `docs/decisions.md`
- Create: `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`

**Interfaces:**
- Consumes: утверждённый продукт-дизайн и результаты read-only исследования.
- Produces: private GitHub-репозиторий `AdaptiveDPI`, защищённый main, документы и реестр параллельных задач.

- [ ] **Step 1: Проверить инструменты и пустую директорию**

Проверить Git, GitHub CLI, Rust toolchain и отсутствие чужих файлов в `C:\Users\Roman\Desktop\AdaptiveDPI`.

- [ ] **Step 2: Создать документационный каркас**

Создать README, спецификацию, план, workflow и шаблон PR. В README явно указать статус planning и отсутствие production-кода.

- [ ] **Step 3: Выполнить content review**

Проверить документы на выдуманные команды, обещания универсального обхода, случайные секреты и расхождения со спецификацией.

- [ ] **Step 4: Создать первый коммит и private-репозиторий**

Инициализировать main, закоммитить документы, создать private GitHub-репозиторий и push.

- [ ] **Step 5: Настроить защиту main**

Требовать PR, один approval, обязательные checks, запрет direct/force push и squash merge.

- [ ] **Step 6: Зафиксировать baseline**

Записать версии Windows, Rust, Git, GitHub CLI, сетевого адаптера и текущего WinDivert. Зафиксировать провайдера Дом.ру и baseline Discord, YouTube, Twitter/X и GitHub через browser MCP. Не загружать драйвер.

### Task 1: Workspace, toolchain и общие контракты

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `.cargo/config.toml`
- Create: `crates/adpi-model/src/{lib,ids,domain,flow,event,packet}.rs`
- Create: `crates/adpi-core/src/{lib,traits}.rs`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: Task 0.
- Produces:
  - `FlowKey { src_ip, dst_ip, src_port, dst_port, protocol }`
  - `StrategyId`, `DomainName`, `ConfigVersion`, `AuditEvent`
  - `PacketSource`, `PacketSink`, `Clock`, `Metrics`, `DomainResolver`, `ConfigStore`, `Controller`
  - `Decision { Direct, Apply(StrategyId), Probe(StrategyId), Quarantine(Duration) }`

- [ ] **Step 1: Написать failing contract-тесты**

Создать тесты сериализации идентификаторов, равенства FlowKey и запрета Windows-зависимостей в pure-крейтах.

- [ ] **Step 2: Запустить тесты и подтвердить RED**

Ожидается ошибка отсутствующих модулей и типов.

- [ ] **Step 3: Создать workspace и контракты**

Добавить крейты, зафиксировать Rust toolchain и определить traits без Windows-типов.

- [ ] **Step 4: Добавить CI skeleton**

Обязательные jobs: fmt, clippy, test и build для `x86_64-pc-windows-gnu`. MSVC build остаётся best-effort (`continue-on-error`) и не блокирует merge; решение зафиксировано ADR Task 9. Драйверные тесты не запускать.

- [ ] **Step 5: Запустить полный CI и подтвердить GREEN**

Все pure-крейты собираются, тесты проходят, Clippy без warnings.

- [ ] **Step 6: Commit и PR**

Коммит `feat: establish workspace and core contracts`.

---

## Phase 1 — Pure core без драйвера

### Task 2: Packet model, парсеры и контрольные суммы

**Files:**
- Create: `crates/adpi-packet/src/{ip,tcp,udp,checksum,view}.rs`
- Test: `crates/adpi-packet/tests/{parse,property}.rs`
- Create: `tests/fixtures/README.md`

**Interfaces:**
- Consumes: `FlowKey`, `PacketAddr` из Task 1.
- Produces:
  - `PacketView::parse(&[u8], &PacketAddr) -> Result<PacketView, ParseError>`
  - `extract_tcp_payload`, `fix_ipv4_checksum`, `fix_tcp_checksum`
  - `ParseError` с вариантами Truncated, Unsupported, Malformed.

- [ ] **Step 1: Написать failing unit-тесты**

Минимальный IPv4+TCP, flags, sequence, payload, truncated header, unsupported protocol.

- [ ] **Step 2: Подтвердить RED**

Тесты падают из-за отсутствующего парсера.

- [ ] **Step 3: Реализовать zero-copy view и парсеры**

Никаких аллокаций на каждый пакет; ошибки возвращаются, panic запрещён.

- [ ] **Step 4: Добавить property-тесты**

Любые байты не вызывают panic; длина результата не превышает вход; checksum после изменения TTL корректен.

- [ ] **Step 5: Добавить fail-open contract-тест**

`malformed_packet_fails_open` возвращает исходный пакет без мутаций.

- [ ] **Step 6: Запустить tests, property и clippy**

Ожидается GREEN.

- [ ] **Step 7: Commit и PR**

Коммит `feat(packet): add safe packet parsing and checksums`.

### Task 3: Replay harness и детерминированные тестовые порты

**Files:**
- Create: `crates/adpi-core/src/testing/{clock,metrics,source,sink}.rs`
- Create: `tests/replay/{harness,scenario}.rs`
- Create: `tests/fixtures/generate.rs`

**Interfaces:**
- Consumes: traits Task 1 и packet types Task 2.
- Produces:
  - `FakeClock`, `FakeMetrics`, `FakePacketSource`, `FakePacketSink`
  - `ReplayScenario { packets, expected_injections, expected_drops }`
  - `run_replay(scenario, pipeline) -> ReplayReport`

- [ ] **Step 1: Написать failing harness-тест**

Сценарий unknown domain проходит без мутаций, malformed packet не попадает в drops.

- [ ] **Step 2: Подтвердить RED**

Отсутствуют fake-порты и replay runner.

- [ ] **Step 3: Реализовать fakes и генератор фикстур**

Время управляется вручную; реальные сокеты и sleep запрещены.

- [ ] **Step 4: Добавить сценарии duplicate/out-of-order**

Фикстуры создаются синтетически, без пользовательского трафика.

- [ ] **Step 5: Запустить integration tests**

Ожидается GREEN.

- [ ] **Step 6: Commit и PR**

Коммит `test(core): add deterministic replay harness`.

### Task 4: Версионированная конфигурация и atomic apply

**Files:**
- Create: `crates/adpi-config/src/{schema,validate,migrate,store}.rs`
- Create: `config/{service,domains,strategies}.toml`
- Test: `crates/adpi-config/tests/{schema,rollback}.rs`

**Interfaces:**
- Consumes: `ConfigVersion`, `Clock`.
- Produces:
  - `ServiceConfig { version, filter, queue, limits, breaker }`
  - `DomainRule { pattern, action, strategy_candidates, exclusions }`
  - `StrategyConfig { id, enabled, risk, cost, parameters }`
  - `ConfigStore::validate/apply/current`
  - `ReloadReport { old_version, new_version, warnings }`

- [ ] **Step 1: Написать failing schema-тесты**

Version=1, unknown fields, неверные пороги, пустой allowlist, invalid strategy reference.

- [ ] **Step 2: Подтвердить RED**

Схемы и валидация отсутствуют.

- [ ] **Step 3: Реализовать schema и validation**

Значения по умолчанию безопасны: service demand start, IPv4 only, UDP/QUIC/IPv6 disabled, auto-switch disabled до отдельной команды, update mode automatic через GitHub Releases.

- [ ] **Step 4: Реализовать atomic store**

Запись temp → fsync → rename; при ошибке старый конфиг остаётся активным.

- [ ] **Step 5: Добавить rollback-тесты**

Invalid config не активируется; last-known-good сохраняется; повторный apply идемпотентен.

- [ ] **Step 6: Commit и PR**

Коммит `feat(config): add versioned configuration and atomic apply`.

### Task 5: Classifier, flow table и domain resolver

**Files:**
- Create: `crates/adpi-packet/src/{tls,http}.rs`
- Create: `crates/adpi-core/src/{classify,flow_table,resolver}.rs`
- Test: `crates/adpi-core/tests/{classifier,flow_table}.rs`

**Interfaces:**
- Consumes: packet parser Task 2, fakes Task 3. Config mapping остаётся вне adpi-core.
- Produces:
  - `Classification { domain: DomainMatch, evidence: ClassificationEvidence }`
  - `FlowTable::get_or_create/update/lookup/remove`, `FlowEntry::observe_syn/origin`
  - `DomainResolver::by_ip/by_ip_at`
  - `extract_sni`, `extract_http_host`

- [ ] **Step 1: Написать failing TLS/HTTP тесты**

SNI case-insensitive, отсутствие SNI, Host header, absolute URI, truncated ClientHello.

- [ ] **Step 2: Подтвердить RED**

Парсеры отсутствуют.

- [ ] **Step 3: Реализовать извлечение SNI и Host**

Без расшифровки TLS; неизвестный результат возвращает Unknown.

- [ ] **Step 4: Реализовать flow table**

Ограниченный размер, TTL, eviction, при переполнении новые потоки идут direct.

- [ ] **Step 5: Добавить segmentation-тесты**

SNI в одном сегменте и после условной пересборки; duplicate/out-of-order не создают вторую мутацию.

- [ ] **Step 6: Добавить DNS resolver contract**

Пока только in-memory fake; Windows DNS cache — отдельная задача.

- [ ] **Step 7: Commit и PR**

Коммит `feat(core): add domain classification and flow tracking`.

### Task 6: Стратегии и TransformPlan

**Files:**
- Create: `crates/adpi-strategies/src/{direct,tcp_split,tls_record_split,fake_tls,plan}.rs`
- Test: `crates/adpi-strategies/tests/{strategies,property}.rs`

**Interfaces:**
- Consumes: PacketView Task 2, model Task 1.
- Produces:
  - `Strategy { id, profile, apply }`
  - `TransformPlan { original, outputs, fake_packets, seq_delta }`
  - `OutPacket { bytes, kind, address, impostor }`

- [ ] **Step 1: Написать failing strategy-тесты**

Direct не меняет байты; каждая стратегия возвращает валидный план; unsupported packet → Direct.

- [ ] **Step 2: Подтвердить RED**

Стратегии отсутствуют.

- [ ] **Step 3: Реализовать Direct и одну минимальную стратегию**

Начать с TLS record split как самого простого проверяемого случая.

- [ ] **Step 4: Добавить остальные MVP-стратегии**

TCP split и fake TLS; параметры только из валидированного конфига.

- [ ] **Step 5: Добавить property-тесты**

Повторное применение идемпотентно; checksum пересчитывается; fail-open не создаёт drop.

- [ ] **Step 6: Commit и PR**

Коммит `feat(strategy): add deterministic packet transformations`.

### Task 7: Scoring, hysteresis, breaker и switch budget

**Files:**
- Create: `crates/adpi-core/src/{scoring,breaker,selection,domain_state}.rs`
- Test: `crates/adpi-core/tests/{selection,simulation}.rs`

**Interfaces:**
- Consumes: Clock Task 3, StrategyId Task 1, signals Task 5.
- Produces:
  - `DomainState`, `StrategyScore`, `SelectionPolicy`
  - `CircuitBreaker { Closed, Open(until), HalfOpen }`
  - `SwitchBudget`
  - `Decision` из Task 1.

- [ ] **Step 1: Написать failing scoring-тесты**

Wilson lower bound, latency penalty, недостаточное число проб.

- [ ] **Step 2: Подтвердить RED**

Scoring отсутствует.

- [ ] **Step 3: Реализовать scoring и EWMA**

Новая стратегия не выигрывает после одного успеха.

- [ ] **Step 4: Реализовать hysteresis и dwell time**

Смена только при устойчивом преимуществе; per-flow pinning до завершения handshake.

- [ ] **Step 5: Реализовать breaker и budget**

3 failures/60 s как стартовая гипотеза; cooldown 60 s; максимум 6 switches/domain/hour.

- [ ] **Step 6: Добавить симуляционный тест флаппинга**

Шумовые RST/retrans/timeout не вызывают переключений; глобальная деградация переводит все домены в Direct.

- [ ] **Step 7: Commit и PR**

Коммит `feat(core): add adaptive strategy selection`.

### Task 8: Сквозной pure pipeline

**Files:**
- Create: `crates/adpi-core/src/{pipeline,decision}.rs`
- Test: `crates/adpi-core/tests/{pipeline,fail_open}.rs`

**Interfaces:**
- Consumes: Tasks 2–7.
- Produces:
  - `Pipeline::new(config, source, sink, clock, metrics, resolver)`
  - `Pipeline::run_next() -> Result<PipelineStep, PipelineError>`
  - `Pipeline::shutdown()`

- [ ] **Step 1: Написать failing end-to-end replay-тесты**

Unknown direct, known domain apply, malformed direct, maintenance direct, breaker open direct.

- [ ] **Step 2: Подтвердить RED**

Pipeline отсутствует.

- [ ] **Step 3: Собрать конвейер**

Capture view → classify → policy → transform → checksum → sink.

- [ ] **Step 4: Реализовать fail-open и time budget**

Ошибка на любом этапе отправляет оригинал; превышение времени переводит поток в direct.

- [ ] **Step 5: Добавить property-тест fail-open**

Для любой стратегии и ошибки выход не содержит drop исходного пакета.

- [ ] **Step 6: Запустить полный pure suite**

Все unit/integration/property/contract тесты зелёные.

- [ ] **Step 7: Commit и PR**

Коммит `feat(core): integrate fail-open packet pipeline`.

---

## Phase 2 — Windows binding и адаптер

### Task 9: WinDivert binding spike без загрузки драйвера

**Files:**
- Create: `docs/adr/0001-windivert-binding.md`
- Create: `crates/adpi-win/src/binding.rs`
- Test: `crates/adpi-win/tests/binding_compile.rs`

**Interfaces:**
- Consumes: contracts Task 1.
- Produces: ADR с выбранной версией binding и трактовкой unsafe.

- [ ] **Step 1: Согласовать зависимость**

Подтвердить `windivert 0.7.0-beta.4` или выбрать `windivert-sys` FFI. Зафиксировать лицензию и Cargo.lock.

- [ ] **Step 2: Проверить API по документации и исходникам**

Наличие wait/shutdown, queue params, checksum helper, impostor, RecvEx/SendEx, error codes 5/577/1060.

- [ ] **Step 3: Написать compile-only тест**

Создание binding возможно; Windows-типы не протекают в pure core; GNU-линковка проверяется без загрузки драйвера.

- [ ] **Step 4: Запустить cargo check и clippy**

Драйвер не открывать.

- [ ] **Step 5: Принять ADR**

Зафиксировать версию, escape hatch на FFI, LGPL и политику vendor binary.

- [ ] **Step 6: Commit и PR**

Коммит `docs(adr): select WinDivert binding`.

### Task 10: WinDivert adapter, filter и watchdog

**Files:**
- Create: `crates/adpi-win/src/{divert,filter,addr,checksum,watchdog}.rs`
- Test: `crates/adpi-win/tests/{mock_ffi,filter,shutdown}.rs`

**Interfaces:**
- Consumes: Pipeline Task 8, ADR Task 9.
- Produces:
  - `WinDivertBinding`
  - `WindowsPacketSource`, `WindowsPacketSink`
  - `build_filter(&ServiceConfig) -> String`
  - `Watchdog { feed, trip }`

- [ ] **Step 1: Написать failing mock FFI-тесты**

Порядок open → set_filter → recv → send → close; явные injection flags; close идемпотентен.

- [ ] **Step 2: Подтвердить RED**

Адаптер отсутствует.

- [ ] **Step 3: Реализовать adapter за mock-able FFI**

Один handle; impostor-пакеты не классифицируются повторно; ошибки отправки возвращают оригинал.

- [ ] **Step 4: Реализовать узкий фильтр**

Исходящий IPv4 TCP 80/443, без loopback и impostor; UDP выключен конфигом.

- [ ] **Step 5: Реализовать queue limits и watchdog**

Ограниченные queue length/time; перегрузка → direct; систематические ошибки → close handle.

- [ ] **Step 6: Добавить shutdown-тесты**

Pending packets reinject; stop/shutdown закрывает handle; повторный close безопасен.

- [ ] **Step 7: Запустить mock suite и clippy**

Реальный WinDivert не загружается.

- [ ] **Step 8: Commit и PR**

Коммит `feat(win): add fail-open WinDivert adapter`.

---

## Phase 3 — Service, IPC и CLI

### Task 11: Windows service и named pipe IPC

**Files:**
- Create: `crates/adpi-ipc/src/{proto,framing,transport}.rs`
- Create: `crates/adpi-win/src/{service,ipc_server,dns_cache,eventlog}.rs`
- Create: `crates/adpi-service/src/{main,app,shutdown}.rs`
- Test: `crates/adpi-ipc/tests/{protocol,acl}.rs`

**Interfaces:**
- Consumes: Pipeline Task 8, adapter Task 10, config Task 4.
- Produces:
  - `Request { version, request_id, command }`
  - `Response { version, request_id, result }`
  - `ServiceHost { start, stop, shutdown }`
  - `IpcTransport`

- [ ] **Step 1: Написать failing protocol-тесты**

Version mismatch, malformed JSON, oversized frame, request correlation, unknown command, команды doctor/probe/log-tail/shutdown.

- [ ] **Step 2: Подтвердить RED**

Протокол отсутствует.

- [ ] **Step 3: Реализовать framing и protocol**

Length-prefixed JSON, лимит размера, версия, request_id и команды status/doctor/config/domains/pause/resume/probe/log-tail/shutdown.

- [ ] **Step 4: Реализовать service state machine за fake SCM**

Demand start, accept stop/shutdown, pause/resume, duplicate start no-op.

- [ ] **Step 5: Реализовать named pipe ACL**

Только владелец и Administrators; никакого TCP listener.

- [ ] **Step 6: Добавить in-memory IPC integration-тесты**

Два клиента изолированы; disconnect одного не влияет на сервис.

- [ ] **Step 7: Commit и PR**

Коммит `feat(service): add Windows service and local IPC`.

### Task 12: CLI и безопасные команды управления

**Files:**
- Create: `crates/adpi-cli/src/{main,commands}.rs`
- Test: `crates/adpi-cli/tests/{cli,contract}.rs`

**Interfaces:**
- Consumes: IPC Task 11, config Task 4.
- Produces:
  - `adpi status|doctor|config|domains|pause|resume|probe|log-tail|shutdown|install|uninstall`
  - exit codes 0/1/2.

- [ ] **Step 1: Написать failing CLI contract-тесты**

Help содержит только реализованные команды; status без сервиса не падает; malformed config → exit 2.

- [ ] **Step 2: Подтвердить RED**

CLI отсутствует.

- [ ] **Step 3: Реализовать read-only команды**

Status, doctor, config validate, domains list, probe, log-tail.

- [ ] **Step 4: Реализовать mutating команды через IPC**

Config apply, domains add/remove, pause/resume, shutdown; admin check на сервере.

- [ ] **Step 5: Реализовать install/uninstall каркас**

Только служба AdaptiveDPI; demand start; удаление удаляет записанные WinDivert-файлы после сверки с pinned anchor, а чужие/изменённые сохраняет; zapret, маршруты и DNS не трогает.

- [ ] **Step 6: Добавить текстовый и JSON output**

Секреты и пользовательские домены не логируются без явного флага.

- [ ] **Step 7: Commit и PR**

Коммит `feat(cli): add AdaptiveDPI control commands`.

### Task 13: Observability, doctor и privacy

**Files:**
- Create: `crates/adpi-win/src/{metrics,audit,doctor}.rs`
- Create: `crates/adpi-cli/src/commands/doctor.rs`
- Test: `crates/adpi-cli/tests/doctor.rs`

**Interfaces:**
- Consumes: Metrics Task 3, service Task 11, adapter Task 10.
- Produces:
  - `MetricsSnapshot`
  - `DoctorReport { service, driver, config, conflicts, fail_open }`
  - rolling file log и Event Log writer.

- [ ] **Step 1: Написать failing doctor-тесты**

Driver missing, access denied, invalid signature, running zapret service, standalone winws, conflicting WinDivert service, config invalid.

- [ ] **Step 2: Подтвердить RED**

Doctor отсутствует.

- [ ] **Step 3: Реализовать локальные метрики**

Success, latency, fail-open, queue drops, strategy switches; без исходящей телеметрии.

- [ ] **Step 4: Реализовать логирование**

Rolling file с ограничением размера; Event Log source `AdaptiveDPI`; timestamps UTC.

- [ ] **Step 5: Реализовать doctor**

Проверка service, драйвера, подписи, конфигурации и конфликтов с zapret/winws/WinDivert; никаких изменений системы.

- [ ] **Step 6: Commit и PR**

Коммит `feat(ops): add diagnostics and local observability`.

---

## Phase 4 — Live verification, WinDivert window и hardening

### Task 14: Live baseline и согласованное окно WinDivert

**Files:**
- Create: `tests/live/{browser_baseline,site_matrix}.rs`
- Create: `docs/testing/live-runbook.md`
- Create: `docs/testing/maintenance-window.md`

**Interfaces:**
- Consumes: полный сервис Tasks 8–13.
- Produces: baseline Дом.ру, browser-отчёт и отдельно согласованный план реального WinDivert-окна.

- [ ] **Step 1: Зафиксировать baseline без AdaptiveDPI**

Через browser MCP проверить Discord, YouTube, Twitter/X и GitHub. Сохранить только статус, время и категорию ошибки; cookies, токены и содержимое страниц не сохраняются.

- [ ] **Step 2: Запустить mock/replay suite**

Подтвердить unknown direct, malformed direct, IPv4 SNI/Host, duplicate/out-of-order и отсутствие UDP-мутаций.

- [ ] **Step 3: Подготовить maintenance window**

Описать pause, контрольный ping/HTTPS, команды остановки службы, удаление WinDivert filter и rollback. Реальный драйвер не загружается до явного approval владельца и подтверждения точного времени окна.

- [ ] **Step 4: Выполнить browser A/B проверку**

Сравнить доступность четырёх сервисов с выключенным и включённым AdaptiveDPI. Не считать browser result доказательством packet-level корректности.

- [ ] **Step 5: Выполнить реальный WinDivert window только после approval**

В согласованное время: отдельный test-only фильтр для loopback и тестового порта, синтетический трафик, stop/kill, queue overflow, invalid config. Production-фильтр по-прежнему исключает loopback. При любом признаке потери сети остановиться и выполнить rollback.

- [ ] **Step 6: Выполнить performance и soak**

Зафиксировать p50/p95 latency, throughput, CPU, память и queue drops. Если окно не согласовано, soak выполняется в mock режиме, а driver-level release gate остаётся открытым.

- [ ] **Step 7: Сохранить отчёт без пользовательского трафика**

Отдельно отметить выполненные, пропущенные и отложенные driver-level проверки.

- [ ] **Step 8: Commit и PR**

Коммит `test(live): verify target sites and controlled fail-open window`.

### Task 15: Автоматические обновления через GitHub Releases

**Files:**
- Create: `crates/adpi-service/src/update.rs`
- Create: `crates/adpi-cli/src/commands/update.rs`
- Test: `crates/adpi-service/tests/{update,rollback}.rs`

**Interfaces:**
- Consumes: config Task 4, service Task 11, IPC Task 11.
- Produces:
  - `ReleaseMetadata { version, channel, assets, checksums, attestation }`
  - `UpdatePlan { current, target, staged_path }`
  - `UpdateReport { status, previous_version, installed_version, rollback }`

- [ ] **Step 1: Написать failing update-тесты**

Неверный checksum, повреждённый asset, неподдерживаемый канал, rollback при сбое self-test, повторный запуск идемпотентен.

- [ ] **Step 2: Подтвердить RED**

Updater отсутствует.

- [ ] **Step 3: Реализовать release client**

Только GitHub Releases API и собственные artifacts; никакого произвольного кода из release.

- [ ] **Step 4: Реализовать staged verify**

Скачивание во временный каталог, проверка checksum/attestation, валидация версии и схемы strategies/config.

- [ ] **Step 5: Реализовать service update state machine**

Maintenance → stop → замена собственного exe/config → start → self-test → commit; при ошибке откат к previous version.

- [ ] **Step 6: Исключить автообновление WinDivert**

Драйвер обновляется только установщиком вручную; updater не скачивает и не заменяет DLL/SYS.

- [ ] **Step 7: Запустить update/rollback suite**

Ожидается GREEN без реального release и без изменения основной системы.

- [ ] **Step 8: Commit и PR**

Коммит `feat(update): add verified GitHub Releases auto-update`.

### Task 16: Security review, packaging и release gates

**Files:**
- Create: `docs/security-review.md`, `docs/release-checklist.md`
- Create: `installer/`, `scripts/release.ps1`
- Modify: `README.md`, `Cargo.toml`

**Interfaces:**
- Consumes: Task 14 и `UpdateReport` из Task 15.
- Produces: собственные release artifacts с checksums/attestation, release notes и rollback-инструкция. WinDivert не собирается и не подписывается проектом.

- [ ] **Step 1: Выполнить independent security review**

Unsafe-код, ACL, pipe impersonation, supply chain, логи, обновление конфигурации, конфликт с zapret.

- [ ] **Step 2: Проверить лицензии**

MIT для собственного кода, отдельные LGPL notices/source offer для WinDivert, запрет vendor binary без проверки.

- [ ] **Step 3: Реализовать упаковку**

Installer только для AdaptiveDPI; service demand start; uninstall не удаляет чужие драйверы и сервисы. Установщик скачивает официальный подписанный WinDivert с официального сайта, проверяет подпись/хэш и не кладёт драйвер в git. Собственный драйвер не разрабатывается.

- [ ] **Step 4: Настроить release pipeline**

Только из protected main по тегу; публикация через GitHub Releases, checksums, attestation и отдельное подписание артефактов. Стратегии и конфигурация распространяются версионированными release assets, без произвольного кода.

- [ ] **Step 5: Проверить upgrade/rollback в согласованном окне**

Остановка → проверка подписи → замена → запуск → откат при сбое self-test.

- [ ] **Step 6: Выполнить финальный whole-branch review**

Проверить spec coverage, diff, тесты, документы и отсутствие временных файлов.

- [ ] **Step 7: Создать release только после approval**

Владелец подтверждает тег и публикацию; агент не публикует релиз самостоятельно.

---

## Definition of Done

- Все задачи Phase 0–3 merged в main через PR.
- Все обязательные CI checks зелёные.
- Live baseline, согласованное WinDivert-окно и soak отчёт приняты.
- Автообновление и rollback проверены тестами и в согласованном окне.
- Fail-open подтверждён на нормальном пути, аварийном пути и конфликтующем фильтре.
- Нет неизвестных Critical/Important findings.
- Лицензии и драйверная поставка проверены.
- README и CLI help соответствуют реальной реализации.
- В репозитории нет секретов, бинарников, логов и временных копий.
