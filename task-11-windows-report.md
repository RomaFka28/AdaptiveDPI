# Task 11 — Windows service, named pipe IPC, DNS cache и Event Log

**Status:** READY_FOR_REVIEW (локальный коммит, без push/PR/merge)
**Branch:** `feature/task-11-windows`
**Base:** `integration/wave-2` @ `81d6b3cda9bb617ee237cd25c14aa6df662a2dee`
**Commit:** `feat(service): add Windows service and local IPC`
**Дата:** 2026-11-29
**Среда:** Windows 10/11 x64, Rust 1.100.1, target `x86_64-pc-windows-gnu`, MinGW-w64 gcc 16.2.0.

## 1. Что сделано

- Windows-обёртка службы вокруг существующего pure `ServiceHost`/`ServiceControl`:
  demand start (данные регистрации, без установки), приём stop/shutdown, pause/resume,
  duplicate start как no-op, отчёт статусов в SCM.
- Named pipe сервер `\\.\pipe\AdaptiveDPI.<SID>`: только локальный канал,
  length-prefixed JSON через `adpi-ipc`, два и более клиента, изоляция соединений.
- Реальный Windows security descriptor и impersonation: DACL только owner SID +
  Administrators, protected DACL, `PIPE_REJECT_REMOTE_CLIENTS`, проверка
  `ImpersonateNamedPipeClient` → `OpenThreadToken` → `TokenUser` +
  `CheckTokenMembership(Administrators)` → `RevertToSelf`.
- IPC dispatch `status/doctor/config/domains/pause/resume/probe/log-tail/shutdown`
  на trait `App`; fake `FakeApp` для тестов; корреляция `request_id`.
- In-memory DNS cache с TTL; сетевых запросов нет.
- Event Log writer с источником `AdaptiveDPI` и UTC-префиксом сообщения;
  fake `MemoryEventLog` для тестов; регистрация источника не выполняется.
- Сервисный бинарник `adpi-service` не загружает WinDivert, не устанавливает и не
  удаляет службы/драйверы, не открывает TCP/UDP сокетов.

## 2. Файлы

### Новые

| Файл | Строк | Назначение |
|---|---:|---|
| `crates/adpi-win/src/service.rs` | 572 | SCM lifecycle wrapper, `LifecycleDriver`, `ScmReporter`, `start_dispatcher`, `serve` |
| `crates/adpi-win/src/ipc_server.rs` | 944 | pipe server/client, DACL, impersonation, framing loop |
| `crates/adpi-win/src/dns_cache.rs` | 94 | in-memory TTL cache |
| `crates/adpi-win/src/eventlog.rs` | 244 | Event Log sink, UTC formatter, fake sink |
| `crates/adpi-service/src/app.rs` | 494 | `App`, dispatch, `FakeApp`, `ServiceApp` |
| `crates/adpi-service/src/main.rs` | 206 | SCM entrypoint, lifecycle поверх pipe server + Event Log |
| `crates/adpi-service/src/shutdown.rs` | 51 | `ShutdownSignal` с condvar |
| `crates/adpi-win/tests/ipc_pipe.rs` | 239 | реальные pipe-тесты: 2 клиента, disconnect, partial frame, stop |
| `crates/adpi-win/tests/acl_pipe.rs` | 83 | SDDL и реальный DACL bound pipe |
| `crates/adpi-win/tests/dns_cache.rs` | 75 | TTL, purge, замена записи |
| `crates/adpi-win/tests/eventlog.rs` | 60 | UTC, fake sink, source |
| `crates/adpi-service/tests/dispatch.rs` | 228 | все команды, корреляция, ошибки протокола |
| `crates/adpi-service/tests/ipc_service.rs` | 123 | end-to-end pipe + dispatch + FakeApp |
| `crates/adpi-service/tests/service_lifecycle.rs` | 228 | SCM wrapper на fake reporter/lifecycle |
| `crates/adpi-service/tests/service_app.rs` | 83 | поведение реального `ServiceApp` |
| `crates/adpi-service/tests/shutdown.rs` | 31 | сигнал остановки |
| `crates/adpi-service/tests/service_binary_guard.rs` | 32 | статический guard бинарника |

### Изменённые

| Файл | Изменение |
|---|---|
| `crates/adpi-win/Cargo.toml` | `adpi-ipc`, `windows-service 0.8.1`, `windows-sys 0.61.2` (cfg(windows)), dev `serde_json` |
| `crates/adpi-win/src/lib.rs` | экспорт `dns_cache`, `ipc_server`, `service`, `eventlog` |
| `crates/adpi-service/Cargo.toml` | `adpi-ipc`, `adpi-model`, `serde_json`; cfg(windows) `adpi-win` |
| `crates/adpi-service/src/lib.rs` | `pub mod app`, `ShutdownSignal`, реэкспорты |
| `crates/adpi-service/src/service.rs` | cfg(windows) `impl Lifecycle for ServiceHost<C>` |
| `Cargo.lock` | `widestring 1.2.1`, `windows-link 0.2.1`, `windows-service 0.8.1`, `windows-sys 0.61.2` |

Чистые контракты `adpi-ipc` и существующая state machine `ServiceHost` не менялись.

## 3. Публичный API

### adpi-win::service

- `SERVICE_NAME: &str = "AdaptiveDPI"`
- `ControlEvent::{from_scm, is_terminal}` — Stop/Shutdown/Pause/Continue/Interrogate/Unsupported.
- `RuntimeState`, `ControlsAccepted::SERVICE_WRAPPER`, `RuntimeStatus::{pending,running,paused,stopped}`.
- `trait Lifecycle`: `start/stop/shutdown/pause/resume/shutdown_requested`.
- `trait StatusReporter::report(RuntimeStatus)`.
- `LifecycleDriver::{new,state,reporter,lifecycle,begin,handle,finish,shutdown_requested}`.
- `ScmReporter::new(ServiceStatusHandle)` — единственное место `SetServiceStatus`.
- `ServiceRegistration`, `StartType::Demand`, `registration()` — `SERVICE_DEMAND_START`
  (`raw() == 3`), `auto_start == false`, `installs_driver == false`.
- `start_dispatcher(service_name, body)` — обёртка `StartServiceCtrlDispatcherW`;
  код 1063 отображается в `ServiceRunError::NotStartedByScm`.
- `serve(service_name, lifecycle)` — регистрирует control handler, гоняет
  `LifecycleDriver`, опрашивает `shutdown_requested` каждые 200 мс.

### adpi-win::ipc_server

- `PIPE_PREFIX`, `DEFAULT_MAX_INSTANCES = 8`.
- `pipe_name(owner_sid)`, `security_descriptor_sddl(&PipeAcl)`, `current_user_sid()`.
- `IpcServerError`, `PipeDacl { sids, ace_count, protected }`.
- `PipeServer::{bind, bind_with_name, name, stop_handle, dacl, run}`.
- `PipeStopHandle::request()` — ставит флаг и будит `ConnectNamedPipe` временным клиентом.
- `WindowsPipeClient::{connect, connect_name, connect_name_timeout, write_raw,
  send_frame, recv_frame, close}`; `Drop` закрывает handle.

Формат: 4-байтовый big-endian length + JSON payload, лимит 64 KiB
(`adpi_ipc::MAX_FRAME_SIZE`). Ответ кодируется в тот же кадр.

### adpi-win::dns_cache

- `DEFAULT_TTL_MS = 60_000`.
- `DnsCache::{new, ttl_ms, insert, lookup, purge, len, is_empty, clear}`.
- Время передаётся вызывающим кодом (детерминированные тесты), сетевых запросов нет.

### adpi-win::eventlog

- `EVENT_SOURCE = "AdaptiveDPI"`, event id 1000–1005.
- `EventLevel`, `EventRecord { level, event_id, message, utc }`, `EventLogError`.
- `trait EventLogSink::write`, `MemoryEventLog::records`, `WindowsEventLog::{open, open_source}`.
- `format_utc(SystemTime) -> "YYYY-MM-DDTHH:MM:SSZ"` без внешних зависимостей.
- Реальное сообщение получает UTC-префикс `[<utc>]`.

### adpi-service::app

- `type AppResult = Result<Value, ErrorPayload>`.
- `trait App` — `status/doctor/config/domains/pause/resume/probe/log_tail/shutdown`.
- `dispatch(&dyn App, &Request) -> Response`.
- `dispatch_payload(&dyn App, &[u8]) -> Vec<u8>` — декодирует payload, не закрывает
  соединение на ошибке и возвращает структурированный ответ.
- `FakeApp::{new, calls}` — тестовый double.
- `ServiceApp::{new, shutdown_signal, shutdown_requested, service_start, service_stop,
  service_shutdown, service_pause, service_resume, note_ipc_request, record}`.

### adpi-service::ShutdownSignal

- `new/request/is_requested/wait_timeout`; `request` возвращает `true` только один раз.

## 4. TDD: RED → GREEN

### RED

Тесты написаны до реализации. Команда и результат сохранены в
`%TEMP%\task11-red.log`:

```
cargo test -p adpi-service -p adpi-win --no-run
exit=101
error[E0432]: unresolved import `adpi_win::dns_cache`
error[E0432]: unresolved import `adpi_win::ipc_server`
error[E0432]: unresolved import `adpi_win::eventlog`
error[E0432]: unresolved import `adpi_win::service`
error[E0432]: unresolved import `adpi_service::app`
error[E0432]: unresolved import `adpi_service::ShutdownSignal`
error: couldn't read .../src/main.rs, .../src/app.rs, .../src/ipc_server.rs
```

Ни один production-модуль ещё не существовал; падали ровно новые контрактные тесты.

### GREEN

Ключевые проблемные места, найденные тестами и исправленные:

1. `ConnectNamedPipe` возвращает `ERROR_NO_DATA` (232), если клиент отключился до
   завершения connect — это нормальная гонка, сервер продолжает принимать клиентов.
2. Клиент, подключающийся в окне между экземплярами pipe, получает
   `ERROR_FILE_NOT_FOUND`; `connect_name_timeout` ретраит `FILE_NOT_FOUND`/PIPE_BUSY
   до дедлайна.
3. Частичный кадр одного клиента не должен ломать другого: у каждого соединения
   собственный `FrameDecoder`, что подтверждено реальным pipe-тестом.

Финальный focused-прогон (5 повторов, 0 падений):

```
cargo test -p adpi-service -p adpi-win --lib --tests
```

48 новых тестов: 20 в `adpi-win`, 28 в `adpi-service`.

## 5. Полная проверка

| Команда | Результат |
|---|---|
| `cargo test -p adpi-service -p adpi-win --lib --tests` (×5) | ok, 0 failures |
| `cargo test --workspace --all-targets --locked` | exit 0, 48 test binaries, 339 passed, 0 failed |
| `cargo test --workspace --all-targets --locked --offline` | exit 0, 339 passed |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| `cargo build --workspace --locked --target x86_64-pc-windows-gnu` | exit 0 |
| `cargo metadata --offline --locked --format-version 1` | exit 0 |
| `adpi-service.exe` из консоли | exit 1, сообщение «start it through the Windows service manager» (ожидаемо; служба не устанавливалась) |

## 6. Безопасность и предположения

- SDDL: `D:P(A;;GA;;;<owner>)(A;;GA;;;S-1-5-32-544)`. Нет `WD`, `AU`, `BU`, `AN`,
  `BG`, `IU`, `SU`; DACL protected, inheritance выключена. Проверено чтением
  реального DACL с kernel handle bound pipe: ровно 2 ACE, `protected == true`.
- После первого кадра сервер имперсонирует клиента и проверяет SID пользователя
  или membership в Administrators; любая ошибка закрывает соединение. DACL
  остаётся первой линией защиты, impersonation — defense in depth.
- `PIPE_REJECT_REMOTE_CLIENTS`: удалённые клиенты отклоняются ядром.
- TCP/UDP listener отсутствует; статический тест исходников запрещает
  `TcpListener/TcpStream/UdpSocket/ws2_32/WinDivert`.
- Сервисный бинарник не вызывает WinDivert, `CreateServiceW`, `DeleteService`,
  `StartServiceW`, `ChangeServiceConfigW`; guard-тест по исходникам.
- Установка/запуск/остановка службы в тестах не выполнялись. Event Log источник
  не регистрировался; используется только fake sink.
- Секретов, логов и бинарников в коммите нет. `Cargo.lock` обновлён и закоммичен.

## 7. Остаточные runtime gates

1. **Реальный SCM lifecycle** (install → demand start → stop → uninstall) не
   прогонялся: запрещён рамками задачи. Проверены только чистый state machine и
   отображение control events; консольный запуск подтверждает путь 1063.
2. **SID владельца под LocalSystem.** `current_user_sid()` возвращает SID
   процесса службы. Если служба будет работать как LocalSystem, установщик обязан
   передать SID интерактивного пользователя (сейчас параметра нет). Для запуска
   службы под аккаунтом владельца поведение корректно.
3. **Регистрация Event Log source** `AdaptiveDPI` в HKLM — задача установщика
   (нужен администратор). Без неё writer пишет в журнал Application с source
   fallback; сервис не падает и сообщает ошибку в stderr.
4. **CLI не подключён к `WindowsPipeClient`.** `adpi-cli` по-прежнему использует
   `MemoryTransport`; интеграция клиента — отдельный шаг, чтобы не менять
   контракты Task 12 в этом коммите.
5. **Cross-user ACL** не проверен вторым пользователем/членом Administrators:
   тесты подтверждают содержимое DACL и impersonation на текущем пользователе,
   но не отказ другому SID на живой системе.
6. **Idle client.** Клиент, подключившийся и не отправивший кадр, занимает один
   экземпляр (максимум 8, из них один ждёт accept). Локальный DoS ограничен ACL
   owner+Administrators, но read-timeout не реализован — кандидат на hardening.
7. **Принудительный stop при подключённом клиенте.** `run` ждёт завершения
   connection-потоков не более 2 с; поток, заблокированный в `ReadFile`, может
   дожить до выхода процесса. Для службы это безопасно (процесс завершается),
   для тестов клиенты закрываются явно.
8. **`config apply` и `probe`** возвращают явные ошибки
   `config_apply_unavailable`/`probe_unavailable`: pipeline Task 8 в этом
   бинарнике не подключён. Dispatch для них покрыт через `FakeApp`.
9. **DNS cache** не подключён к packet pipeline; модуль и TTL-контракт готовы,
   сетевых запросов нет по построению.
10. **Живой WinDivert-окно** (Task 14) не затрагивалось; драйвер не загружался.
11. **MSVC** target не собирался; primary — GNU/MinGW по `.cargo/config.toml`.
12. **Soak/fuzz** для pipe framing не проводился; лимиты и частичные кадры покрыты
    unit/integration тестами.

## 8. Решения и отклонения

- `adpi-service` теперь имеет cfg(windows) зависимость от `adpi-win`, чтобы
  реализовать `Lifecycle` для `ServiceHost` и собрать бинарник. Чистые контракты
  `ServiceHost`/`ServiceControl` не изменены; на не-Windows lib остаётся pure.
- Публичный API `adpi-ipc` не расширялся: `WindowsPipeClient` предоставляет
  собственные методы с `IpcServerError` вместо сведения всех ошибок к
  `ProtocolError::Closed`.
- `bind_with_name` добавлен для уникальных имён в параллельных тестах; production
  путь `bind` использует каноническое имя `\\.\pipe\AdaptiveDPI.<SID>`.
- Тестовые pipe-имена содержат суффикс `.test.<pid>.<n>` после SID, чтобы тесты
  не конфликтовали; ACL применяется тот же.

## 9. Команды для повторной проверки

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --all-targets --locked --offline
cargo build --workspace --locked --target x86_64-pc-windows-gnu
cargo metadata --offline --locked --format-version 1
```

---

# Fix round 1 — hardening после независимого review

**Status:** READY_FOR_REVIEW (fix round 1), база — `bcdf250`, коммит
`fix(service): harden ipc authorization and shutdown`.
**Тема:** frame tail loss, overlapped I/O с таймаутами, авторизация IPC,
явный owner SID, SCM-статус maintenance mode, Event Log отказов.

## 1. FrameDecoder и склеенные кадры (Important 1)

Найден и исправлен реальный дефект pure framing: `FrameDecoder::push` декодировал
один кадр, но терял хвост входного среза, если в одном `ReadFile` пришли кадры
A+B. Теперь декодер сначала добавляет весь вход в буфер, затем отдаёт не более
одного полного кадра; остаток, включая частично пришедший следующий кадр,
сохраняется.

Регрессии:
- `adpi-ipc/tests/framing.rs::decoder_preserves_trailing_bytes_after_a_frame` —
  один `push` с A+B, затем `push(&[])` отдаёт B.
- `decoder_keeps_a_frame_split_across_the_trailing_tail` — A + первые 5 байт B
  в одном вызове, остаток B приходит позже.
- `adpi-win/tests/ipc_pipe.rs::two_frames_in_one_write_are_both_answered` —
  реальный pipe, один `write_raw` с двумя кадрами, два коррелированных ответа.
- `serve_connection` прогоняет `push(&[])` в цикле, поэтому все
  коалесцированные кадры из одного чтения обрабатываются.

## 2. Overlapped I/O, таймауты, остановка (Important 2)

- Серверные экземпляры pipe создаются с `PIPE_ACCESS_DUPLEX |
  FILE_FLAG_OVERLAPPED`; клиент открывается с `FILE_FLAG_OVERLAPPED`.
- `ConnectNamedPipe`, `ReadFile`, `WriteFile` идут через OVERLAPPED;
  `wait_overlapped` опрашивает `GetOverlappedResult(..., bWait=0)`, проверяет
  stop-флаг/deadline каждые `poll_interval` и при отмене вызывает `CancelIoEx` +
  дожидается завершения операции.
- `PipeLimits { client_idle_timeout, write_timeout, poll_interval }`,
  defaults: 30 s idle, 5 s write, 10 ms poll. Тесты используют 150/500/5 ms.
- Клиент: `set_timeouts(read, write)`, defaults 30 s/5 s; `recv_frame` и
  `write_raw` возвращают `IpcServerError::Timeout { operation }`.
- `run` больше не возвращается с живыми потоками: он собирает `JoinHandle`
  всех соединений и выполняет `join` после остановки; connection-потоки
  отменяют свои overlapped-операции по stop-флагу. `ActiveGuard` удалён —
  двойного decrement при ошибке spawn больше нет.
- EOF-коды `ERROR_BROKEN_PIPE`, `ERROR_NO_DATA`, `ERROR_PIPE_NOT_CONNECTED`
  нормализуются и при немедленном завершении, и при завершении overlapped
  операции.

Детерминированные тесты без SCM:
- `silent_client_is_disconnected_by_the_idle_timeout` — клиент подключается и
  молчит; сервер закрывает соединение, следующий клиент обслуживается.
- `stop_joins_every_connection_before_returning` — stop при открытом клиенте
  завершается < 2 s и закрывает handle.
- `client_read_timeout_is_bounded` — сервер задерживает ответ, клиент получает
  `Timeout { operation: "ReadFile" }`.
- `client_write_timeout_is_bounded` — сервер занят, клиент пишет больше буфера
  и получает `Timeout { operation: "WriteFile" }`.

## 3. Авторизация мутирующих команд (Important 3)

- `verify_client` теперь возвращает `ClientIdentity { sid, is_owner, is_admin }`;
  owner определяется точным SID, admin — `CheckTokenMembership` для
  Administrators. Impersonation снимается `RevertToSelf` в любом исходе.
- Handler pipe получает `&ClientIdentity`; сервисный бинарник строит
  `Authority::from_admin(identity.may_mutate())`.
- `adpi-service::app::dispatch_for` / `dispatch_payload_for`:
  read-only клиент получает `access_denied` до вызова `App` для
  `config apply`, `domains add/remove`, `pause`, `resume`, `shutdown`.
  Read-only: `status`, `doctor`, `config validate`, `domains list`,
  `probe`, `log-tail`.
- `dispatch`/`dispatch_payload` сохраняют полные права для локального CLI и
  тестов; pipe всегда использует `*_for`.
- Политика покрыта `adpi-service/tests/authorization.rs` (5 тестов);
  `ipc_pipe.rs::identity_is_propagated_to_the_handler` проверяет реальный SID и
  owner-признак. Admin-флаг не фиксируется в тесте, потому что CI-runner может
  быть администратором; политика проверяется детерминированно на уровне
  `Authorization`.

## 4. Явный owner SID и единый источник имени (Important 4)

- `adpi-ipc::endpoint`: `PIPE_NAME_PREFIX`, `LocalEndpoint { owner_sid,
  pipe_name }` и `pipe_name()`. Имя всегда `\\.\pipe\AdaptiveDPI.<SID>`.
- Сервис: `adpi_service::owner::resolve_owner_sid(explicit, file, process_sid)`.
  Приоритет: `ADPI_OWNER_SID` → `%ProgramData%\AdaptiveDPI\owner.sid` →
  SID токена процесса. Если fallback — `S-1-5-18`/`-19`/`-20`, запуск
  завершается ошибкой: установщик обязан записать SID пользователя.
- `PipeServer::bind_endpoint` использует имя и ACL из одного `LocalEndpoint`;
  `PipeServer::bind` тоже строит endpoint, а не отдельное имя.
- CLI/installer contract: `ServiceInstallPlan::pipe_endpoint(owner_sid)`
  возвращает тот же `LocalEndpoint`; установщик должен писать `owner.sid`.
- Тесты: одинаковый SID → одинаковое имя (`adpi-ipc/tests/endpoint.rs`,
  `adpi-cli/tests/endpoint.rs`, `acl_pipe.rs::service_bind_uses_the_shared_endpoint_name`),
  разные SID → разные имена и недоступный чужой pipe
  (`ipc_pipe.rs::different_owner_sid_is_isolated`, `owner_sid.rs`).

## 5. SCM-статус maintenance mode (Important 5)

- `adpi-win::service::ControlHandle` + `serve_with_control`: IPC pause/resume
  ставится в очередь сервисного цикла, применяется тем же `LifecycleDriver`,
  который вызывает `SetServiceStatus`, и только затем подтверждается вызывающему.
- `ServiceApp::MaintenanceControl` — порт; в бинарнике реализован
  `ControlMaintenance` поверх `ControlHandle`. Без подключённого контроля
  (unit/локальный режим) pause/resume меняют только `ServiceHost`, и статус
  честно это отражает.
- SCM-события и IPC-запросы обрабатываются одним `handle_message`; nonterminal
  события (Interrogate/Pause/Continue/Unsupported) не завершают цикл, ошибка
  IPC pause/resume не роняет сервис (ответ ошибкой, цикл продолжает работу).
- Тесты: `control_handle_pause_reaches_the_driver_and_reporter`,
  `nonterminal_scm_events_do_not_terminate_the_service`,
  `failed_ipc_control_does_not_terminate_the_service`,
  `ipc_pause_and_resume_are_routed_through_the_attached_control`.

## 6. Event Log отказов (Important 6)

- `log_startup_failure` → `SERVICE_ERROR_EVENT_ID` (1004);
  `log_ipc_failure` → `IPC_ERROR_EVENT_ID` (1005). Обе функции принимают
  `&mut dyn EventLogSink`, поэтому тестируются на `MemoryEventLog`.
- `service_body` пишет отказ startup (owner SID, bind, serve) в Event Log;
  `WindowsLifecycle::start` пишет отказ старта/потока IPC;
  поток IPC-сервера при ошибке открывает writer и пишет `log_ipc_failure`.
- Тест `eventlog.rs::startup_and_ipc_failures_use_the_existing_event_ids`.

## 7. Cheap minors

- `LifecycleDriver::finish` пробрасывает ошибку `stop` и не публикует ложный
  `Stopped`; тест `finish_propagates_a_stop_failure`.
- Ответ IPC проверяется на `MAX_FRAME_SIZE`; слишком большой ответ заменяется
  ошибкой `response_too_large` с сохранением `request_id`
  (`dispatch.rs::oversized_response_is_replaced_by_a_structured_error`).
- `StartPending` публикуется до `Running`, checkpoint ≥ 1
  (`start_reports_start_pending_before_running`).
- Nonterminal SCM events и ошибки IPC control не завершают цикл (см. п. 5).
- `ActiveGuard`/двойной decrement удалены вместе с переходом на join.

## 8. Новые/изменённые файлы fix round 1

Новые:
- `crates/adpi-ipc/src/endpoint.rs`, `crates/adpi-ipc/tests/endpoint.rs`
- `crates/adpi-service/src/owner.rs`, `crates/adpi-service/tests/owner_sid.rs`
- `crates/adpi-service/tests/authorization.rs`
- `crates/adpi-cli/tests/endpoint.rs`

Существенно изменённые:
- `crates/adpi-ipc/src/framing.rs` (+ tests)
- `crates/adpi-win/src/ipc_server.rs` (overlapped I/O, identity, limits, join)
- `crates/adpi-win/src/service.rs` (ControlHandle, serve_with_control,
  handle_message, finish, unit tests)
- `crates/adpi-win/src/eventlog.rs` (failure helpers)
- `crates/adpi-service/src/app.rs` (Authority, policy, maintenance port,
  response limit), `src/main.rs` (owner SID, control, Event Log),
  `src/lib.rs`
- `crates/adpi-cli/src/commands.rs` (pipe_endpoint)
- `crates/adpi-win/tests/{ipc_pipe,acl_pipe,eventlog}.rs`

## 9. Полная проверка fix round 1

| Команда | Результат |
|---|---|
| `cargo test -p adpi-ipc -p adpi-win -p adpi-service -p adpi-cli` (×5) | ok, 0 failures |
| `cargo test --workspace --all-targets --locked` | exit 0, 52 binaries, 373 passed |
| `cargo test --workspace --all-targets --locked --offline` | exit 0, 373 passed |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| `cargo build --workspace --locked --target x86_64-pc-windows-gnu` | exit 0 |
| `cargo metadata --offline --locked --format-version 1` | exit 0 |
| `git diff --check` | exit 0 |
| `adpi-service.exe` из консоли | exit 1, сообщение про SCM (ожидаемо) |

Прирост: 34 новых теста к 339 (итого 373); focused-набор 4 crates — 35 binaries,
167 tests.

## 10. Остаточные runtime/wiring blockers после fix round 1

1. **Реальный SCM lifecycle** (install → demand start → stop → uninstall)
   по-прежнему не выполнялся: запрещён рамками задачи. Проверены state machine,
   control loop, overlapped pipes и консольный путь 1063.
2. **Установщик обязан записать SID владельца.** Под LocalSystem без
   `ADPI_OWNER_SID` или `%ProgramData%\AdaptiveDPI\owner.sid` сервис
   завершает startup с ошибкой (событие 1004). Это осознанный fail-closed,
   а не fallback на SYSTEM.
3. **Event Log source `AdaptiveDPI`** всё ещё регистрируется установщиком
   (HKLM, admin); без регистрации writer работает через fallback/пишет stderr.
4. **CLI, installer execution и pipeline wiring остаются заблокированы явно.**
   `WindowsPipeClient` реализован и протестирован, но CLI всё ещё использует
   `MemoryTransport`; `config apply` и `probe` возвращают
   `unavailable`. Второй транспорт и fake runtime не добавлялись.
5. **Cross-user ACL** (второй обычный пользователь и член Administrators) не
   проверен на живой системе; тесты читают DACL bound pipe и проверяют
   impersonation на текущем пользователе.
6. **Idle timeout 30 s** ограничивает молчащего клиента, но per-operation
   timeout сбрасывается на каждом чтении: клиент, присылающий байты реже
   таймаута, может удерживать соединение. Нужен общий idle deadline в
   hardening.
7. **Write timeout 5 s** ограничивает клиента, который не читает ответ; при
   SCM stop операция отменяется по stop-флагу, но реальный SCM stop не
   прогонялся.
8. MSVC target, soak/fuzz и живое окно WinDivert (Task 14) не затрагивались.

---

# Fix round 2 — third review (ACL ownership + lifecycle)

**Status:** READY_FOR_REVIEW (fix round 2).
**Тема:** групповые owner SID, проверка user SID, identity→policy, reaping pipe
handles, верификация канала клиентом, безопасное чтение owner.sid, lifecycle minors.

## 1. ACL: только пользовательский SID

- `PipeAcl::new` теперь канонизирует SID (`adpi_ipc::canonicalize_sid`) и
  допускает только аккаунты: локальный/доменный `S-1-5-21-*`, виртуальный
  `S-1-5-80-*`, встроенные сервисные `S-1-5-18..20`, Azure AD `S-1-12-*`.
- Групповые и широкие SID отклоняются с `AclError::BroadOwner`, включая
  `S-1-5-32-544/545/546/547` (Administrators/Users/Guests/Power Users),
  `S-1-5-4`, `S-1-5-11`, `S-1-5-113`, `S-1-2-1`, `S-1-3-0`.
- Разные текстовые формы одного SID (`S-1-5-21-0001-...` и `S-1-5-21-1-...`)
  сравниваются одинаково; имя канала строится из канонического SID.
- `adpi_win::ipc_server::validate_owner_is_user_sid` вызывает
  `LookupAccountSidW` и принимает только `SidTypeUser`. Сервис вызывает его
  для любого разрешённого SID владельца до bind канала; групповой или
  ненайденный SID — fail-closed.

## 2. Identity → policy (без расширения прав)

- Политика остаётся admin-only: `Authority::from_identity(is_owner, is_admin)`
  игнорирует владение каналом. Владелец без Administrators — read-only.
- Тесты `authorization.rs::identity_policy` проверяют матрицу
  owner/admin × pause/resume/config apply/domains add/remove/shutdown:
  неадминистратор получает `access_denied` и `App` не вызывается;
  администратор (в том числе не владелец) получает успешный результат.
- Повышение прав задокументировано в `render_help()` и `docs/spec.md` §6.5.

## 3. Ограниченная память pipe-сервера

- `accept_loop` вызывает `reap_finished`: завершённые connection JoinHandle
  удаляются и join-ятся на каждой итерации, поэтому вектор не растёт в
  долгоживущей службе.
- `PipeStats { active, peak, total, reaped }` доступен через
  `PipeServer::stats()`.
- Тест `ipc_pipe.rs::sequential_connections_are_reaped_and_bounded`: 40
  последовательных клиентов, `total == 40`, `reaped >= 30`, `peak <=
  DEFAULT_MAX_INSTANCES`, `active == 0` после отключений.

## 4. Верификация канала клиентом и диагностика занятого имени

- `WindowsPipeClient::connect(owner_sid)` подключается и проверяет owner +
  точный DACL (owner + Administrators, protected) через
  `connect_name_verified`. Подмена канонического имени чужим процессом
  отклоняется с `IpcServerError::DaclMismatch`.
- `PipeDacl` теперь содержит `owner_sid`.
- Занятое имя при bind даёт `IpcServerError::NameInUse { name, code }` вместо
  общего Win32-кода; тест `binding_an_occupied_name_reports_the_conflict`.

## 5. owner.sid: доверие только проверенному файлу

- Новый `adpi_win::owner_file` открывает файл по handle
  (`FILE_FLAG_OPEN_REPARSE_POINT`), отклоняет каталоги/reparse points и файлы
  >256 байт, проверяет владельца (по умолчанию SYSTEM/Administrators) и все
  write-ACE (read-only ACE для Users допустимы), затем читает тот же handle.
- Ошибка проверки не откатывается на SID процесса: сервис завершает startup
  fail-closed и пишет событие 1004.
- **Installation production остаётся BLOCKED:** установщик, который создаёт
  `%ProgramData%\AdaptiveDPI\owner.sid` с owner SYSTEM/Administrators и
  protected DACL, не реализован. Файл, унаследовавший write-ACE от
  `CREATOR OWNER`/Users, будет отклонён.

## 6. Lifecycle minors

- `serve_with_control` проверяет `shutdown_requested` на каждой итерации, а не
  только по таймауту; завершает цикл ошибкой/успехом и затем отвечает ошибкой
  всем ожидающим IPC control-запросам (`cancel_outstanding_controls`), чтобы
  вызов не висел до CONTROL_TIMEOUT.
- Handler SCM регистрируется, StartPending публикуется, и только затем
  выполняется fallible startup: разрешение owner SID, проверка user SID, bind
  pipe, запуск IPC-потока. Ошибка старта видна SCM как Stopped(1), а не как
  молчаливый выход процесса.
- Удалён тавтологический `admin_allowed` в `verify_client`: авторизация —
  `is_owner || is_admin` при уже проверенном DACL.
- Неизвестная команда теперь всегда даёт `unknown_command` (и для строки, и
  для `{unknown:...}`), форма команды — `invalid_request`.
- Guard-тест расширен на все исходники сервиса и updater; проверяет отсутствие
  driver/service/network API и ссылок на нереализованные задачи.
- Тест последовательных соединений использует `wait_until` с дедлайном 10 s
  вместо фиксированных sleep.

## 7. Проверка fix round 2

| Команда | Результат |
|---|---|
| `cargo fmt --all -- --check` | ok |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | ok |
| `cargo test --workspace --all-targets --locked` | 60 suites, 603 passed, 0 failed, 2 ignored |
| `cargo test --workspace --all-targets --locked --offline` | 60 suites, 603 passed, 0 failed |
| `cargo build --workspace --locked --target x86_64-pc-windows-gnu` | ok |
| `cargo metadata --offline --locked --format-version 1` | ok |
| `git diff --check` | ok |

Focused-набор `adpi-ipc + adpi-service + adpi-win` зелёный; итог полного
прогона — 603 passed, 0 failed, 2 ignored (60 suites).

## 8. Остаточные блокеры

1. Production installer (owner.sid + Event Log source) — BLOCKED, кода установки нет.
2. Реальное SCM install/start/stop/uninstall окно не выполнялось.
3. Cross-user ACL второго пользователя/администратора на живой системе не проверен.
4. CLI всё ещё использует MemoryTransport; `WindowsPipeClient::connect` готов, но
   не подключён к CLI.
5. Pipeline composition отсутствует: domains — in-memory, probe/config apply —
   явные unavailable.
