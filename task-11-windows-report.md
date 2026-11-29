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
