//! IPC dispatch surface for the AdaptiveDPI service.
//!
//! `dispatch` is pure with respect to the operating system: it maps a decoded
//! `adpi_ipc::Request` to the `App` port and correlates the answer with the
//! request id. The Windows named pipe transport only moves framed payloads
//! through `dispatch_payload`, so the command routing is testable without a
//! service, a driver or administrator rights.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use adpi_ipc::{
    Command, ConfigCommand, DomainCommand, ErrorPayload, ProtocolError, Request, Response,
    MAX_FRAME_SIZE, PROTOCOL_VERSION,
};
use adpi_model::DomainName;
use serde_json::{json, Value};

use crate::service::{ServiceControl, ServiceError, ServiceHost, ServiceState};
use crate::shutdown::ShutdownSignal;

/// Результат команды `App`.
pub type AppResult = Result<Value, ErrorPayload>;

/// Порт команд сервиса.
///
/// Реализация не должна блокироваться на сетевых операциях и не должна
/// загружать драйвер: IPC-поток обслуживает одного клиента за раз.
pub trait App: Send + Sync {
    /// Возвращает состояние сервиса и счётчики.
    fn status(&self) -> AppResult;
    /// Возвращает диагностику без изменения состояния.
    fn doctor(&self) -> AppResult;
    /// Проверяет или применяет конфигурацию.
    fn config(&self, command: &ConfigCommand) -> AppResult;
    /// Читает или изменяет правила доменов.
    fn domains(&self, command: &DomainCommand) -> AppResult;
    /// Включает maintenance direct mode.
    fn pause(&self) -> AppResult;
    /// Выключает maintenance direct mode.
    fn resume(&self) -> AppResult;
    /// Проверяет стратегию домена.
    fn probe(&self, domain: &str) -> AppResult;
    /// Возвращает последние строки локального лога.
    fn log_tail(&self, lines: u32) -> AppResult;
    /// Запрашивает терминальную остановку.
    fn shutdown(&self) -> AppResult;
}

/// Строит структурированную ошибку с машинно-читаемым кодом.
fn error(code: &str, message: impl Into<String>) -> ErrorPayload {
    ErrorPayload {
        code: code.to_owned(),
        message: message.into(),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn protocol_code(error: &ProtocolError) -> &'static str {
    match error {
        ProtocolError::VersionMismatch { .. } | ProtocolError::InvalidVersion => "version_mismatch",
        ProtocolError::UnknownCommand => "unknown_command",
        ProtocolError::LimitExceeded { .. } => "limit_exceeded",
        ProtocolError::FrameTooLarge { .. } => "frame_too_large",
        ProtocolError::RequestIdMismatch { .. } => "request_mismatch",
        ProtocolError::Closed => "transport_closed",
        ProtocolError::Json(_) | ProtocolError::Truncated | ProtocolError::TrailingBytes => {
            "invalid_request"
        }
    }
}

fn error_bytes(request_id: u64, code: &str, message: &str) -> Vec<u8> {
    Response::error(request_id, code, message)
        .to_json()
        .map_or_else(|_| Vec::new(), String::into_bytes)
}

fn response_bytes(response: &Response) -> Vec<u8> {
    response.to_json().map_or_else(
        |_| {
            error_bytes(
                response.request_id,
                "internal",
                "response serialization failed",
            )
        },
        String::into_bytes,
    )
}

fn peek_request_id(payload: &[u8]) -> Option<u64> {
    serde_json::from_slice::<Value>(payload)
        .ok()?
        .get("request_id")?
        .as_u64()
}

/// Выполняет одну команду и возвращает коррелированный ответ.
#[must_use]
pub fn dispatch(app: &dyn App, request: &Request) -> Response {
    let result = match &request.command {
        Command::Status => app.status(),
        Command::Doctor => app.doctor(),
        Command::Config(command) => app.config(command),
        Command::Domains(command) => app.domains(command),
        Command::Pause => app.pause(),
        Command::Resume => app.resume(),
        Command::Probe(domain) => app.probe(domain),
        Command::LogTail { lines } => app.log_tail(*lines),
        Command::Shutdown => app.shutdown(),
    };
    match result {
        Ok(value) => Response::success(request.request_id, value),
        Err(payload) => Response {
            version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result: Err(payload),
        },
    }
}

/// Декодирует payload кадра, диспетчеризует команду и кодирует ответ.
///
/// Ошибки протокола (битый JSON, версия, лимит, неизвестная команда) не
/// закрывают соединение: клиент получает структурированный ответ с тем же
/// `request_id`, если его удалось прочитать.
#[must_use]
pub fn dispatch_payload(app: &dyn App, payload: &[u8]) -> Vec<u8> {
    if payload.len() > MAX_FRAME_SIZE {
        return error_bytes(
            0,
            "frame_too_large",
            &format!("IPC payload exceeds {MAX_FRAME_SIZE} bytes"),
        );
    }
    let request_id = peek_request_id(payload).unwrap_or(0);
    let text = match std::str::from_utf8(payload) {
        Ok(text) => text,
        Err(_) => return error_bytes(request_id, "invalid_request", "IPC payload is not UTF-8"),
    };
    let request = match Request::from_json(text) {
        Ok(request) => request,
        Err(protocol_error) => {
            return error_bytes(
                request_id,
                protocol_code(&protocol_error),
                &protocol_error.to_string(),
            )
        }
    };
    response_bytes(&dispatch(app, &request))
}

/// Детерминированный fake для тестов диспетчеризации.
#[derive(Debug, Default)]
pub struct FakeApp {
    calls: Mutex<Vec<String>>,
    domains: Mutex<BTreeSet<String>>,
}

impl FakeApp {
    /// Создаёт пустой fake.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Возвращает команды в порядке вызова.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        lock(&self.calls).clone()
    }

    fn record(&self, entry: impl Into<String>) {
        lock(&self.calls).push(entry.into());
    }

    fn domains_json(&self) -> Value {
        let domains: Vec<String> = lock(&self.domains).iter().cloned().collect();
        json!({ "domains": domains, "count": domains.len() })
    }
}

impl App for FakeApp {
    fn status(&self) -> AppResult {
        self.record("status");
        Ok(json!({ "state": "running" }))
    }

    fn doctor(&self) -> AppResult {
        self.record("doctor");
        Ok(json!({ "service": "running" }))
    }

    fn config(&self, command: &ConfigCommand) -> AppResult {
        match command {
            ConfigCommand::Validate => self.record("config_validate"),
            ConfigCommand::Apply(path) => self.record(format!("config_apply:{path}")),
        }
        Ok(json!({ "accepted": true }))
    }

    fn domains(&self, command: &DomainCommand) -> AppResult {
        match command {
            DomainCommand::List => self.record("domains_list"),
            DomainCommand::Add(domain) => {
                self.record(format!("domains_add:{domain}"));
                lock(&self.domains).insert(domain.clone());
            }
            DomainCommand::Remove(domain) => {
                self.record(format!("domains_remove:{domain}"));
                lock(&self.domains).remove(domain);
            }
        }
        Ok(self.domains_json())
    }

    fn pause(&self) -> AppResult {
        self.record("pause");
        Ok(json!({ "paused": true }))
    }

    fn resume(&self) -> AppResult {
        self.record("resume");
        Ok(json!({ "paused": false }))
    }

    fn probe(&self, domain: &str) -> AppResult {
        self.record(format!("probe:{domain}"));
        if domain == "denied.example" {
            return Err(error("probe_failed", "domain is excluded by policy"));
        }
        Ok(json!({ "domain": domain, "strategy": "direct" }))
    }

    fn log_tail(&self, lines: u32) -> AppResult {
        self.record(format!("log_tail:{lines}"));
        Ok(json!({ "lines": [], "requested": lines }))
    }

    fn shutdown(&self) -> AppResult {
        self.record("shutdown");
        Ok(json!({ "shutdown": true }))
    }
}

/// Команды SCM, не требующие драйвера.
#[derive(Debug, Default)]
struct LocalControl {
    calls: usize,
}

impl ServiceControl for LocalControl {
    fn start(&mut self) -> Result<(), ServiceError> {
        self.calls += 1;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ServiceError> {
        self.calls += 1;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), ServiceError> {
        self.calls += 1;
        Ok(())
    }
}

/// Реализация `App` для сервисного процесса.
pub struct ServiceApp {
    host: Mutex<ServiceHost<LocalControl>>,
    domains: Mutex<BTreeSet<String>>,
    log: Mutex<VecDeque<String>>,
    shutdown: ShutdownSignal,
    started: Instant,
    pipe: Option<String>,
    ipc_requests: AtomicUsize,
}

impl ServiceApp {
    /// Создаёт остановленный сервис с необязательным именем pipe для Doctor.
    #[must_use]
    pub fn new(pipe: Option<String>) -> Self {
        Self {
            host: Mutex::new(ServiceHost::new(LocalControl::default())),
            domains: Mutex::new(BTreeSet::new()),
            log: Mutex::new(VecDeque::new()),
            shutdown: ShutdownSignal::new(),
            started: Instant::now(),
            pipe,
            ipc_requests: AtomicUsize::new(0),
        }
    }

    /// Возвращает сигнал остановки, который наблюдает IPC-сервер.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown.clone()
    }

    /// Возвращает true после команды `shutdown`.
    #[must_use]
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown.is_requested()
    }

    /// Переводит сервис в Running по запросу SCM.
    pub fn service_start(&self) -> Result<(), ServiceError> {
        lock(&self.host).start()?;
        self.record("service started");
        Ok(())
    }

    /// Останавливает сервис по запросу SCM.
    pub fn service_stop(&self) -> Result<(), ServiceError> {
        lock(&self.host).stop()?;
        self.record("service stopped");
        Ok(())
    }

    /// Выполняет терминальную остановку по запросу SCM.
    pub fn service_shutdown(&self) -> Result<(), ServiceError> {
        lock(&self.host).shutdown()?;
        self.shutdown.request();
        self.record("service shutdown");
        Ok(())
    }

    /// Включает maintenance direct mode по запросу SCM.
    pub fn service_pause(&self) -> Result<(), ServiceError> {
        lock(&self.host).pause()?;
        self.record("maintenance mode enabled");
        Ok(())
    }

    /// Выключает maintenance direct mode по запросу SCM.
    pub fn service_resume(&self) -> Result<(), ServiceError> {
        lock(&self.host).resume()?;
        self.record("maintenance mode disabled");
        Ok(())
    }

    /// Учитывает один обработанный IPC-запрос.
    pub fn note_ipc_request(&self) {
        self.ipc_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Добавляет строку в ограниченный локальный лог.
    pub fn record(&self, message: impl Into<String>) {
        let mut log = lock(&self.log);
        log.push_back(format!("t={} {}", now_unix(), message.into()));
        while log.len() > 1_000 {
            log.pop_front();
        }
    }

    fn status_json(&self) -> Value {
        let paused;
        let state = {
            let host = lock(&self.host);
            paused = host.state() == ServiceState::Paused;
            state_name(host.state())
        };
        json!({
            "service": "AdaptiveDPI",
            "version": env!("CARGO_PKG_VERSION"),
            "state": state,
            "paused": paused,
            "uptime_secs": self.started.elapsed().as_secs(),
            "domains": lock(&self.domains).len(),
            "ipc_requests": self.ipc_requests.load(Ordering::Relaxed),
            "windivert": "not_loaded",
        })
    }

    fn domains_json(&self) -> Value {
        let domains: Vec<String> = lock(&self.domains).iter().cloned().collect();
        json!({ "domains": domains, "count": domains.len() })
    }

    fn lifecycle_error(failure: ServiceError) -> ErrorPayload {
        error("service_state", failure.to_string())
    }
}

fn state_name(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "stopped",
        ServiceState::Running => "running",
        ServiceState::Paused => "paused",
        ServiceState::Stopping => "stopping",
    }
}

impl App for ServiceApp {
    fn status(&self) -> AppResult {
        Ok(self.status_json())
    }

    fn doctor(&self) -> AppResult {
        let status = self.status_json();
        Ok(json!({
            "service": status,
            "driver": {
                "status": "not_loaded",
                "reason": "the service binary does not load a driver in this build"
            },
            "ipc": {
                "pipe": self.pipe,
                "acl": "owner_sid+administrators",
                "requests": self.ipc_requests.load(Ordering::Relaxed)
            },
            "config": { "status": "not_validated" },
            "conflicts": { "checked": false, "reason": "conflict probes are Task 13" }
        }))
    }

    fn config(&self, command: &ConfigCommand) -> AppResult {
        match command {
            ConfigCommand::Validate => Err(error(
                "config_path_required",
                "config validate needs a directory and is served by the local CLI",
            )),
            ConfigCommand::Apply(_) => Err(error(
                "config_apply_unavailable",
                "configuration reload is not wired to the pipeline in this build",
            )),
        }
    }

    fn domains(&self, command: &DomainCommand) -> AppResult {
        match command {
            DomainCommand::List => {}
            DomainCommand::Add(domain) => {
                let domain = DomainName::parse(domain)
                    .map_err(|error| self::error("invalid_domain", error.to_string()))?;
                lock(&self.domains).insert(domain.as_str().to_owned());
            }
            DomainCommand::Remove(domain) => {
                let domain = DomainName::parse(domain)
                    .map_err(|error| self::error("invalid_domain", error.to_string()))?;
                lock(&self.domains).remove(domain.as_str());
            }
        }
        Ok(self.domains_json())
    }

    fn pause(&self) -> AppResult {
        self.service_pause().map_err(Self::lifecycle_error)?;
        Ok(self.status_json())
    }

    fn resume(&self) -> AppResult {
        self.service_resume().map_err(Self::lifecycle_error)?;
        Ok(self.status_json())
    }

    fn probe(&self, domain: &str) -> AppResult {
        let domain = DomainName::parse(domain)
            .map_err(|error| self::error("invalid_domain", error.to_string()))?;
        Err(error(
            "probe_unavailable",
            format!(
                "live strategy probe for {} requires the packet pipeline, which is not attached in this build",
                domain.as_str()
            ),
        ))
    }

    fn log_tail(&self, lines: u32) -> AppResult {
        let log = lock(&self.log);
        let requested = usize::try_from(lines).unwrap_or(usize::MAX);
        let selected: Vec<String> = log.iter().rev().take(requested).rev().cloned().collect();
        Ok(json!({ "lines": selected, "available": log.len() }))
    }

    fn shutdown(&self) -> AppResult {
        self.service_shutdown().map_err(Self::lifecycle_error)?;
        Ok(json!({ "status": "shutdown_requested" }))
    }
}
