//! IPC dispatch surface for the AdaptiveDPI service.
//!
//! `dispatch` is pure with respect to the operating system: it maps a decoded
//! `adpi_ipc::Request` to the `App` port and correlates the answer with the
//! request id. The Windows named pipe transport only moves framed payloads
//! through `dispatch_payload`, so the command routing is testable without a
//! service, a driver or administrator rights.

use std::collections::BTreeMap;
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use adpi_config::{
    canonical_domain_pattern, quic_capture_enabled, voice_capture_enabled, ConfigBundle,
    ConfigError, ConfigStore, ConfigWarning, DnsPinConfig, FileConfigStore, RuleAction,
    ServiceConfig,
};
use adpi_ipc::{
    Command, ConfigCommand, DomainCommand, ErrorPayload, ProtocolError, Request, Response,
    MAX_FRAME_SIZE, PROTOCOL_VERSION,
};
use adpi_model::DomainName;
use adpi_win::audit::{bound_tail, read_tail, LOG_TAIL_MAX_BYTES};
use adpi_win::doctor::{
    ConfigCheck, ConflictReport, DoctorReport, DriverCheck, SelectionCheck, SelectionDomainCheck,
    SelectionQuarantinedCheck, ServiceCheck,
};
use adpi_win::metrics::LocalMetrics;
#[cfg(windows)]
use adpi_win::production::{DataPath, DataPathControl};
use adpi_win::{CloseOutcome, PolicySnapshot, RuleCounts};
use serde_json::{json, Value};

use crate::service::{ServiceControl, ServiceError, ServiceHost, ServiceState};
use crate::shutdown::ShutdownSignal;

/// Результат команды `App`.
pub type AppResult = Result<Value, ErrorPayload>;

/// Уровень прав IPC-клиента, проверенный impersonation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// Владелец без членства в Administrators: только чтение.
    ReadOnly,
    /// Член Administrators: чтение и мутирующие команды.
    Administrator,
}

impl Authority {
    /// Строит authority из признака членства в Administrators.
    #[must_use]
    pub const fn from_admin(is_admin: bool) -> Self {
        if is_admin {
            Self::Administrator
        } else {
            Self::ReadOnly
        }
    }

    /// Строит authority из проверенной идентичности IPC-клиента.
    ///
    /// Владение каналом не даёт права менять состояние: мутирующие команды
    /// остаются доступны только членам Administrators. Отдельный конструктор
    /// делает это правило явным и тестируемым на уровне identity -> policy.
    #[must_use]
    pub const fn from_identity(_is_owner: bool, is_admin: bool) -> Self {
        Self::from_admin(is_admin)
    }

    /// Разрешены ли мутирующие команды.
    #[must_use]
    pub const fn can_mutate(self) -> bool {
        matches!(self, Self::Administrator)
    }
}

/// Возвращает true для команд, меняющих состояние или конфигурацию.
#[must_use]
pub fn command_requires_admin(command: &Command) -> bool {
    matches!(
        command,
        Command::Config(ConfigCommand::Apply(_))
            | Command::Domains(DomainCommand::Add(_) | DomainCommand::Remove(_))
            | Command::Pause
            | Command::Resume
            | Command::AutoSwitch { .. }
            | Command::Shutdown
    )
}

/// Порт maintenance-переходов через SCM loop.
///
/// Реализация в сервисном бинарнике отправляет pause/resume в
/// `adpi_win::service::ControlHandle`, поэтому `SetServiceStatus` и
/// `ServiceHost` меняются одним `LifecycleDriver`.
pub trait MaintenanceControl: Send + Sync {
    /// Включает maintenance direct mode.
    fn pause(&self) -> Result<(), String>;
    /// Выключает maintenance direct mode.
    fn resume(&self) -> Result<(), String>;
}

/// Текущее состояние прикреплённого data path.
///
/// Слой сервиса не использует WinDivert напрямую: он видит только этот
/// контрольный порт. Реальная реализация — `DataPathControl`; тесты
/// подставляют fake, который не открывает ни модуля, ни handle.
pub trait DataPathStatus: Send + Sync {
    /// Возвращает true, когда data path необратимо деградировал.
    fn is_failed(&self) -> bool;
    /// Возвращает true, пока handle принимает пакеты.
    fn is_open(&self) -> bool;
    /// Возвращает true в maintenance direct mode.
    fn is_paused(&self) -> bool;
    /// Возвращает первый результат закрытия, пока handle ещё открыт — None.
    fn close_outcome(&self) -> Option<CloseOutcome>;
    /// Включает maintenance direct mode.
    fn pause(&self) -> Result<(), String>;
    /// Выключает maintenance direct mode.
    fn resume(&self) -> Result<(), String>;
    /// Закрывает handle без ожидания packet thread.
    fn close(&self) -> CloseOutcome;

    /// Возвращает true, пока выполняется нормальное закрытие handle.
    ///
    /// `is_open` становится false в начале close, а outcome записывается
    /// только после его завершения; этот флаг убирает ложный fatal в окне.
    fn is_closing(&self) -> bool {
        false
    }

    /// Возвращает true, когда adapter закрыл handle вне DataPathState.
    fn is_self_closed(&self) -> bool {
        false
    }

    /// Возвращает правила, которые активный RuntimePolicy оставил direct.
    ///
    /// Непустой список означает, что snapshot применён не полностью: такие
    /// правила не представлены в selector и трафик по ним идёт direct.
    fn skipped_rules(&self) -> Vec<String> {
        Vec::new()
    }

    /// Читает версию и skipped rules одной блокировкой control state.
    ///
    /// Fakes without a version return `None`; production `DataPathControl`
    /// returns both fields atomically.
    fn policy_snapshot(&self) -> PolicySnapshot {
        PolicySnapshot {
            version: None,
            skipped_rules: self.skipped_rules(),
            rule_counts: RuleCounts::default(),
        }
    }

    /// Version-only bookkeeping hook for an already active snapshot.
    ///
    /// Policy replacement goes through [`DataPathStatus::replace_policy`];
    /// this setter must not be used as that writer.
    fn set_policy_snapshot_version(&self, _version: Option<u64>) {}

    /// Replaces the live policy snapshot used by the packet thread.
    ///
    /// Production returns only after the packet thread installed the snapshot
    /// or after the bounded acknowledgement wait. Fakes implement the same
    /// contract without a driver. The default refuses the swap so a test
    /// double cannot silently claim that traffic uses a policy it never
    /// received.
    ///
    /// # Errors
    ///
    /// Returns a message when the data path cannot accept a live policy.
    #[cfg(windows)]
    fn replace_policy(
        &self,
        _policy: adpi_win::RuntimePolicy,
        _version: Option<u64>,
    ) -> Result<(), String> {
        Err("this data path has no live policy writer".to_owned())
    }

    /// Returns the last adaptive-selection snapshot, when the data path has one.
    ///
    /// Fake or control-only data paths return None: status must not invent an
    /// active strategy for traffic they never carried.
    fn selection_status(&self) -> Option<SelectionView> {
        None
    }

    /// Returns the full selection snapshot for the paginated export.
    ///
    /// The interactive status stays bounded; the export pages over this
    /// complete value. A control-only data path returns None.
    fn full_selection_status(&self) -> Option<adpi_core::selection::SelectionStatus> {
        None
    }

    /// Enables or disables adaptive outcome recording.
    ///
    /// The default refuses, so a double cannot silently claim to have enabled
    /// adaptation it does not implement.
    fn set_auto_switch(&self, _enabled: bool) -> Result<(), String> {
        Err("this data path has no adaptive selector".to_owned())
    }
}

#[cfg(windows)]
impl DataPathStatus for DataPathControl {
    fn is_failed(&self) -> bool {
        DataPathControl::is_failed(self)
    }

    fn is_open(&self) -> bool {
        DataPathControl::is_open(self)
    }

    fn is_paused(&self) -> bool {
        DataPathControl::is_paused(self)
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        DataPathControl::close_outcome(self)
    }

    fn pause(&self) -> Result<(), String> {
        DataPathControl::pause(self).map_err(|error| error.to_string())
    }

    fn resume(&self) -> Result<(), String> {
        DataPathControl::resume(self).map_err(|error| error.to_string())
    }

    fn close(&self) -> CloseOutcome {
        DataPathControl::close(self)
    }

    fn is_closing(&self) -> bool {
        DataPathControl::is_closing(self)
    }

    fn is_self_closed(&self) -> bool {
        DataPathControl::is_self_closed(self)
    }

    fn skipped_rules(&self) -> Vec<String> {
        self.policy_snapshot().skipped_rules
    }

    fn policy_snapshot(&self) -> PolicySnapshot {
        DataPathControl::policy_snapshot(self)
    }

    fn set_policy_snapshot_version(&self, version: Option<u64>) {
        DataPathControl::set_policy_snapshot_version(self, version);
    }

    fn replace_policy(
        &self,
        policy: adpi_win::RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), String> {
        DataPathControl::replace_policy(self, policy, version).map_err(|error| error.to_string())
    }

    fn selection_status(&self) -> Option<SelectionView> {
        let selection = DataPathControl::selection_status(self);
        let now = selection.now;
        let mut view = SelectionView::new(
            selection.auto_switch,
            selection
                .domains
                .into_iter()
                .map(|domain| domain_selection_view(domain, now))
                .collect(),
        );
        view.traffic_losses = selection
            .traffic_losses
            .into_iter()
            .map(|(reason, count)| TrafficLossView {
                reason: reason.label().to_owned(),
                count,
            })
            .collect();
        Some(view)
    }

    fn full_selection_status(&self) -> Option<adpi_core::selection::SelectionStatus> {
        Some(DataPathControl::selection_status(self))
    }

    fn set_auto_switch(&self, enabled: bool) -> Result<(), String> {
        DataPathControl::set_auto_switch(self, enabled).map_err(|error| error.to_string())
    }
}

/// Maps one core selection row into the IPC view.
fn domain_selection_view(
    domain: adpi_core::selection::DomainSelection,
    now: Duration,
) -> DomainSelectionView {
    DomainSelectionView {
        domain: domain.domain.as_str().to_owned(),
        ipv4: domain.ipv4.map(|ip| ip.to_string()),
        active_strategy: domain
            .active_strategy
            .map(|strategy| strategy.as_str().to_owned()),
        last_switch_reason: domain
            .last_switch_reason
            .map(|reason| reason.label().to_owned()),
        switches: domain.switches,
        probe_attempts: domain.probe_attempts,
        probe_budget_remaining: domain.probe_budget_remaining,
        quarantined: domain
            .quarantined
            .into_iter()
            .map(|(strategy, remaining)| QuarantinedStrategyView {
                strategy: strategy.as_str().to_owned(),
                remaining_seconds: remaining.as_secs(),
            })
            .collect(),
        last_probe_outcome: domain.last_probe_outcome.label().to_owned(),
        would_switch: domain.would_switch.map(|would| WouldSwitchView {
            candidate: would.candidate.as_str().to_owned(),
            reason: would.reason.label().to_owned(),
            evidence: would.evidence.to_owned(),
            budget_remaining: would.budget_remaining,
            age_seconds: now.saturating_sub(would.at).as_secs(),
        }),
        strategies: domain
            .strategies
            .into_iter()
            .map(|entry| StrategySelectionView {
                strategy: entry.strategy.as_str().to_owned(),
                attempts: entry.attempts,
                successes: entry.successes,
                success_ppm: entry.success_ppm,
                ttfb_micros: entry.ttfb_micros,
            })
            .collect(),
        strategies_truncated: domain.strategies_truncated,
        traffic: domain
            .traffic
            .attribution
            .map(|attribution| DomainTrafficView {
                attribution: attribution.label().to_owned(),
                client_packets: domain.traffic.client_packets,
                client_bytes_after_hello: domain.traffic.client_bytes_after_hello,
                server_packets: domain.traffic.server_packets,
                server_bytes_after_hello: domain.traffic.server_bytes_after_hello,
                saturated: domain.traffic.saturated,
            }),
        traffic_losses: domain
            .traffic_losses
            .into_iter()
            .map(|(reason, count)| TrafficLossView {
                reason: reason.label().to_owned(),
                count,
            })
            .collect(),
    }
}

/// Владелец packet thread, который сервис обязан остановить до Stopped.
///
/// `DataPath::stop` закрывает handle, дожидается packet thread и только потом
/// освобождает загруженный модуль. Сервис хранит владельца рядом с control,
/// поэтому stop не может сообщить Stopped, пока поток не joined.
pub trait DataPathOwner: Send {
    /// Возвращает разделяемый контрольный порт того же data path.
    fn status(&self) -> Arc<dyn DataPathStatus>;
    /// Закрывает handle и присоединяет packet thread.
    fn stop(&mut self);
}

#[cfg(windows)]
impl<L: Send + 'static> DataPathOwner for DataPath<L> {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(DataPath::control(self))
    }

    fn stop(&mut self) {
        DataPath::stop(self);
    }
}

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
    /// Включает или выключает автоматическую запись handshake-исходов.
    fn auto_switch(&self, enabled: bool) -> AppResult;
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

/// Maximum validation issues quoted in one IPC error message.
const CONFIG_ERROR_MAX_ISSUES: usize = 16;

/// Maps a candidate-apply failure to the IPC error contract.
///
/// A lock or a concurrently replaced snapshot is an environment condition,
/// not an invalid candidate, so each keeps its own code. A validation failure
/// stays invalid_config, but its issues survive the boundary instead of a
/// generic message.
fn config_apply_error(failure: &ConfigError) -> ErrorPayload {
    match failure {
        ConfigError::Io { .. } => error(
            "config_unreadable",
            "configuration storage could not be accessed",
        ),
        ConfigError::Locked { .. } => error(
            "config_locked",
            "configuration is locked by another process; retry after it finishes or remove the stale lock",
        ),
        ConfigError::StaleState {
            expected_version,
            message,
            ..
        } => error(
            "config_stale",
            format!(
                "configuration snapshot changed outside this service (expected version {expected_version}): {message}"
            ),
        ),
        ConfigError::Validation(problems) => {
            let issues = problems.issues();
            let mut message =
                format!("configuration validation failed: {} problem(s)", issues.len());
            for issue in issues.iter().take(CONFIG_ERROR_MAX_ISSUES) {
                message.push_str(&format!("; {}: {}", issue.field(), issue.message()));
            }
            if issues.len() > CONFIG_ERROR_MAX_ISSUES {
                message.push_str(&format!(
                    "; ... {} more",
                    issues.len() - CONFIG_ERROR_MAX_ISSUES
                ));
            }
            error("invalid_config", message)
        }
        _ => error(
            "invalid_config",
            "configuration candidate could not be applied",
        ),
    }
}

/// Канонизирует домен или wildcard тем же правилом, что и config-файлы.
///
/// Список доменов и работающий pipeline обязаны сравнивать одинаковые ключи,
/// поэтому exact-домен и ведущий wildcard ("*.suffix") проходят через
/// `canonical_domain_pattern`, а не через строгий `DomainName::parse`.
fn canonical_domain(value: &str) -> Result<String, ErrorPayload> {
    canonical_domain_pattern(value).map_err(|message| error("invalid_domain", message))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Возвращает монотонную версию активного снимка store.
#[must_use]
pub fn config_version(store: &impl ConfigStore) -> u64 {
    store.current_version().get()
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn canonical_config_directory(path: &str) -> Result<PathBuf, ErrorPayload> {
    let supplied = Path::new(path);
    adpi_config::schema::validate_local_config_path(supplied).map_err(|_| {
        error(
            "invalid_config",
            "config apply path must be a local directory without UNC or reparse points",
        )
    })?;
    let metadata = fs::symlink_metadata(supplied).map_err(|_| {
        error(
            "config_unreadable",
            "configuration directory cannot be accessed",
        )
    })?;
    if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
        return Err(error(
            "invalid_config",
            "config apply path must be a regular directory without reparse points",
        ));
    }

    let canonical = fs::canonicalize(supplied).map_err(|_| {
        error(
            "config_unreadable",
            "configuration directory cannot be accessed",
        )
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|_| {
        error(
            "config_unreadable",
            "configuration directory cannot be accessed",
        )
    })?;
    if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
        return Err(error(
            "invalid_config",
            "config apply path must be a regular directory without reparse points",
        ));
    }
    Ok(canonical)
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
        ProtocolError::InvalidCommandShape(_) => "invalid_request",
        ProtocolError::LimitExceeded { .. } => "limit_exceeded",
        ProtocolError::FrameTooLarge { .. } => "frame_too_large",
        ProtocolError::RequestIdMismatch { .. } => "request_mismatch",
        ProtocolError::Transport { .. } => "transport",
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
    match response.to_json() {
        Ok(json) if json.len() <= MAX_FRAME_SIZE => json.into_bytes(),
        Ok(_) => error_bytes(
            response.request_id,
            "response_too_large",
            &format!("IPC response exceeds {MAX_FRAME_SIZE} bytes"),
        ),
        Err(_) => error_bytes(
            response.request_id,
            "internal",
            "response serialization failed",
        ),
    }
}

fn peek_request_id(payload: &[u8]) -> Option<u64> {
    serde_json::from_slice::<Value>(payload)
        .ok()?
        .get("request_id")?
        .as_u64()
}

/// Выполняет одну команду с полными правами (локальный CLI и тесты).
#[must_use]
pub fn dispatch(app: &dyn App, request: &Request) -> Response {
    dispatch_for(app, request, Authority::Administrator)
}

/// Выполняет команду с учётом прав IPC-клиента.
///
/// Read-only владелец получает `access_denied` на config apply, мутации
/// доменов, pause, resume и shutdown; сам `App` для запрещённой команды не
/// вызывается.
#[must_use]
pub fn dispatch_for(app: &dyn App, request: &Request, authority: Authority) -> Response {
    if command_requires_admin(&request.command) && !authority.can_mutate() {
        return Response::error(
            request.request_id,
            "access_denied",
            "command requires administrator rights",
        );
    }
    let result = match &request.command {
        Command::Status => app.status(),
        Command::Doctor => app.doctor(),
        Command::Config(command) => app.config(command),
        Command::Domains(command) => app.domains(command),
        Command::Pause => app.pause(),
        Command::Resume => app.resume(),
        Command::AutoSwitch { enabled } => app.auto_switch(*enabled),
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
    dispatch_payload_for(app, payload, Authority::Administrator)
}

/// Как `dispatch_payload`, но с учётом authority клиента.
#[must_use]
pub fn dispatch_payload_for(app: &dyn App, payload: &[u8], authority: Authority) -> Vec<u8> {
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
    response_bytes(&dispatch_for(app, &request, authority))
}

/// Детерминированный fake для тестов диспетчеризации.
#[derive(Debug, Default)]
pub struct FakeApp {
    calls: Mutex<Vec<String>>,
    domains: Mutex<BTreeSet<String>>,
    oversized_status: bool,
}

impl FakeApp {
    /// Создаёт пустой fake.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Возвращает fake, чей status превышает лимит ответного кадра.
    #[must_use]
    pub fn with_oversized_status() -> Self {
        Self {
            oversized_status: true,
            ..Self::default()
        }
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
        json!({
            "domains": domains,
            "count": domains.len(),
            "storage": "memory_only",
            "applied": false,
            "reason": "domain rules are stored in memory; the packet pipeline is not attached in this build"
        })
    }
}

impl App for FakeApp {
    fn status(&self) -> AppResult {
        self.record("status");
        if self.oversized_status {
            return Ok(json!({ "payload": "x".repeat(MAX_FRAME_SIZE + 1) }));
        }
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
            DomainCommand::ListSelection { .. } | DomainCommand::List => {
                self.record("domains_list")
            }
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

    fn auto_switch(&self, enabled: bool) -> AppResult {
        self.record(format!("auto_switch:{enabled}"));
        Ok(json!({
            "auto_switch": enabled,
            "selection": { "auto_switch": enabled, "domains": [] },
        }))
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

    /// Локальный режим не имеет handle к SCM: вызывающий код живёт в самом
    /// сервисном процессе, поэтому реальное состояние — Running. Updater с
    /// таким control-ом обязан отказаться от замены файлов: stop здесь ничего
    /// не останавливает, и следующий query снова вернёт Running.
    fn query_state(&mut self) -> Result<ServiceState, ServiceError> {
        Ok(ServiceState::Running)
    }
}

/// Ошибка прикрепления control-only data path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataPathAttachError {
    /// Уже прикреплён owner с packet thread; заменять его control-only нельзя.
    OwnerAttached,
    /// Сервис уже Running/Paused/Stopping; control-only attach запрещён.
    HostActive,
    /// Сервис уже завершился терминальным data-path сбоем.
    Terminal,
}

impl fmt::Display for DataPathAttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerAttached => f.write_str(
                "a data path owner is already attached; a control-only replacement cannot join its thread",
            ),
            Self::HostActive => f.write_str(
                "the service host is not stopped; attach the owned data path before service_start",
            ),
            Self::Terminal => f.write_str(
                "the data path is terminally failed; the process must terminate",
            ),
        }
    }
}

impl std::error::Error for DataPathAttachError {}

/// Прикреплённый data path: control для status и владелец packet thread.
struct AttachedDataPath {
    status: Arc<dyn DataPathStatus>,
    owner: Option<Box<dyn DataPathOwner>>,
    /// Версия config store, из которой построен активный policy snapshot.
    snapshot_version: Option<u64>,
    /// Sticky fatal state, including a watchdog close without an outcome.
    fatal: bool,
    /// True after stop released the loader (a non-Failed close).
    loader_released: bool,
    /// Diagnostic attachment without a packet-thread owner (tests only).
    control_only: bool,
}

/// Снимок состояния прикреплённого data path для status.
struct PipelineReport {
    pipeline: &'static str,
    windivert: &'static str,
    applied: bool,
    fatal: bool,
    snapshot_version: Option<u64>,
    skipped_rules: Vec<String>,
    rule_counts: RuleCounts,
    selection: Option<SelectionView>,
}

/// Maximum domain rows returned in a status/doctor selection snapshot.
pub const SELECTION_STATUS_MAX_DOMAINS: usize = 64;
/// Soft byte budget for the serialized selection domain rows.
pub const SELECTION_STATUS_MAX_BYTES: usize = 16 * 1024;

/// Serialisable selection state for status and doctor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionView {
    /// True, only after an explicit admin auto-switch enable command.
    pub auto_switch: bool,
    /// Active strategy and last switch reason per known domain.
    pub domains: Vec<DomainSelectionView>,
    /// Number of domains before bounding.
    pub total_domains: usize,
    /// True when domain rows were omitted to fit the IPC frame.
    pub truncated: bool,
    /// Global loss reasons that belong to no domain.
    pub traffic_losses: Vec<TrafficLossView>,
}

/// One domain's active strategy, switch reason and probe state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSelectionView {
    /// Canonical domain name, or the `ip-<address>` display label for an IPv4
    /// rule.
    pub domain: String,
    /// IPv4 address when the row was created by a CIDR rule, additive to the
    /// pre-existing `domain` field.
    pub ipv4: Option<String>,
    /// Active strategy; None means direct or not selected yet.
    pub active_strategy: Option<String>,
    /// Machine label of the last adaptive switch reason.
    pub last_switch_reason: Option<String>,
    /// Number of real adaptive switches for this domain state.
    pub switches: u64,
    /// Probes charged against the rolling budget in the current window.
    pub probe_attempts: u32,
    /// Probe budget left in the current window.
    pub probe_budget_remaining: u32,
    /// Strategies currently quarantined by their breaker.
    pub quarantined: Vec<QuarantinedStrategyView>,
    /// Machine label of the last domain probe verdict.
    pub last_probe_outcome: String,
    /// What a real verdict/breaker-driven switch would do, shadow only.
    pub would_switch: Option<WouldSwitchView>,
    /// Per-strategy handshake counters, bounded by the core snapshot.
    pub strategies: Vec<StrategySelectionView>,
    /// True when the per-domain strategy list was truncated.
    pub strategies_truncated: bool,
    /// Post-hello traffic summary, when the packet thread observed any.
    pub traffic: Option<DomainTrafficView>,
    /// Loss reasons of the matching traffic cells, never mixed into bytes.
    pub traffic_losses: Vec<TrafficLossView>,
}

/// One loss reason with its tally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficLossView {
    /// Stable machine label of the reason.
    pub reason: String,
    /// Number of events with that reason.
    pub count: u64,
}

/// One identity row of the paginated selection export.
#[derive(Default)]
struct ExportRow {
    configured: bool,
    observed: bool,
    view: Option<DomainSelectionView>,
}

impl ExportRow {
    fn to_json(&self, domain: &str, ipv4: &Option<String>) -> Value {
        let mut value = match &self.view {
            Some(view) => view.to_json(),
            None => json!({
                "domain": domain,
                "ipv4": ipv4,
                "active_strategy": null,
                "last_switch_reason": null,
                "switches": 0,
                "probe_attempts": 0,
                "probe_budget_remaining": 0,
                "quarantined": [],
                "last_probe_outcome": "none",
                "would_switch": null,
                "strategies": [],
                "strategies_truncated": false,
                "traffic": null,
                "traffic_losses": [],
            }),
        };
        value["configured"] = json!(self.configured);
        value["observed"] = json!(self.observed);
        value
    }
}

/// One domain's measured post-hello traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainTrafficView {
    /// "attributed" or the reason why the counters are unknown.
    pub attribution: String,
    /// Outbound data packets after the ServerHello.
    pub client_packets: u64,
    /// Outbound payload bytes after the ServerHello.
    pub client_bytes_after_hello: u64,
    /// Inbound data packets after the ServerHello.
    pub server_packets: u64,
    /// Inbound payload bytes after the ServerHello.
    pub server_bytes_after_hello: u64,
    /// True when a counter was clamped at u64::MAX.
    pub saturated: bool,
}

/// Shadow projection of a switch that would have been applied.
///
/// Nothing here changes packet behaviour: the fields describe the candidate,
/// why the current strategy is blocked, and how much switch budget was left
/// when the projection was computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WouldSwitchView {
    /// Candidate the failover would pick, in configuration order.
    pub candidate: String,
    /// Machine label of the blocker: "verdict" or "breaker".
    pub reason: String,
    /// Evidence label, such as "tls_failing", "throttled" or "breaker".
    pub evidence: String,
    /// Switch budget left in the window at projection time.
    pub budget_remaining: u32,
    /// Seconds between the projection and the status snapshot.
    pub age_seconds: u64,
}

/// Handshake counters for one strategy of one domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrategySelectionView {
    /// Strategy id.
    pub strategy: String,
    /// Recorded handshake attempts.
    pub attempts: u64,
    /// Successful handshake attempts.
    pub successes: u64,
    /// Success rate in parts-per-million; None before the first attempt.
    pub success_ppm: Option<u32>,
    /// EWMA handshake latency in microseconds; None before the first attempt.
    pub ttfb_micros: Option<u64>,
}

impl DomainSelectionView {
    /// Renders this row as the stable status/export JSON shape.
    fn to_json(&self) -> Value {
        json!({
            "domain": self.domain,
            "ipv4": self.ipv4,
            "active_strategy": self.active_strategy,
            "last_switch_reason": self.last_switch_reason,
            "switches": self.switches,
            "probe_attempts": self.probe_attempts,
            "probe_budget_remaining": self.probe_budget_remaining,
            "quarantined": self
                .quarantined
                .iter()
                .map(|entry| json!({
                    "strategy": entry.strategy,
                    "remaining_seconds": entry.remaining_seconds,
                }))
                .collect::<Vec<_>>(),
            "last_probe_outcome": self.last_probe_outcome,
            "would_switch": self.would_switch.as_ref().map(|would| json!({
                "candidate": would.candidate,
                "reason": would.reason,
                "evidence": would.evidence,
                "budget_remaining": would.budget_remaining,
                "age_seconds": would.age_seconds,
            })),
            "strategies": self
                .strategies
                .iter()
                .map(|entry| json!({
                    "strategy": entry.strategy,
                    "attempts": entry.attempts,
                    "successes": entry.successes,
                    "success_ppm": entry.success_ppm,
                    "ttfb_micros": entry.ttfb_micros,
                }))
                .collect::<Vec<_>>(),
            "strategies_truncated": self.strategies_truncated,
            "traffic": self.traffic.as_ref().map(|traffic| json!({
                "attribution": traffic.attribution,
                "client_packets": traffic.client_packets,
                "client_bytes_after_hello": traffic.client_bytes_after_hello,
                "server_packets": traffic.server_packets,
                "server_bytes_after_hello": traffic.server_bytes_after_hello,
                "saturated": traffic.saturated,
            })),
            "traffic_losses": self
                .traffic_losses
                .iter()
                .map(|loss| json!({ "reason": loss.reason, "count": loss.count }))
                .collect::<Vec<_>>(),
        })
    }
}

/// One quarantined strategy and the remaining cooldown in whole seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedStrategyView {
    /// Quarantined strategy id.
    pub strategy: String,
    /// Remaining cooldown, rounded down to whole seconds.
    pub remaining_seconds: u64,
}

impl SelectionView {
    /// Builds a view that knows the unbounded total.
    pub fn new(auto_switch: bool, domains: Vec<DomainSelectionView>) -> Self {
        let total_domains = domains.len();
        Self {
            auto_switch,
            domains,
            total_domains,
            truncated: false,
            traffic_losses: Vec::new(),
        }
    }

    /// Bounds domain rows by count and approximate serialized bytes.
    ///
    /// The 64 KiB IPC frame must never be filled by selection diagnostics. The
    /// caller keeps the total and a truncated flag, so operators can tell that
    /// the list is partial instead of seeing a schema error.
    fn bounded(mut self) -> Self {
        let total = self.domains.len();
        self.total_domains = total;
        self.truncated = false;
        let mut kept = Vec::new();
        let mut used = 0_usize;
        for domain in self.domains.drain(..) {
            let cost = domain.domain.len()
                + domain.ipv4.as_deref().map_or(0, str::len)
                + domain.active_strategy.as_deref().map_or(0, str::len)
                + domain.last_switch_reason.as_deref().map_or(0, str::len)
                + domain.last_probe_outcome.len()
                + domain
                    .quarantined
                    .iter()
                    .map(|entry| entry.strategy.len() + 48)
                    .sum::<usize>()
                + domain.would_switch.as_ref().map_or(0, |would| {
                    // Ключи и кавычки самого объекта плюс два числовых поля:
                    // 64 байта недооценивали вклад строки в 16 КиБ бюджет.
                    would.candidate.len() + would.reason.len() + would.evidence.len() + 192
                })
                + domain
                    .strategies
                    .iter()
                    .map(|entry| entry.strategy.len() + 64)
                    .sum::<usize>()
                // Traffic is deliberately not part of the cost: adding it
                // must never reduce the visible domains. Its fixed shape
                // stays well inside the hard IPC frame bound.
                + 96;
            if kept.len() >= SELECTION_STATUS_MAX_DOMAINS
                || used.saturating_add(cost) > SELECTION_STATUS_MAX_BYTES
            {
                self.truncated = true;
                break;
            }
            used += cost;
            kept.push(domain);
        }
        self.domains = kept;
        self
    }

    /// Renders the selection snapshot as the stable status/doctor JSON shape.
    fn to_json(&self) -> Value {
        json!({
            "auto_switch": self.auto_switch,
            "domains": self
                .domains
                .iter()
                .map(DomainSelectionView::to_json)
                .collect::<Vec<_>>(),
            "total_domains": self.total_domains,
            "truncated": self.truncated,
            "traffic_losses": self
                .traffic_losses
                .iter()
                .map(|loss| json!({ "reason": loss.reason, "count": loss.count }))
                .collect::<Vec<_>>(),
        })
    }

    /// Renders only the admin confirmation summary, never the domain list.
    ///
    /// The empty list is a deliberate omission, not truncation: truncated stays
    /// false and details_omitted says why the list is empty. Reporting
    /// truncated=true here would claim data was cut for size when the caller
    /// never asked for the details.
    fn summary_json(&self) -> Value {
        json!({
            "auto_switch": self.auto_switch,
            "domains": [],
            "total_domains": self.total_domains,
            "truncated": false,
            "details_omitted": self.total_domains > 0,
        })
    }
}

/// Maximum skipped-rule entries rendered into one IPC response.
///
/// The rule set stays complete in the runtime; only the diagnostics are
/// capped so a large rule set cannot push status or domains list past
/// MAX_FRAME_SIZE into a permanent response_too_large.
pub const SKIPPED_RULES_MAX_ENTRIES: usize = 32;
/// Soft byte budget for rendered skipped-rule entries.
pub const SKIPPED_RULES_MAX_BYTES: usize = 8 * 1024;
/// Maximum domain entries rendered into one domains list response.
pub const DOMAINS_LIST_MAX_ENTRIES: usize = 512;
/// Soft byte budget for the rendered domains list.
pub const DOMAINS_LIST_MAX_BYTES: usize = 16 * 1024;
/// Soft byte budget for one page of the selection export.
pub const SELECTION_EXPORT_MAX_BYTES: usize = 16 * 1024;

/// Bounded rendering of one diagnostic string list.
///
/// The total and the truncation flag are always reported next to the kept
/// entries, so a caller can tell a short list from a capped one and never
/// mistakes truncation for an empty rule set.
struct BoundedList {
    items: Vec<String>,
    total: usize,
    truncated: bool,
}

impl BoundedList {
    fn new(items: impl IntoIterator<Item = String>, max_entries: usize, max_bytes: usize) -> Self {
        let mut kept = Vec::new();
        let mut total = 0_usize;
        let mut used = 0_usize;
        let mut full = false;
        for item in items {
            total += 1;
            // Quotes, comma and the array overhead keep the estimate honest.
            let cost = item.len() + 4;
            if !full && kept.len() < max_entries && used.saturating_add(cost) <= max_bytes {
                used += cost;
                kept.push(item);
            } else {
                full = true;
            }
        }
        Self {
            truncated: kept.len() < total,
            items: kept,
            total,
        }
    }

    fn skipped_rules(items: impl IntoIterator<Item = String>) -> Self {
        Self::new(items, SKIPPED_RULES_MAX_ENTRIES, SKIPPED_RULES_MAX_BYTES)
    }

    fn domains(items: impl IntoIterator<Item = String>) -> Self {
        Self::new(items, DOMAINS_LIST_MAX_ENTRIES, DOMAINS_LIST_MAX_BYTES)
    }

    /// Suffix for prose fields such as the domains reason.
    fn marker(&self) -> String {
        if self.truncated {
            format!(" ... ({} of {} shown)", self.items.len(), self.total)
        } else {
            String::new()
        }
    }
}

/// Единый fatal predicate для status, startup и stop.
///
/// Adapter может закрыть handle из watchdog до записи close outcome, поэтому
/// закрытый handle без outcome тоже fatal. Outcome перечитывается после
/// `!is_open()`: нормальный close, записанный между чтениями, не должен
/// выглядеть fatal.
fn data_path_fatal(status: &dyn DataPathStatus) -> bool {
    if status.is_failed() || status.is_self_closed() {
        return true;
    }
    let outcome = status.close_outcome();
    if outcome.is_some_and(CloseOutcome::is_failed) {
        return true;
    }
    if outcome.is_some() || status.is_open() || status.is_closing() {
        return false;
    }
    // Re-read after `!is_open()`: a normal close may have recorded its outcome
    // or entered the closing state between reads.
    let outcome = status.close_outcome();
    if let Some(outcome) = outcome {
        return outcome.is_failed();
    }
    !status.is_closing()
}

/// Реализация `App` для сервисного процесса.
pub struct ServiceApp {
    host: Mutex<ServiceHost<LocalControl>>,
    data_path: Mutex<Option<AttachedDataPath>>,
    /// Serializes config apply from store write through live install/response.
    ///
    /// Without one gate, two concurrent candidates can interleave store
    /// versions and policy publications, so a request can report another
    /// request's installed snapshot or leave an older policy live.
    config_apply: Mutex<()>,
    /// Sticky terminal failure; reattach/start must never clear it.
    terminal_fatal: AtomicBool,
    maintenance: Mutex<Option<Arc<dyn MaintenanceControl>>>,
    domains: Mutex<BTreeSet<String>>,
    config_store: Option<Arc<FileConfigStore>>,
    /// Cached directory fingerprint updated on store attach and config apply.
    cached_fingerprint: Mutex<Option<u64>>,
    /// Capture settings the open adapter was started with, when one is attached.
    opened_capture: Mutex<Option<CaptureFilterSignature>>,
    started_dns_pin: Mutex<Option<DnsPinSignature>>,
    dns_pin_status: Mutex<Option<DnsPinStatus>>,
    log: Mutex<VecDeque<String>>,
    log_dir: Option<PathBuf>,
    shutdown: ShutdownSignal,
    started: Instant,
    pipe: Option<String>,
    ipc_requests: AtomicUsize,
    metrics: LocalMetrics,
}

/// Capture and queue settings baked into the adapter when it opens.
///
/// The adapter builds its WinDivert filter and queue length once. A config
/// apply can publish a new policy but cannot rebuild capture, so comparing this
/// signature with the candidate tells the operator when only a restart works.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CaptureFilterSignature {
    ipv4: bool,
    ipv6: bool,
    tcp: bool,
    /// Inbound narrowing changes the WinDivert filter text, so a live apply
    /// cannot switch it without a restart.
    narrow_inbound: bool,
    /// Canonical form: the filter builder sorts and deduplicates ports.
    ports: Vec<u16>,
    /// Full QUIC opt-in; the raw udp/quic flags alone widen nothing.
    quic: bool,
    /// Full voice capture; enabling it widens UDP capture to the voice ranges.
    voice: bool,
    /// Configured queue capacity (at least 1); the adapter clamps it to the
    /// driver range when it opens.
    queue_capacity: u32,
}

impl CaptureFilterSignature {
    fn of(service: &ServiceConfig) -> Self {
        let mut ports = service.filter.ports.clone();
        ports.sort_unstable();
        ports.dedup();
        Self {
            ipv4: service.filter.ipv4,
            ipv6: service.filter.ipv6,
            tcp: service.filter.tcp,
            narrow_inbound: service.filter.narrow_inbound,
            ports,
            quic: quic_capture_enabled(service),
            voice: voice_capture_enabled(service),
            queue_capacity: service.queue.capacity.max(1),
        }
    }
}

/// Warning code for a config apply that changed capture-only settings.
pub const CAPTURE_FILTER_RESTART_REQUIRED: &str = "capture.restart_required";

/// Warning code for a config apply that changed the hosts-pin section.
///
/// The pin thread runs from the startup snapshot, so a live apply cannot
/// repoint it: without a restart it keeps checking and rewriting the old
/// mapping.
pub const DNS_PIN_RESTART_REQUIRED: &str = "dns_pin.restart_required";

/// Last completed hosts-pin pass, published in status.
///
/// The pin thread runs off the control path and has no other observable
/// state: without this view an operator cannot tell a failed lookup from an
/// untouched hosts file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsPinStatus {
    enabled: bool,
    hosts: Vec<String>,
    refresh_seconds: u32,
    auto: bool,
    verify: bool,
    static_hosts: std::collections::BTreeMap<String, String>,
    checked: usize,
    pinned: usize,
    failed: usize,
    changed: bool,
    at_unix: u64,
}

impl DnsPinStatus {
    fn to_json(&self) -> Value {
        let mode = if !self.enabled {
            "disabled"
        } else if self.refresh_seconds > 0 {
            "periodic"
        } else {
            "one_shot"
        };
        json!({
            "enabled": self.enabled,
            "mode": mode,
            "hosts": self.hosts,
            "refresh_seconds": self.refresh_seconds,
            "auto": self.auto,
            "verify": self.verify,
            "static_hosts": self.static_hosts,
            "last": {
                "checked": self.checked,
                "pinned": self.pinned,
                "failed": self.failed,
                "changed": self.changed,
                "at_unix": self.at_unix,
            },
        })
    }
}

/// Hosts-pin settings baked into the running pin thread.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsPinSignature {
    enabled: bool,
    /// Canonical form: the order in the document does not change behaviour.
    hosts: Vec<String>,
    refresh_seconds: u32,
    auto: bool,
    verify: bool,
    /// Explicit mappings as text, ordered by name: the service guard forbids
    /// network types in this file, so the address travels as a string.
    static_hosts: std::collections::BTreeMap<String, String>,
    /// Names auto expands to, sorted. Domains-only changes move this list
    /// even when the section itself is untouched.
    auto_hosts: Vec<String>,
}

impl DnsPinSignature {
    fn of(bundle: &ConfigBundle) -> Self {
        let service = &bundle.service;
        let mut hosts = service.dns_pin.hosts.clone();
        hosts.sort_unstable();
        let auto_hosts = if service.dns_pin.enabled && service.dns_pin.auto {
            let mut names =
                crate::dns_pin::effective_config(&service.dns_pin, &bundle.domains).hosts;
            names.sort_unstable();
            names
        } else {
            Vec::new()
        };
        Self {
            enabled: service.dns_pin.enabled,
            hosts,
            refresh_seconds: service.dns_pin.refresh_seconds,
            auto: service.dns_pin.auto,
            verify: service.dns_pin.verify,
            static_hosts: service
                .dns_pin
                .static_hosts
                .iter()
                .map(|(name, address)| (name.clone(), address.to_string()))
                .collect(),
            auto_hosts,
        }
    }
}

impl ServiceApp {
    /// Создаёт остановленный сервис с необязательным именем pipe для Doctor.
    #[must_use]
    pub fn new(pipe: Option<String>) -> Self {
        Self {
            host: Mutex::new(ServiceHost::new(LocalControl::default())),
            data_path: Mutex::new(None),
            config_apply: Mutex::new(()),
            terminal_fatal: AtomicBool::new(false),
            maintenance: Mutex::new(None),
            domains: Mutex::new(BTreeSet::new()),
            config_store: None,
            cached_fingerprint: Mutex::new(None),
            opened_capture: Mutex::new(None),
            started_dns_pin: Mutex::new(None),
            dns_pin_status: Mutex::new(None),
            log: Mutex::new(VecDeque::new()),
            log_dir: None,
            shutdown: ShutdownSignal::new(),
            started: Instant::now(),
            pipe,
            ipc_requests: AtomicUsize::new(0),
            metrics: LocalMetrics::new(),
        }
    }

    /// Подключает SCM-backed maintenance control.
    ///
    /// Вызывается сервисным бинарником до начала IPC-обслуживания. Без него
    /// pause/resume меняют только локальное состояние (тесты и локальный
    /// режим), что честно отражено в статусе.
    pub fn attach_maintenance(&self, control: Arc<dyn MaintenanceControl>) {
        *lock(&self.maintenance) = Some(control);
    }

    fn doctor_with_probes(&self, driver: DriverCheck, conflicts: ConflictReport) -> AppResult {
        let service = match lock(&self.host).state() {
            ServiceState::Running => ServiceCheck::Running,
            ServiceState::Paused => ServiceCheck::Paused,
            ServiceState::Stopped | ServiceState::Stopping => ServiceCheck::Stopped,
        };
        let config = if self.config_store.is_some() {
            ConfigCheck::Valid
        } else {
            ConfigCheck::Unknown
        };
        let pipeline = self.pipeline_report();
        let adapter_observed = pipeline.pipeline == "attached";
        let queue_capacity = self
            .config_store
            .as_ref()
            .map(|store| store.current().service.queue.capacity);
        let fail_open =
            adpi_win::doctor::evaluate_fail_open(service, queue_capacity, adapter_observed);
        let selection = pipeline.selection.map(|view| SelectionCheck {
            auto_switch: view.auto_switch,
            total_domains: view.total_domains,
            truncated: view.truncated,
            domains: view
                .domains
                .into_iter()
                .map(|domain| SelectionDomainCheck {
                    domain: domain.domain,
                    ipv4: domain.ipv4,
                    active_strategy: domain.active_strategy,
                    last_switch_reason: domain.last_switch_reason,
                    switches: domain.switches,
                    probe_attempts: domain.probe_attempts,
                    probe_budget_remaining: domain.probe_budget_remaining,
                    quarantined: domain
                        .quarantined
                        .into_iter()
                        .map(|entry| SelectionQuarantinedCheck {
                            strategy: entry.strategy,
                            remaining_seconds: entry.remaining_seconds,
                        })
                        .collect(),
                    last_probe_outcome: domain.last_probe_outcome,
                })
                .collect(),
        });
        let report = DoctorReport {
            service,
            driver,
            config,
            conflicts,
            fail_open,
            selection,
        };
        serde_json::to_value(report)
            .map_err(|_| error("internal", "doctor report serialization failed"))
    }

    /// Прикрепляет data path вместе с владельцем packet thread.
    ///
    /// Это owner-required production alias: control без owner не может
    /// гарантировать join packet thread и поэтому не принимается публичным
    /// API. Control-only доступен только как doc-hidden seam для тестов.
    ///
    /// # Errors
    ///
    /// Те же, что у [`ServiceApp::attach_owned_data_path`].
    pub fn attach_data_path(
        &self,
        owner: Box<dyn DataPathOwner>,
    ) -> Result<(), DataPathAttachError> {
        self.attach_owned_data_path(owner)
    }

    /// Прикрепляет control-only data path для диагностики и тестов.
    ///
    /// Это seam для проверки правила замены без настоящего owner. Такой path
    /// не может join packet thread: stop помечает его fatal и не публикует
    /// нормальный Stopped. Owner-attached path заменить нельзя.
    ///
    /// # Errors
    ///
    /// Возвращает [`DataPathAttachError::OwnerAttached`], когда прикреплён
    /// owner с packet thread, и [`DataPathAttachError::HostActive`], когда
    /// сервис уже не Stopped.
    #[doc(hidden)]
    pub fn attach_control_only(
        &self,
        status: Arc<dyn DataPathStatus>,
    ) -> Result<(), DataPathAttachError> {
        if self.terminal_fatal.load(Ordering::SeqCst) {
            return Err(DataPathAttachError::Terminal);
        }
        if lock(&self.host).state() != ServiceState::Stopped {
            return Err(DataPathAttachError::HostActive);
        }
        let snapshot_version = self.current_store_version();
        status.set_policy_snapshot_version(snapshot_version);
        let old = {
            let mut guard = lock(&self.data_path);
            if guard
                .as_ref()
                .is_some_and(|attached| attached.owner.is_some())
            {
                return Err(DataPathAttachError::OwnerAttached);
            }
            guard.replace(AttachedDataPath {
                status,
                owner: None,
                snapshot_version,
                fatal: false,
                loader_released: false,
                control_only: true,
            })
        };
        // Only a successful attach replaces the capture identity; a rejected
        // attach must not change what the live adapter was opened with.
        *lock(&self.opened_capture) = None;
        *lock(&self.started_dns_pin) = None;
        if let Some(old) = old {
            old.status.close();
        }
        Ok(())
    }

    /// Прикрепляет data path вместе с владельцем packet thread.
    ///
    /// Владелец остаётся внутри `ServiceApp` до stop: сервис закрывает
    /// handle и joins поток до того, как `ServiceHost` станет Stopped.
    /// Версия снимка берётся из текущего store для тестов и диагностики;
    /// production передаёт версию бандла через
    /// [`ServiceApp::attach_owned_data_path_with_version`].
    ///
    /// # Errors
    ///
    /// Возвращает [`DataPathAttachError::HostActive`], когда сервис уже не
    /// Stopped, и [`DataPathAttachError::OwnerAttached`], когда owner уже
    /// прикреплён.
    pub fn attach_owned_data_path(
        &self,
        owner: Box<dyn DataPathOwner>,
    ) -> Result<(), DataPathAttachError> {
        let snapshot_version = self.current_store_version();
        self.attach_owned_data_path_with_version(owner, snapshot_version)
    }

    /// Прикрепляет owner с явной версией policy snapshot.
    ///
    /// Production использует этот метод: версия берётся из bundle, по
    /// которому был запущен data path, а не перечитывается из store после
    /// `production::start`.
    ///
    /// # Errors
    ///
    /// Возвращает [`DataPathAttachError::HostActive`], когда сервис уже не
    /// Stopped, и [`DataPathAttachError::OwnerAttached`], когда owner уже
    /// прикреплён.
    pub fn attach_owned_data_path_with_version(
        &self,
        owner: Box<dyn DataPathOwner>,
        snapshot_version: Option<u64>,
    ) -> Result<(), DataPathAttachError> {
        if self.terminal_fatal.load(Ordering::SeqCst) {
            return Err(DataPathAttachError::Terminal);
        }
        if lock(&self.host).state() != ServiceState::Stopped {
            return Err(DataPathAttachError::HostActive);
        }
        let status = owner.status();
        status.set_policy_snapshot_version(snapshot_version);
        let old = {
            let mut guard = lock(&self.data_path);
            if guard
                .as_ref()
                .is_some_and(|attached| attached.owner.is_some())
            {
                return Err(DataPathAttachError::OwnerAttached);
            }
            guard.replace(AttachedDataPath {
                status,
                owner: Some(owner),
                snapshot_version,
                fatal: false,
                loader_released: false,
                control_only: false,
            })
        };
        *lock(&self.opened_capture) = self
            .config_store
            .as_ref()
            .map(|store| CaptureFilterSignature::of(&store.current().service));
        *lock(&self.started_dns_pin) = self
            .config_store
            .as_ref()
            .map(|store| DnsPinSignature::of(&store.current()));
        if let Some(old) = old {
            old.status.close();
        }
        Ok(())
    }

    /// Records the outcome of one hosts-pin pass for status.
    pub fn record_dns_pin_pass(&self, config: &DnsPinConfig, outcome: crate::dns_pin::PinOutcome) {
        // A cancelled pass is not a result; keep the last honest one even if a
        // future caller forgets the check at the call site.
        if outcome.cancelled {
            return;
        }
        *lock(&self.dns_pin_status) = Some(DnsPinStatus {
            enabled: config.enabled,
            hosts: config.hosts.clone(),
            refresh_seconds: config.refresh_seconds,
            auto: config.auto,
            verify: config.verify,
            static_hosts: config
                .static_hosts
                .iter()
                .map(|(name, address)| (name.clone(), address.to_string()))
                .collect(),
            checked: outcome.checked,
            pinned: outcome.pinned,
            failed: outcome.failed,
            changed: outcome.changed,
            at_unix: now_unix(),
        });
    }

    /// Version bookkeeping for an already active snapshot; not a policy swap.
    ///
    /// The live writer is [`DataPathStatus::replace_policy`], which publishes
    /// policy, version and skipped rules atomically and waits for the packet
    /// thread. This method only records the version of the policy that was
    /// attached at startup. `status` reads the deployed values through
    /// [`DataPathStatus::policy_snapshot`]. Returns false when no data path is
    /// attached; the version is never guessed from the store.
    pub fn record_policy_snapshot_version(&self, snapshot_version: Option<u64>) -> bool {
        let status = {
            let guard = lock(&self.data_path);
            let Some(attached) = guard.as_ref() else {
                return false;
            };
            Arc::clone(&attached.status)
        };
        // Lock order: data_path snapshot -> release -> control policy lock.
        // Never hold data_path while taking the control policy lock.
        status.set_policy_snapshot_version(snapshot_version);
        if status.policy_snapshot().version != snapshot_version {
            // The control kept its own (newer or write-once) version. Do not
            // move the service fallback to a version the data path rejected.
            return false;
        }
        let mut guard = lock(&self.data_path);
        let Some(attached) = guard.as_mut() else {
            return false;
        };
        attached.snapshot_version = snapshot_version;
        true
    }

    /// Возвращает control-порт прикреплённого data path без удержания lock.
    ///
    /// Вызывающий не должен держать ServiceApp::data_path во время
    /// replace_policy: control берёт собственный policy lock. Копия Arc
    /// позволяет отпустить data_path до этой операции и не нарушает порядок
    /// блокировок Task 4.
    fn attached_status(&self) -> Option<Arc<dyn DataPathStatus>> {
        lock(&self.data_path)
            .as_ref()
            .map(|attached| Arc::clone(&attached.status))
    }

    /// Обновляет fallback-версию прикреплённого snapshot после swap.
    ///
    /// Основной источник — policy_snapshot; fallback нужен только fake
    /// control, который не отдаёт версию. Lock data_path берётся после
    /// release policy lock, а не наоборот.
    fn record_attached_snapshot_version(&self, snapshot_version: Option<u64>) -> bool {
        let mut guard = lock(&self.data_path);
        let Some(attached) = guard.as_mut() else {
            return false;
        };
        attached.snapshot_version = snapshot_version;
        true
    }

    /// Возвращает true в maintenance direct mode.
    fn maintenance_active(&self) -> bool {
        lock(&self.host).state() == ServiceState::Paused
    }

    /// Возвращает версию store, из которой построен активный snapshot.
    fn current_store_version(&self) -> Option<u64> {
        self.config_store
            .as_ref()
            .map(|store| config_version(store.as_ref()))
    }

    /// Возвращает true, когда прикреплённый data path необратимо деградировал.
    #[must_use]
    pub fn data_path_failed(&self) -> bool {
        self.terminal_fatal.load(Ordering::SeqCst)
            || lock(&self.data_path)
                .as_ref()
                .is_some_and(|attached| attached.fatal || data_path_fatal(attached.status.as_ref()))
    }

    /// Подключает каталог rolling-лога аудита.
    ///
    /// После этого `log_tail` читает тот же файл, в который пишет
    /// [`adpi_win::audit::AuditLogger`], а не отдельный буфер процесса.
    #[must_use]
    pub fn with_log_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.log_dir = Some(directory.into());
        self
    }

    /// Подключает файловое хранилище и загружает его активные domain patterns.
    #[must_use]
    pub fn with_config_store(mut self, store: Arc<FileConfigStore>) -> Self {
        self.replace_domains_from_bundle(&store.current());
        let fp = crate::learned::fingerprint_for_directory(store.directory());
        *lock(&self.cached_fingerprint) = Some(fp);
        self.config_store = Some(store);
        self
    }

    fn replace_domains_from_bundle(&self, bundle: &ConfigBundle) {
        *lock(&self.domains) = bundle
            .domains
            .iter()
            .filter(|rule| rule.action == RuleAction::Allow)
            .map(|rule| rule.pattern.clone())
            .collect();
    }

    /// Возвращает каталог rolling-лога, если он подключён.
    #[must_use]
    pub fn log_dir(&self) -> Option<&Path> {
        self.log_dir.as_deref()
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

    /// Возвращает handle локальных метрик процесса.
    ///
    /// Клоны разделяют состояние с тем снимком, который отдаёт `status`.
    /// `metrics.scope` и `driver_composition` отражают реальный прикреплённый
    /// data path: `driver_composition=true` только пока pipeline attached;
    /// после stop/fatal counters остаются process-local снимком.
    #[must_use]
    pub fn metrics(&self) -> LocalMetrics {
        self.metrics.clone()
    }

    /// Переводит сервис в Running по запросу SCM.
    ///
    /// Fatal data path не даёт опубликовать Running: сервис обязан завершиться.
    pub fn service_start(&self) -> Result<(), ServiceError> {
        if self.data_path_failed() {
            return Err(ServiceError::Control(
                "the data path is fatally degraded; the process must terminate".to_owned(),
            ));
        }
        lock(&self.host).start()?;
        self.record("service started");
        Ok(())
    }

    /// Останавливает сервис по запросу SCM.
    ///
    /// Сначала закрывается handle и присоединяется packet thread, затем
    /// ServiceHost становится Stopped. Если close outcome — Failed, host всё
    /// равно переходит в Stopped, но метод возвращает ошибку: нормальный
    /// Stopped с неизвестным handle не публикуется.
    pub fn service_stop(&self) -> Result<(), ServiceError> {
        let fatal = self.stop_data_path();
        let stopped = lock(&self.host).stop();
        if let Some(message) = fatal {
            self.record(format!("data path fatal: {message}"));
            return Err(ServiceError::Control(message));
        }
        stopped?;
        self.record("service stopped");
        Ok(())
    }

    /// Выполняет терминальную остановку по запросу SCM.
    pub fn service_shutdown(&self) -> Result<(), ServiceError> {
        let fatal = self.stop_data_path();
        let stopped = lock(&self.host).shutdown();
        self.shutdown.request();
        if let Some(message) = fatal {
            self.record(format!("data path fatal: {message}"));
            return Err(ServiceError::Control(message));
        }
        stopped?;
        self.record("service shutdown");
        Ok(())
    }

    /// Включает maintenance direct mode по запросу SCM.
    pub fn service_pause(&self) -> Result<(), ServiceError> {
        let paused = self.pause_data_path()?;
        if let Err(error) = lock(&self.host).pause() {
            if paused {
                let _ = self.resume_data_path();
            }
            return Err(error);
        }
        self.record("maintenance mode enabled");
        Ok(())
    }

    /// Выключает maintenance direct mode по запросу SCM.
    pub fn service_resume(&self) -> Result<(), ServiceError> {
        let resumed = self.resume_data_path()?;
        if let Err(error) = lock(&self.host).resume() {
            if resumed {
                let _ = self.pause_data_path();
            }
            return Err(error);
        }
        self.record("maintenance mode disabled");
        Ok(())
    }

    /// Возвращает снимок состояния data path для status.
    ///
    /// `applied` true только когда открытый data path использует ту же
    /// версию config store, из которой построен его policy snapshot.
    /// Неизвестное состояние handle никогда не выдаётся за attached/Stopped:
    /// fatal=true требует завершения процесса.
    fn pipeline_report(&self) -> PipelineReport {
        self.pipeline_report_with_version(self.current_store_version())
    }

    fn pipeline_report_with_version(&self, store_version: Option<u64>) -> PipelineReport {
        // Lock order: data_path snapshot -> release -> control policy lock.
        // The control lock is never acquired while data_path is held.
        let (status, fallback_version, fatal_latched, loader_released, control_only) = {
            let guard = lock(&self.data_path);
            let Some(attached) = guard.as_ref() else {
                return PipelineReport {
                    pipeline: "not_attached",
                    windivert: "not_loaded",
                    applied: false,
                    fatal: false,
                    snapshot_version: None,
                    skipped_rules: Vec::new(),
                    rule_counts: RuleCounts::default(),
                    selection: None,
                };
            };
            (
                Arc::clone(&attached.status),
                attached.snapshot_version,
                attached.fatal,
                attached.loader_released,
                attached.control_only,
            )
        };
        let status = status.as_ref();
        let selection = status.selection_status().map(SelectionView::bounded);
        let policy = status.policy_snapshot();
        let snapshot_version = policy.version.or(fallback_version);
        let skipped_rules = policy.skipped_rules;
        let rule_counts = policy.rule_counts;
        let windivert = if loader_released {
            "released"
        } else {
            "loaded"
        };
        if fatal_latched {
            return PipelineReport {
                pipeline: "failed",
                windivert,
                applied: false,
                fatal: true,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            };
        }
        if control_only {
            return PipelineReport {
                pipeline: "control_only",
                windivert: "unknown",
                applied: false,
                fatal: false,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            };
        }
        let outcome = status.close_outcome();
        let fatal = data_path_fatal(status);
        if status.is_failed() || status.is_self_closed() {
            return PipelineReport {
                pipeline: "failed",
                windivert,
                applied: false,
                fatal,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            };
        }
        if status.is_closing() && outcome.is_none() && !status.is_open() {
            return PipelineReport {
                pipeline: "closing",
                windivert: "loaded",
                applied: false,
                fatal: false,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            };
        }
        if let Some(outcome) = outcome {
            return if outcome.is_failed() {
                PipelineReport {
                    pipeline: "failed",
                    windivert,
                    applied: false,
                    fatal,
                    snapshot_version,
                    skipped_rules,
                    rule_counts,
                    selection: selection.clone(),
                }
            } else {
                PipelineReport {
                    pipeline: "stopped",
                    windivert,
                    applied: false,
                    fatal,
                    snapshot_version,
                    skipped_rules,
                    rule_counts,
                    selection: selection.clone(),
                }
            };
        }
        if status.is_open() {
            let applied = match (store_version, snapshot_version) {
                (Some(store), Some(snapshot)) => {
                    store == snapshot && skipped_rules.is_empty() && !status.is_paused()
                }
                _ => false,
            };
            PipelineReport {
                pipeline: "attached",
                windivert: "loaded",
                applied,
                fatal,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            }
        } else {
            // A normal close may have recorded its outcome between the reads.
            if let Some(outcome) = status.close_outcome() {
                return if outcome.is_failed() {
                    PipelineReport {
                        pipeline: "failed",
                        windivert,
                        applied: false,
                        fatal,
                        snapshot_version,
                        skipped_rules,
                        rule_counts,
                        selection: selection.clone(),
                    }
                } else {
                    PipelineReport {
                        pipeline: "stopped",
                        windivert,
                        applied: false,
                        fatal,
                        snapshot_version,
                        skipped_rules,
                        rule_counts,
                        selection: selection.clone(),
                    }
                };
            }
            if status.is_closing() {
                return PipelineReport {
                    pipeline: "closing",
                    windivert,
                    applied: false,
                    fatal: false,
                    snapshot_version,
                    skipped_rules,
                    rule_counts,
                    selection: selection.clone(),
                };
            }
            PipelineReport {
                pipeline: "unknown",
                windivert,
                applied: false,
                // Re-read close_outcome is None and the handle is closed
                // without a closing flag: this is a stable fatal state.
                fatal: true,
                snapshot_version,
                skipped_rules,
                rule_counts,
                selection: selection.clone(),
            }
        }
    }

    /// Закрывает data path и присоединяет packet thread.
    ///
    /// Lifecycle вызывает это до остановки IPC, чтобы длинный close не
    /// удерживал сервисный цикл на join IPC-потока.
    #[doc(hidden)]
    pub fn close_data_path(&self) -> Option<String> {
        self.stop_data_path()
    }

    /// Закрывает data path и присоединяет packet thread.
    ///
    /// Возвращает сообщение о fatal close: вызывающий обязан завершить
    /// процесс и не публиковать нормальный Stopped.
    fn stop_data_path(&self) -> Option<String> {
        let mut guard = lock(&self.data_path);
        let attached = guard.as_mut()?;
        // Latch before close: a watchdog may already have closed the handle
        // without recording an outcome. DataPathState::close would then record
        // AlreadyClosed and hide the fatal no-outcome state.
        let fatal_before = data_path_fatal(attached.status.as_ref());
        let control_only = attached.control_only;
        let had_owner = attached.owner.is_some();
        if let Some(mut owner) = attached.owner.take() {
            owner.stop();
        } else {
            attached.status.close();
        }
        self.record("data path stopped");
        if control_only {
            attached.fatal = true;
            self.terminal_fatal.store(true, Ordering::SeqCst);
            return Some(
                "control-only data path has no packet-thread owner; the process must terminate"
                    .to_owned(),
            );
        }
        if had_owner {
            // DataPath::stop releases the loader only for a non-Failed
            // outcome; a Failed close deliberately leaks it.
            attached.loader_released = attached
                .status
                .close_outcome()
                .is_some_and(|outcome| !outcome.is_failed());
        }
        let fatal_after = data_path_fatal(attached.status.as_ref());
        if fatal_before || fatal_after {
            attached.fatal = true;
            self.terminal_fatal.store(true, Ordering::SeqCst);
            Some("the data path close failed; the process must terminate".to_owned())
        } else {
            None
        }
    }

    fn pause_data_path(&self) -> Result<bool, ServiceError> {
        let guard = lock(&self.data_path);
        let Some(attached) = guard.as_ref() else {
            return Ok(false);
        };
        attached
            .status
            .pause()
            .map_err(|message| ServiceError::Control(format!("data path: {message}")))?;
        Ok(true)
    }

    fn resume_data_path(&self) -> Result<bool, ServiceError> {
        let guard = lock(&self.data_path);
        let Some(attached) = guard.as_ref() else {
            return Ok(false);
        };
        attached
            .status
            .resume()
            .map_err(|message| ServiceError::Control(format!("data path: {message}")))?;
        Ok(true)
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

    fn learning_status_json(&self) -> Value {
        match &self.config_store {
            Some(store) => {
                let provenance = store.current().service.effective_learning_provenance();
                let fingerprint = *lock(&self.cached_fingerprint);
                json!({
                    "passive_failover": provenance.effective_passive_failover(),
                    "source": provenance.source_section,
                    "learning_value": provenance.learning_value,
                    "limits_value": provenance.limits_value,
                    "fingerprint": fingerprint,
                })
            }
            None => json!({
                "passive_failover": true,
                "source": "default",
                "learning_value": true,
                "limits_value": null,
                "fingerprint": null,
            }),
        }
    }

    fn status_json(&self) -> Value {
        let paused;
        let state = {
            let host = lock(&self.host);
            paused = host.state() == ServiceState::Paused;
            state_name(host.state())
        };
        let store_version = self.current_store_version();
        let report = self.pipeline_report_with_version(store_version);
        let skipped_rules = BoundedList::skipped_rules(report.skipped_rules);
        let (scope, driver_composition) = metrics_scope(report.pipeline);
        // metrics — счётчики именно этого процесса. scope описывает реальное
        // состояние data path, а не факт былой привязки: после остановки или
        // fatal close composition больше не является живой.
        let mut status = json!({
            "service": "AdaptiveDPI",
            "version": env!("CARGO_PKG_VERSION"),
            "state": state,
            "paused": paused,
            "uptime_secs": self.started.elapsed().as_secs(),
            "domains": lock(&self.domains).len(),
            "ipc_requests": self.ipc_requests.load(Ordering::Relaxed),
            "pipe": self.pipe,
            "windivert": report.windivert,
            "pipeline": report.pipeline,
            "applied": report.applied && !paused,
            "fatal": report.fatal,
            "pipeline_version": report.snapshot_version,
            "skipped_rules": skipped_rules.items,
            "skipped_rules_total": skipped_rules.total,
            "skipped_rules_truncated": skipped_rules.truncated,
            "rule_counts": rule_counts_json(report.rule_counts),
            "selection": report.selection.as_ref().map(SelectionView::to_json),
            "learning": self.learning_status_json(),
            "metrics": {
                "scope": scope,
                "driver_composition": driver_composition,
                "snapshot": self.metrics.snapshot(),
            },
        });
        if self.config_store.is_some() {
            status["config"] = json!({
                "storage": "file",
                "version": store_version,
            });
        }
        // Clone into its own statement: a guard created in an if-let
        // scrutinee lives until the end of the body and would make the pin
        // thread wait for this serialisation.
        let pin = lock(&self.dns_pin_status).clone();
        if let Some(pin) = pin {
            status["dns_pin"] = pin.to_json();
        }
        status
    }

    fn domains_json(&self) -> Value {
        let domains = BoundedList::domains(lock(&self.domains).iter().cloned());
        // The attached pipeline uses one installed policy snapshot. A config
        // apply publishes a new snapshot, but status only reports it applied
        // once the packet thread has installed it.
        let report = self.pipeline_report();
        let paused = self.maintenance_active();
        let applied = self.config_store.is_some() && report.applied && !paused;
        let skipped_rules = BoundedList::skipped_rules(report.skipped_rules);
        let rule_counts = report.rule_counts;
        let (storage, reason) = if self.config_store.is_some() {
            if paused {
                (
                    "config_store",
                    "the service is in maintenance direct mode; domain rules are not applied to traffic until maintenance ends",
                )
            } else if skipped_rules.total > 0 {
                (
                    "config_store",
                    "some domain rules stay direct because the active policy snapshot cannot represent them",
                )
            } else if applied {
                (
                    "config_store",
                    "domain rules match the active policy snapshot used by the attached packet pipeline",
                )
            } else if report.pipeline == "attached" {
                (
                    "config_store",
                    "domain rules are stored in the configuration store; changes after the active policy snapshot are not applied until that snapshot is replaced",
                )
            } else {
                (
                    "config_store",
                    "domain rules are stored in the configuration store; no live packet pipeline is using them",
                )
            }
        } else {
            (
                "memory_only",
                "domain rules are stored in memory; they are not part of the active packet pipeline policy snapshot and are not applied to traffic",
            )
        };
        let reason = if skipped_rules.total == 0 {
            reason.to_owned()
        } else {
            format!(
                "{reason}. Skipped rules: {}{}",
                skipped_rules.items.join("; "),
                skipped_rules.marker()
            )
        };
        json!({
            "domains": domains.items,
            "count": domains.total,
            "domains_truncated": domains.truncated,
            "storage": storage,
            "applied": applied,
            "skipped_rules": skipped_rules.items,
            "skipped_rules_total": skipped_rules.total,
            "skipped_rules_truncated": skipped_rules.truncated,
            "rule_counts": rule_counts_json(rule_counts),
            "reason": reason
        })
    }

    /// Paginated full selection export with traffic.
    ///
    /// The interactive status stays bounded; this view lists every configured
    /// rule and every observed RuleKey, one `(domain, ipv4)` identity per row,
    /// and pages by the same soft byte budget as the status view.
    fn selection_export(&self, offset: u32, limit: u32) -> AppResult {
        let report = self.pipeline_report();
        let status = self
            .attached_status()
            .and_then(|status| status.full_selection_status());
        let configured = lock(&self.domains).clone();
        let configured_count = configured.len();
        let mut rows: BTreeMap<(String, Option<String>), ExportRow> = BTreeMap::new();
        for domain in configured {
            rows.entry((domain, None)).or_default().configured = true;
        }
        let now = status.as_ref().map_or(Duration::ZERO, |status| status.now);
        if let Some(status) = &status {
            for domain in &status.domains {
                let identity = (
                    domain.domain.as_str().to_owned(),
                    domain.ipv4.map(|ip| ip.to_string()),
                );
                let row = rows.entry(identity).or_default();
                row.observed = true;
                row.view = Some(domain_selection_view(domain.clone(), now));
            }
        }
        let total = rows.len();
        let offset_index = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit_index = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut entries = Vec::new();
        let mut used = 0_usize;
        for ((domain, ipv4), row) in rows.iter().skip(offset_index).take(limit_index) {
            let value = row.to_json(domain, ipv4);
            let cost = serde_json::to_string(&value).map_or(0, |text| text.len());
            // At least one row per page so paging always advances.
            if !entries.is_empty() && used.saturating_add(cost) > SELECTION_EXPORT_MAX_BYTES {
                break;
            }
            used = used.saturating_add(cost);
            entries.push(value);
        }
        let returned = entries.len();
        let next = offset_index.saturating_add(returned);
        let next_offset = (next < total).then(|| u32::try_from(next).unwrap_or(u32::MAX));
        let auto_switch = status.as_ref().is_some_and(|status| status.auto_switch);
        let traffic_losses = status.as_ref().map_or_else(Vec::new, |status| {
            status
                .traffic_losses
                .iter()
                .map(|(reason, count)| TrafficLossView {
                    reason: reason.label().to_owned(),
                    count: *count,
                })
                .collect()
        });
        let mut rules = rule_counts_json(report.rule_counts);
        rules["configured"] = json!(configured_count);
        rules["applied"] = json!(report.applied);
        rules["skipped"] = json!(report.skipped_rules.len());
        Ok(json!({
            "selection": { "attached": status.is_some(), "auto_switch": auto_switch },
            "offset": offset,
            "limit": limit,
            "total": total,
            "returned": returned,
            "next_offset": next_offset,
            "auto_switch": auto_switch,
            "pipeline": report.pipeline,
            "config_version": report.snapshot_version,
            "rules": rules,
            "traffic_losses": traffic_losses
                .iter()
                .map(|loss| json!({ "reason": loss.reason, "count": loss.count }))
                .collect::<Vec<_>>(),
            "entries": entries,
            "unavailable": [
                "switch_history",
                "verdict_history",
                "last_probe_time",
                "cpu",
                "rst_origin",
            ],
        }))
    }
    fn lifecycle_error(failure: ServiceError) -> ErrorPayload {
        error("service_state", failure.to_string())
    }

    fn status_with_maintenance(&self, scope: &str) -> Value {
        let mut status = self.status_json();
        status["maintenance_scope"] = Value::String(scope.to_owned());
        status
    }
}

/// Возвращает Unix-миллисекунды из строки `t=<secs> message`.
fn memory_timestamp(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("t=")?;
    let (seconds, _) = rest.split_once(' ')?;
    seconds
        .parse::<u64>()
        .ok()
        .map(|value| value.saturating_mul(1_000))
}

/// Возвращает `timestamp_ms` из JSON-строки аудита, если она целая.
fn json_timestamp(line: &str) -> Option<u64> {
    serde_json::from_str::<Value>(line)
        .ok()?
        .get("timestamp_ms")?
        .as_u64()
}

/// Renders applied rule counts in the stable status/domains shape.
fn rule_counts_json(counts: RuleCounts) -> Value {
    json!({
        "exact": counts.exact,
        "suffix": counts.suffix,
        "ipv4": counts.ipv4,
    })
}

fn state_name(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "stopped",
        ServiceState::Running => "running",
        ServiceState::Paused => "paused",
        ServiceState::Stopping => "stopping",
    }
}

/// Возвращает scope и признак живой driver-композиции для metrics.
///
/// Scope следует реальному состоянию data path, а не факту былой привязки.
fn metrics_scope(pipeline: &str) -> (&'static str, bool) {
    match pipeline {
        "attached" => ("pipeline", true),
        "failed" => ("pipeline_failed", false),
        "closing" => ("pipeline_closing", false),
        "control_only" => ("control_only", false),
        "stopped" => ("pipeline_stopped", false),
        "unknown" => ("pipeline_unknown", false),
        _ => ("local_counters", false),
    }
}

impl App for ServiceApp {
    fn status(&self) -> AppResult {
        Ok(self.status_json())
    }

    fn doctor(&self) -> AppResult {
        self.doctor_with_probes(
            adpi_win::doctor::probe_installed_driver(),
            adpi_win::doctor::probe_conflicts(),
        )
    }

    fn config(&self, command: &ConfigCommand) -> AppResult {
        match command {
            ConfigCommand::Validate => Err(error(
                "config_path_required",
                "config validate needs a directory and is served by the local CLI",
            )),
            ConfigCommand::Apply(path) => {
                // One gate covers store.apply, live publication/install and
                // response construction. Concurrent candidates therefore
                // cannot mix store versions or report each other's snapshot.
                let _apply_gate = lock(&self.config_apply);
                let store = self.config_store.as_ref().ok_or_else(|| {
                    error(
                        "config_apply_unavailable",
                        "config apply requires a FileConfigStore to publish a live policy snapshot",
                    )
                })?;
                let directory = canonical_config_directory(path)?;
                let mut candidate =
                    ConfigBundle::load(&directory).map_err(|failure| match failure {
                        ConfigError::Io { .. } => {
                            error("config_unreadable", "configuration files could not be read")
                        }
                        _ => error("invalid_config", "configuration candidate is invalid"),
                    })?;
                // [learning] is input-only. Normalizing encodes an explicit
                // off into the legacy key, so a rollback to a build without
                // the section parses and keeps the feature disabled; the
                // enabled default needs no key at all.
                candidate.service.resolve_learning();
                // Build the runtime policy before touching the store: a
                // candidate with an unimplemented enabled strategy must leave
                // the old policy, version and status untouched.
                #[cfg(windows)]
                let runtime_policy = adpi_win::build_runtime_policy(&candidate)
                    .map_err(|failure| error("invalid_config", failure.to_string()))?;
                // Capture is rebuilt only when the data path opens. The store
                // still advances, but the operator must know that UDP/QUIC,
                // voice or port changes stay dormant until the service restarts.
                let candidate_capture = CaptureFilterSignature::of(&candidate.service);
                let restart_required = lock(&self.opened_capture)
                    .as_ref()
                    .is_some_and(|opened| *opened != candidate_capture);
                let candidate_dns_pin = DnsPinSignature::of(&candidate);
                let dns_pin_restart_required = lock(&self.started_dns_pin)
                    .as_ref()
                    .is_some_and(|started| *started != candidate_dns_pin);
                let report = store
                    .apply(candidate)
                    .map_err(|failure| config_apply_error(&failure))?;
                *lock(&self.cached_fingerprint) =
                    Some(crate::learned::fingerprint_for_directory(store.directory()));
                let new_version = report.new_version.get();
                let mut swap_failure: Option<ErrorPayload> = None;
                #[cfg(windows)]
                let pipeline_attached = match self.pipeline_report().pipeline {
                    "attached" => {
                        let no_op = new_version == report.old_version.get();
                        match self.attached_status() {
                            Some(_) if no_op => {
                                // An identical candidate leaves the store
                                // version unchanged. There is no new snapshot
                                // to publish; equal versions are never
                                // accepted as a replace.
                            }
                            Some(status) => {
                                // Lock order: data_path has already been
                                // released; the control policy lock is taken
                                // only here.
                                match status.replace_policy(runtime_policy, Some(new_version)) {
                                    Ok(()) => {
                                        // A pending swap that the packet thread
                                        // has not installed yet must not move
                                        // the fallback version.
                                        if status.policy_snapshot().version == Some(new_version) {
                                            self.record_attached_snapshot_version(Some(
                                                new_version,
                                            ));
                                        }
                                    }
                                    Err(message) => {
                                        swap_failure = Some(error(
                                            "policy_apply_failed",
                                            format!(
                                                "{message}; the configuration store advanced to version {new_version} but the live pipeline kept its previous policy"
                                            ),
                                        ));
                                    }
                                }
                            }
                            None => {
                                swap_failure = Some(error(
                                    "policy_apply_failed",
                                    format!(
                                        "the attached data path disappeared during config apply; the configuration store advanced to version {new_version} but no live pipeline received the policy"
                                    ),
                                ));
                            }
                        }
                        true
                    }
                    // Control-plane-only and detached modes retain their
                    // existing applied=false response: there is no live packet
                    // pipeline to publish to, but that is a supported mode.
                    "not_attached" | "control_only" => false,
                    state => {
                        swap_failure = Some(error(
                            "policy_apply_failed",
                            format!(
                                "the data path is {state}; the configuration store advanced to version {new_version} but no live pipeline received the policy"
                            ),
                        ));
                        false
                    }
                };
                #[cfg(not(windows))]
                let pipeline_attached = false;
                // The store advanced even when publication failed. Refresh the
                // control-plane domain view in both cases so it never shows
                // the previous candidate after a policy_apply_failed response.
                self.replace_domains_from_bundle(&store.current());
                if let Some(failure) = swap_failure {
                    return Err(failure);
                }
                let store_version = self.current_store_version();
                let snapshot = self.pipeline_report_with_version(store_version);
                if pipeline_attached && snapshot.pipeline != "attached" {
                    return Err(error(
                        "policy_apply_failed",
                        format!(
                            "the data path transitioned to {} during config apply; the configuration store advanced to version {new_version} but no live pipeline kept the policy",
                            snapshot.pipeline
                        ),
                    ));
                }
                let installed_this_version = snapshot.snapshot_version == Some(new_version);
                let applied = pipeline_attached
                    && snapshot.pipeline == "attached"
                    && snapshot.applied
                    && installed_this_version
                    && store_version == Some(new_version)
                    && !self.maintenance_active();
                let mut warnings = report.warnings;
                if restart_required {
                    warnings.push(ConfigWarning::new(
                        CAPTURE_FILTER_RESTART_REQUIRED,
                        "capture settings changed; restart the service so the WinDivert filter and queue are rebuilt",
                    ));
                }
                if dns_pin_restart_required {
                    warnings.push(ConfigWarning::new(
                        DNS_PIN_RESTART_REQUIRED,
                        "hosts-pin settings changed; restart the service so the pin thread uses the new section",
                    ));
                }
                let mut response = json!({
                    "scope": "control_plane",
                    "pipeline_attached": pipeline_attached,
                    "old_version": report.old_version.get(),
                    "new_version": new_version,
                    "store_version": store_version,
                    "warnings": warnings,
                    "applied": applied,
                });
                if let Some(version) = snapshot.snapshot_version {
                    response["snapshot_version"] = json!(version);
                }
                if !snapshot.skipped_rules.is_empty() {
                    let skipped = BoundedList::skipped_rules(snapshot.skipped_rules);
                    response["skipped_rules"] = json!(skipped.items);
                    response["skipped_rules_total"] = json!(skipped.total);
                    response["skipped_rules_truncated"] = json!(skipped.truncated);
                }
                Ok(response)
            }
        }
    }

    fn domains(&self, command: &DomainCommand) -> AppResult {
        match command {
            DomainCommand::ListSelection { offset, limit } => {
                return self.selection_export(*offset, *limit);
            }
            DomainCommand::List => {}
            DomainCommand::Add(_) | DomainCommand::Remove(_) if self.config_store.is_some() => {
                return Err(error(
                    "config_store_authoritative",
                    "domain rules are managed by the configuration store; use config apply to change them",
                ));
            }
            DomainCommand::Add(domain) => {
                let domain = canonical_domain(domain)?;
                lock(&self.domains).insert(domain);
            }
            DomainCommand::Remove(domain) => {
                let domain = canonical_domain(domain)?;
                lock(&self.domains).remove(&domain);
            }
        }
        Ok(self.domains_json())
    }

    fn pause(&self) -> AppResult {
        let control = lock(&self.maintenance).clone();
        let scope = if control.is_some() {
            "scm"
        } else {
            "local_state_only"
        };
        match control {
            Some(control) => control
                .pause()
                .map_err(|message| error("service_state", message))?,
            None => self.service_pause().map_err(Self::lifecycle_error)?,
        }
        Ok(self.status_with_maintenance(scope))
    }

    fn resume(&self) -> AppResult {
        let control = lock(&self.maintenance).clone();
        let scope = if control.is_some() {
            "scm"
        } else {
            "local_state_only"
        };
        match control {
            Some(control) => control
                .resume()
                .map_err(|message| error("service_state", message))?,
            None => self.service_resume().map_err(Self::lifecycle_error)?,
        }
        Ok(self.status_with_maintenance(scope))
    }

    /// Explicit admin gate for adaptive switching.
    ///
    /// Enabling requires an attached, non-fatal data path whose selector can
    /// actually consume outcomes. The value never comes from config: a config
    /// apply replaces the policy snapshot but must not turn adaptation on.
    fn auto_switch(&self, enabled: bool) -> AppResult {
        let report = self.pipeline_report();
        if report.pipeline != "attached" || report.fatal {
            return Err(error(
                "auto_switch_unavailable",
                "automatic switching can be enabled only while a healthy data path is attached",
            ));
        }
        let status = self.attached_status().ok_or_else(|| {
            error(
                "auto_switch_unavailable",
                "the attached data path has no adaptive selector",
            )
        })?;
        status
            .set_auto_switch(enabled)
            .map_err(|message| error("auto_switch_failed", message))?;
        self.record(format!(
            "auto-switch {}",
            if enabled { "enabled" } else { "disabled" }
        ));
        let selection = status.selection_status();
        Ok(json!({
            "auto_switch": enabled,
            "selection": selection.as_ref().map(SelectionView::summary_json),
        }))
    }

    fn probe(&self, domain: &str) -> AppResult {
        let domain = DomainName::parse(domain)
            .map_err(|error| self::error("invalid_domain", error.to_string()))?;
        let message = if self.pipeline_report().pipeline == "attached" {
            format!(
                "live strategy probe for {} is not wired in this build; the packet pipeline is attached but live per-domain probe is not implemented",
                domain.as_str()
            )
        } else {
            format!(
                "live strategy probe for {} requires the packet pipeline, which is not attached",
                domain.as_str()
            )
        };
        Err(error("probe_unavailable", message))
    }

    fn log_tail(&self, lines: u32) -> AppResult {
        let requested = usize::try_from(lines).unwrap_or(usize::MAX);
        let mut available = 0usize;
        let mut unreadable = 0usize;
        let mut merged: Vec<(Option<u64>, String)> = Vec::new();

        let memory_used = {
            let log = lock(&self.log);
            available += log.len();
            for line in log.iter().rev().take(requested).rev() {
                merged.push((memory_timestamp(line), line.clone()));
            }
            !log.is_empty()
        };

        let rolling_used = match &self.log_dir {
            Some(directory) => {
                let tail = read_tail(directory, lines);
                available += tail.available;
                unreadable += tail.unreadable;
                for line in tail.lines {
                    merged.push((json_timestamp(&line), line));
                }
                tail.available > 0
            }
            None => false,
        };

        // Сначала известные метки времени по возрастанию, затем строки без
        // метки (например, оборванный JSON) — они самые свежие в файле.
        merged.sort_by_key(|(timestamp, _)| (timestamp.is_none(), timestamp.unwrap_or(0)));
        let lines: Vec<String> = merged.into_iter().map(|(_, line)| line).collect();
        let selected = bound_tail(&lines, requested, LOG_TAIL_MAX_BYTES);
        let source = match (memory_used, rolling_used) {
            (true, true) => "memory+rolling_log",
            (false, true) => "rolling_log",
            _ => "memory",
        };

        Ok(json!({
            "lines": selected,
            "available": available,
            "source": source,
            "unreadable": unreadable,
        }))
    }

    fn shutdown(&self) -> AppResult {
        self.service_shutdown().map_err(Self::lifecycle_error)?;
        Ok(json!({ "status": "shutdown_requested" }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_config::{SystemClock, ACTIVE_FILE_NAME};

    #[test]
    fn summary_json_reports_omitted_details_instead_of_truncation() {
        let empty = SelectionView::new(false, Vec::new()).summary_json();
        assert_eq!(empty["domains"], json!([]));
        assert_eq!(empty["truncated"], json!(false));
        assert_eq!(empty["details_omitted"], json!(false));

        let populated = SelectionView::new(
            true,
            vec![DomainSelectionView {
                domain: "example.com".to_owned(),
                ipv4: None,
                active_strategy: Some("tls_split".to_owned()),
                last_switch_reason: None,
                switches: 0,
                probe_attempts: 0,
                probe_budget_remaining: 12,
                quarantined: Vec::new(),
                last_probe_outcome: "none".to_owned(),
                would_switch: None,
                strategies: Vec::new(),
                strategies_truncated: false,
                traffic: None,
                traffic_losses: Vec::new(),
            }],
        )
        .summary_json();
        assert_eq!(populated["domains"], json!([]));
        assert_eq!(populated["total_domains"], json!(1));
        assert_eq!(
            populated["truncated"],
            json!(false),
            "an intentionally empty confirmation list is not truncation"
        );
        assert_eq!(populated["details_omitted"], json!(true));
    }

    #[test]
    fn selection_json_includes_per_strategy_counters() {
        let view = SelectionView::new(
            false,
            vec![DomainSelectionView {
                domain: "example.com".to_owned(),
                ipv4: None,
                active_strategy: Some("tls_split".to_owned()),
                last_switch_reason: None,
                switches: 0,
                probe_attempts: 0,
                probe_budget_remaining: 12,
                quarantined: Vec::new(),
                last_probe_outcome: "none".to_owned(),
                would_switch: Some(super::WouldSwitchView {
                    candidate: "tls_record_split".to_owned(),
                    reason: "verdict".to_owned(),
                    evidence: "tls_failing".to_owned(),
                    budget_remaining: 5,
                    age_seconds: 7,
                }),
                strategies: vec![super::StrategySelectionView {
                    strategy: "tls_split".to_owned(),
                    attempts: 4,
                    successes: 3,
                    success_ppm: Some(750_000),
                    ttfb_micros: Some(12_500),
                }],
                strategies_truncated: true,
                traffic: None,
                traffic_losses: Vec::new(),
            }],
        );
        let value = view.to_json();
        assert_eq!(value["domains"][0]["strategies_truncated"], json!(true));
        assert!(
            value["domains"][0]["traffic"].is_null(),
            "no traffic is null, not a zero"
        );
        let mut measured = view.clone();
        measured.domains[0].traffic = Some(super::DomainTrafficView {
            attribution: "attributed".to_owned(),
            client_packets: 0,
            client_bytes_after_hello: 0,
            server_packets: 0,
            server_bytes_after_hello: 0,
            saturated: false,
        });
        let value = measured.to_json();
        assert_eq!(
            value["domains"][0]["traffic"]["attribution"],
            json!("attributed")
        );
        assert_eq!(
            value["domains"][0]["traffic"]["server_bytes_after_hello"],
            json!(0),
            "a measured zero stays a number"
        );
        assert_eq!(
            value["domains"][0]["would_switch"],
            json!({
                "candidate": "tls_record_split",
                "reason": "verdict",
                "evidence": "tls_failing",
                "budget_remaining": 5,
                "age_seconds": 7,
            })
        );
        assert_eq!(
            value["domains"][0]["strategies"][0],
            json!({
                "strategy": "tls_split",
                "attempts": 4,
                "successes": 3,
                "success_ppm": 750_000,
                "ttfb_micros": 12_500,
            })
        );
    }

    static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

    const TEST_SERVICE: &str = "version = 1\n";

    const TEST_STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

    const TEST_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

    struct TestConfigDir(PathBuf);

    impl TestConfigDir {
        fn new(name: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("adpi-app-{name}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }

        fn sources(&self, name: &str, domains: &str) -> PathBuf {
            let directory = self.0.join(name);
            fs::create_dir_all(&directory).expect("create configuration directory");
            fs::write(directory.join("service.toml"), TEST_SERVICE).expect("write service config");
            fs::write(directory.join("domains.toml"), domains).expect("write domains config");
            fs::write(directory.join("strategies.toml"), TEST_STRATEGIES)
                .expect("write strategies config");
            directory
        }
    }

    impl Drop for TestConfigDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open_store(directory: &Path) -> Arc<FileConfigStore> {
        Arc::new(
            FileConfigStore::open(directory, Arc::new(SystemClock::new()))
                .expect("open valid configuration store"),
        )
    }

    #[test]
    fn status_json_reports_learning_provenance_and_fingerprint() {
        let temp = TestConfigDir::new("learning-status");
        let sources = temp.sources("store", TEST_DOMAINS);
        fs::write(
            sources.join("service.toml"),
            "version = 1\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\npassive_failover = true\nmax_switches_per_domain_per_hour = 6\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n\n[learning]\npassive_failover = false\n",
        )
        .expect("write learning service config");
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));

        let status = app.status_json();

        assert_eq!(status["learning"]["passive_failover"], false);
        assert_eq!(status["learning"]["source"], "learning");
        assert_eq!(status["learning"]["learning_value"], false);
        assert_eq!(status["learning"]["limits_value"], true);
        assert_eq!(
            status["learning"]["fingerprint"].as_u64(),
            Some(crate::learned::fingerprint_for_directory(&sources))
        );
    }

    #[test]
    fn config_apply_locked_keeps_its_own_error_code() {
        let temp = TestConfigDir::new("locked");
        let sources = temp.sources("store", TEST_DOMAINS);
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));
        let _held = adpi_config::DirectoryLock::acquire(&sources).expect("acquire OS lock");

        let failure = app
            .config(&ConfigCommand::Apply(
                sources.to_string_lossy().into_owned(),
            ))
            .expect_err("a locked store rejects apply");

        assert_eq!(failure.code, "config_locked");
        assert!(
            failure.message.contains("locked"),
            "the lock detail must survive: {}",
            failure.message
        );
    }

    #[test]
    fn config_apply_stale_snapshot_keeps_its_own_error_code() {
        let temp = TestConfigDir::new("stale");
        let sources = temp.sources("store", TEST_DOMAINS);
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));
        fs::write(sources.join(ACTIVE_FILE_NAME), b"version = 1\n")
            .expect("replace the active snapshot");

        let failure = app
            .config(&ConfigCommand::Apply(
                sources.to_string_lossy().into_owned(),
            ))
            .expect_err("an externally replaced snapshot rejects apply");

        assert_eq!(failure.code, "config_stale");
        assert!(
            failure.message.contains("expected version"),
            "the expected version must survive: {}",
            failure.message
        );
    }

    #[test]
    fn config_apply_validation_keeps_the_issue_details() {
        let temp = TestConfigDir::new("validation");
        let sources = temp.sources("store", TEST_DOMAINS);
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));
        let candidate = temp.sources("candidate", "version = 1\n");

        let failure = app
            .config(&ConfigCommand::Apply(
                candidate.to_string_lossy().into_owned(),
            ))
            .expect_err("an empty allowlist is rejected");

        assert_eq!(failure.code, "invalid_config");
        assert!(
            failure.message.contains("at least one allow rule"),
            "the validation issue must survive: {}",
            failure.message
        );
    }

    #[test]
    fn bounded_list_keeps_a_near_limit_list_and_marks_an_over_limit_one() {
        // Nine 10-byte entries cost 14 bytes each with array overhead.
        let near = BoundedList::new(vec!["a".repeat(10); 9], 16, 14 * 9);
        assert!(!near.truncated);
        assert_eq!(near.total, 9);
        assert_eq!(near.items.len(), 9);
        assert_eq!(near.marker(), "");

        let over_bytes = BoundedList::new(vec!["a".repeat(10); 10], 16, 14 * 9);
        assert!(over_bytes.truncated);
        assert_eq!(over_bytes.total, 10);
        assert_eq!(over_bytes.items.len(), 9);
        assert!(over_bytes.marker().contains("9 of 10"));

        let over_entries = BoundedList::new(vec!["x".to_owned(); 3], 2, usize::MAX);
        assert!(over_entries.truncated);
        assert_eq!(over_entries.total, 3);
        assert_eq!(over_entries.items.len(), 2);
    }

    struct ManySkippedRules {
        rules: Vec<String>,
    }

    impl DataPathStatus for ManySkippedRules {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            true
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            None
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }

        fn skipped_rules(&self) -> Vec<String> {
            self.rules.clone()
        }
    }

    #[test]
    fn status_with_many_skipped_rules_stays_within_the_frame_limit() {
        let total = 10_000_usize;
        let rules = (0..total)
            .map(|index| {
                format!(
                    "rule-{index}.example.com: the allowed domain is removed by the rule exclusions; it stays direct"
                )
            })
            .collect();
        let app = ServiceApp::new(None);
        app.attach_control_only(Arc::new(ManySkippedRules { rules }))
            .expect("control-only data path attaches");
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            command: Command::Status,
        };

        let response = dispatch(&app, &request);
        let value = response.result.as_ref().expect("status succeeds");
        assert_eq!(value["skipped_rules_total"], json!(total));
        assert_eq!(value["skipped_rules_truncated"], json!(true));

        let encoded = response.to_json().expect("response encodes");
        assert!(
            encoded.len() <= MAX_FRAME_SIZE,
            "status frame is {} bytes",
            encoded.len()
        );
    }

    #[test]
    fn domains_list_with_many_rules_stays_within_the_frame_limit() {
        let total = 10_000_usize;
        let app = ServiceApp::new(None);
        {
            let mut domains = lock(&app.domains);
            for index in 0..total {
                domains.insert(format!("d{index:05}.example.com"));
            }
        }
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: 2,
            command: Command::Domains(DomainCommand::List),
        };

        let response = dispatch(&app, &request);
        let value = response.result.as_ref().expect("domains list succeeds");
        assert_eq!(value["count"], json!(total));
        assert_eq!(value["domains_truncated"], json!(true));
        assert!(
            value["domains"]
                .as_array()
                .is_some_and(|items| items.len() < total),
            "the domain array must be capped"
        );

        let encoded = response.to_json().expect("response encodes");
        assert!(
            encoded.len() <= MAX_FRAME_SIZE,
            "domains frame is {} bytes",
            encoded.len()
        );
    }

    #[test]
    fn service_doctor_reports_healthy_when_running_attached_and_probes_are_clean() {
        struct HealthyOwner(Arc<dyn DataPathStatus>);
        impl DataPathOwner for HealthyOwner {
            fn status(&self) -> Arc<dyn DataPathStatus> {
                Arc::clone(&self.0)
            }
            fn stop(&mut self) {}
        }

        let temp = TestConfigDir::new("doctor-healthy");
        let sources = temp.sources("store", TEST_DOMAINS);
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));
        app.attach_data_path(Box::new(HealthyOwner(Arc::new(ManySkippedRules {
            rules: Vec::new(),
        }))))
        .expect("attach data path");
        lock(&app.host).start().expect("service starts");

        let value = app
            .doctor_with_probes(
                DriverCheck::Ready { major: 2, minor: 2 },
                ConflictReport {
                    checked: true,
                    ..ConflictReport::default()
                },
            )
            .expect("doctor succeeds");
        let report: DoctorReport = serde_json::from_value(value).expect("doctor report");
        assert_eq!(report.verdict(), adpi_win::doctor::DoctorVerdict::Healthy);
        assert!(matches!(
            report.fail_open,
            adpi_win::doctor::FailOpenCheck::Ready { .. }
        ));
    }

    #[test]
    fn config_apply_rejects_unc_path() {
        let temp = TestConfigDir::new("unc-apply");
        let sources = temp.sources("store", TEST_DOMAINS);
        let app = ServiceApp::new(None).with_config_store(open_store(&sources));
        let failure = app
            .config(&ConfigCommand::Apply(r"\\127.0.0.1\share\cfg".to_owned()))
            .expect_err("UNC path must be rejected");
        assert_eq!(failure.code, "invalid_config");
    }
}
