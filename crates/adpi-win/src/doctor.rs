//! Read-only диагностика: сервис, драйвер, подпись, конфигурация и конфликты.
//!
//! Doctor ничего не запускает, не останавливает, не устанавливает и не меняет:
//! все наблюдения приходят через [`DoctorProbes`]. Тесты подставляют
//! [`StaticProbes`] с явными значениями, а CLI — [`SystemProbes`].
//!
//! [`SystemProbes`] на Windows только читает: SCM query/enumerate, снимок
//! процессов, `WinVerifyTrust` в cache-only режиме, версию файла драйвера,
//! конфигурацию и наличие файла драйвера. На других платформах доступна
//! только файловая часть. Любое непроверенное состояние остаётся `Unknown` и
//! никогда не считается успехом.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use adpi_config::{
    ConfigError, ConfigStore, FileConfigStore, SystemClock, ValidationCode, ValidationIssue,
    ACTIVE_FILE_NAME, DOMAINS_FILE, SERVICE_FILE, STRATEGIES_FILE,
};
use serde::{Deserialize, Serialize};

use crate::service_manager::ServiceStartMode;

#[path = "doctor_eventlog.rs"]
mod doctor_eventlog;

pub use doctor_eventlog::{
    audit_install_path, check_zone_identifiers, decode_error_code, decode_error_code_str,
    decode_xml_entities, parse_defender_events, parse_error_code, parse_event_xml,
    parse_scm_events, parse_zone_identifier, query_event_log, DecodedError, DefenderEventRecord,
    EnvironmentCheck, EventLogReport, ParsedXmlEvent, PathIssue, ScmEventRecord,
    DEFENDER_EVENT_IDS, INSTALLED_BINARIES, MAX_EVENT_LOG_RECORDS, MAX_SAFE_INSTALL_PATH_LEN,
    MOTW_ZONE_ID_THRESHOLD, SCM_EVENT_IDS,
};

/// Имя файла x64-драйвера WinDivert 2.2.
pub const DRIVER_FILE: &str = "WinDivert64.sys";
/// Имя службы AdaptiveDPI.
pub const SERVICE_NAME: &str = "AdaptiveDPI";
/// Каноническое имя службы драйвера WinDivert.
pub const WINDIVERT_SERVICE_NAME: &str = "WinDivert";
/// Имя standalone-процесса winws.
pub const WINWS_PROCESS: &str = "winws.exe";
/// Имя standalone-процесса winws2.
pub const WINWS2_PROCESS: &str = "winws2.exe";
/// Имя standalone-процесса GoodbyeDPI.
pub const GOODBYEDPI_PROCESS: &str = "goodbyedpi.exe";
/// Имя standalone-процесса ByeDPI (`ciadpi.exe`).
pub const CIADPI_PROCESS: &str = "ciadpi.exe";
/// Имя standalone-процесса SpoofDPI.
pub const SPOOFDPI_PROCESS: &str = "spoofdpi.exe";
/// Системное имя службы Base Filtering Engine (Windows Filtering Platform).
pub const BFE_SERVICE_NAME: &str = "BFE";

/// Штатная сборка не подключает источник наблюдений для резервной DNS-атрибуции.
pub const DNS_FALLBACK_NO_SOURCE: &str = "no-observation-source";

/// Статус одной проверки.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Проверка пройдена.
    Ok,
    /// Работа возможна, но есть предупреждение или непроверенное состояние.
    Warning,
    /// Обнаружена проблема, блокирующая работу.
    Error,
}

impl CheckStatus {
    /// Возвращает машинное имя статуса.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Итог doctor по всем проверкам.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorVerdict {
    /// Все проверки пройдены.
    Healthy,
    /// Ошибок нет, но есть предупреждения.
    Degraded,
    /// Есть хотя бы одна ошибка.
    Failed,
}

impl DoctorVerdict {
    /// Возвращает машинное имя итога.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for DoctorVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Состояние службы AdaptiveDPI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceCheck {
    /// Служба запущена и обслуживает трафик.
    Running,
    /// Служба в maintenance direct mode: пакеты не проходят через стратегии.
    Paused,
    /// Служба установлена, но остановлена.
    Stopped,
    /// Служба не установлена.
    NotInstalled,
    /// Нет прав на чтение состояния службы.
    AccessDenied,
    /// Состояние ещё не опрашивалось.
    Unknown,
}

impl ServiceCheck {
    /// Возвращает статус проверки.
    #[must_use]
    pub const fn status(self) -> CheckStatus {
        match self {
            Self::Running => CheckStatus::Ok,
            Self::Paused | Self::Stopped | Self::NotInstalled | Self::Unknown => {
                CheckStatus::Warning
            }
            Self::AccessDenied => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора без путей и секретов.
    #[must_use]
    pub fn summary(self) -> String {
        match self {
            Self::Running => "service is running".to_owned(),
            Self::Paused => "service is paused in maintenance direct mode".to_owned(),
            Self::Stopped => "service is stopped".to_owned(),
            Self::NotInstalled => "service is not installed".to_owned(),
            Self::AccessDenied => "service state is not readable: access denied".to_owned(),
            Self::Unknown => "service state was not probed".to_owned(),
        }
    }
}

/// Состояние драйвера WinDivert и его подписи.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DriverCheck {
    /// Драйвер загружен и сообщает поддерживаемую версию.
    Ready {
        /// Major-версия драйвера.
        major: u64,
        /// Minor-версия драйвера.
        minor: u64,
    },
    /// Файл драйвера отсутствует.
    Missing,
    /// Нет прав на чтение состояния драйвера.
    AccessDenied,
    /// Подпись драйвера недействительна.
    InvalidSignature,
    /// Файл драйвера не подписан.
    Unsigned,
    /// Драйвер загружен, но его версия не поддерживается адаптером.
    UnsupportedVersion {
        /// Major-версия драйвера.
        major: u64,
        /// Minor-версия драйвера.
        minor: u64,
    },
    /// Файл драйвера есть, но подпись не проверялась.
    PresentUnverified,
    /// Состояние ещё не опрашивалось.
    Unknown,
}

impl DriverCheck {
    /// Возвращает статус проверки.
    #[must_use]
    pub const fn status(self) -> CheckStatus {
        match self {
            Self::Ready { .. } => CheckStatus::Ok,
            Self::PresentUnverified | Self::Unknown => CheckStatus::Warning,
            Self::Missing
            | Self::AccessDenied
            | Self::InvalidSignature
            | Self::Unsigned
            | Self::UnsupportedVersion { .. } => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора без путей и секретов.
    #[must_use]
    pub fn summary(self) -> String {
        match self {
            Self::Ready { major, minor } => {
                format!("WinDivert {major}.{minor} is loaded and signed")
            }
            Self::Missing => "WinDivert driver is missing".to_owned(),
            Self::AccessDenied => {
                "WinDivert driver state is not readable: access denied".to_owned()
            }
            Self::InvalidSignature => "WinDivert driver signature is invalid".to_owned(),
            Self::Unsigned => "WinDivert driver is not signed".to_owned(),
            Self::UnsupportedVersion { major, minor } => format!(
                "WinDivert {major}.{minor} is not the supported {}.{}",
                crate::divert::SUPPORTED_VERSION_MAJOR,
                crate::divert::SUPPORTED_VERSION_MINOR
            ),
            Self::PresentUnverified => {
                "WinDivert driver file is present; signature was not verified".to_owned()
            }
            Self::Unknown => "WinDivert driver state was not probed".to_owned(),
        }
    }
}

/// Классификация найденного конфликтующего компонента.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictMatch {
    /// Служба zapret.
    Zapret,
    /// Служба GoodbyeDPI.
    GoodbyeDpi,
    /// Служба ByeDPI (`ciadpi`).
    CiaDpi,
    /// Служба SpoofDPI.
    SpoofDpi,
    /// Чужая служба WinDivert, не каноническая.
    ForeignWinDivert,
}

/// Сопоставляет имя службы с известным конфликтом.
///
/// Каноническая служба [`WINDIVERT_SERVICE_NAME`] — это драйвер, который
/// использует сам AdaptiveDPI, поэтому конфликтом она не считается.
fn conflict_match(name: &str) -> Option<ConflictMatch> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("zapret") {
        Some(ConflictMatch::Zapret)
    } else if lower.contains("goodbyedpi") {
        Some(ConflictMatch::GoodbyeDpi)
    } else if lower.contains("ciadpi") || lower.contains("byedpi") {
        Some(ConflictMatch::CiaDpi)
    } else if lower.contains("spoofdpi") {
        Some(ConflictMatch::SpoofDpi)
    } else if lower.contains("windivert") && !lower.eq_ignore_ascii_case(WINDIVERT_SERVICE_NAME) {
        Some(ConflictMatch::ForeignWinDivert)
    } else {
        None
    }
}

/// Собирает [`ConflictReport`] из уже полученных списков служб и процессов.
///
/// Чистая функция без обращений к SCM или ToolHelp: используется и
/// production-пробами, и синтетическими unit-тестами.
#[must_use]
pub fn classify_conflicts(service_names: &[String], processes: &[(String, u32)]) -> ConflictReport {
    let mut report = ConflictReport::checked();
    for name in service_names {
        match conflict_match(name) {
            Some(ConflictMatch::Zapret) if report.zapret_service.is_none() => {
                report.zapret_service = Some(name.clone());
            }
            Some(ConflictMatch::GoodbyeDpi) if report.goodbyedpi_service.is_none() => {
                report.goodbyedpi_service = Some(name.clone());
            }
            Some(ConflictMatch::CiaDpi) if report.ciadpi_service.is_none() => {
                report.ciadpi_service = Some(name.clone());
            }
            Some(ConflictMatch::SpoofDpi) if report.spoofdpi_service.is_none() => {
                report.spoofdpi_service = Some(name.clone());
            }
            Some(ConflictMatch::ForeignWinDivert) if report.windivert_service.is_none() => {
                report.windivert_service = Some(name.clone());
            }
            _ => {}
        }
    }
    for (exe, pid) in processes {
        if exe.eq_ignore_ascii_case(WINWS_PROCESS) && report.standalone_winws.is_none() {
            report.standalone_winws = Some(*pid);
        } else if exe.eq_ignore_ascii_case(WINWS2_PROCESS) && report.standalone_winws2.is_none() {
            report.standalone_winws2 = Some(*pid);
        } else if exe.eq_ignore_ascii_case(GOODBYEDPI_PROCESS)
            && report.standalone_goodbyedpi.is_none()
        {
            report.standalone_goodbyedpi = Some(*pid);
        } else if exe.eq_ignore_ascii_case(CIADPI_PROCESS) && report.standalone_ciadpi.is_none() {
            report.standalone_ciadpi = Some(*pid);
        } else if exe.eq_ignore_ascii_case(SPOOFDPI_PROCESS) && report.standalone_spoofdpi.is_none()
        {
            report.standalone_spoofdpi = Some(*pid);
        }
    }
    report
}

/// Переводит состояние SCM в наблюдение doctor.
#[cfg(windows)]
fn service_check_from_state(state: u32) -> ServiceCheck {
    use windows_sys::Win32::System::Services::{
        SERVICE_CONTINUE_PENDING, SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };

    match state {
        SERVICE_RUNNING => ServiceCheck::Running,
        SERVICE_PAUSED => ServiceCheck::Paused,
        SERVICE_STOPPED
        | SERVICE_START_PENDING
        | SERVICE_STOP_PENDING
        | SERVICE_PAUSE_PENDING
        | SERVICE_CONTINUE_PENDING => ServiceCheck::Stopped,
        _ => ServiceCheck::Unknown,
    }
}

/// Локальные пробы не наблюдают адаптер/handle, поэтому evidence нет.
const LOCAL_ADAPTER_OBSERVED: bool = false;

/// Вычисляет `FailOpenCheck` по состоянию службы, ёмкости очереди и
/// фактическому наблюдению адаптера.
#[must_use]
pub fn evaluate_fail_open(
    service: ServiceCheck,
    capacity: Option<u32>,
    adapter_observed: bool,
) -> FailOpenCheck {
    fail_open_check(service, capacity, adapter_observed)
}

/// Проверяет установленный драйвер `WinDivert64.sys` (рядом с exe, в
/// `%ProgramFiles%\AdaptiveDPI` или в `System32\drivers`).
#[must_use]
pub fn probe_installed_driver() -> DriverCheck {
    let probes = SystemProbes::discover();
    probes.driver()
}

/// Проверяет конфликтующие службы/процессы (`zapret`, `winws`, `winws2`,
/// `goodbyedpi`, `ciadpi`/ByeDPI, `spoofdpi`, сторонний `WinDivert`).
#[must_use]
pub fn probe_conflicts() -> ConflictReport {
    SystemProbes::discover().conflicts()
}

/// Проверяет состояние службы `BFE` (Base Filtering Engine).
#[must_use]
pub fn probe_bfe() -> ServiceCheck {
    #[cfg(windows)]
    return windows_probe::service_state(BFE_SERVICE_NAME);
    #[cfg(not(windows))]
    ServiceCheck::Unknown
}

/// Проверяет окружение установки (проблемы пути и метки Mark of the Web).
#[must_use]
pub fn probe_environment() -> Option<EnvironmentCheck> {
    SystemProbes::discover().environment()
}

/// Читает сводку журналов событий Windows (SCM и Defender) для службы.
#[must_use]
pub fn probe_event_log() -> Option<EventLogReport> {
    SystemProbes::discover().event_log()
}

/// Собирает наблюдение fail-open из состояния службы и ёмкости очереди.
///
/// `adapter_observed` должен быть `true` только когда служба через IPC
/// подтвердила открытый адаптер и ограниченную очередь. Локальные пробы
/// передают [`LOCAL_ADAPTER_OBSERVED`] = `false`, поэтому `Ready` локально
/// недостижим; непроверенное состояние остаётся предупреждением.
fn fail_open_check(
    service: ServiceCheck,
    capacity: Option<u32>,
    adapter_observed: bool,
) -> FailOpenCheck {
    if !adapter_observed {
        // Статичных предусловий недостаточно: без наблюдения handle/очереди
        // готовность не подтверждается, максимум — «adapter not running».
        return match service {
            ServiceCheck::Stopped | ServiceCheck::NotInstalled => FailOpenCheck::AdapterNotRunning,
            ServiceCheck::Running
            | ServiceCheck::Paused
            | ServiceCheck::AccessDenied
            | ServiceCheck::Unknown => FailOpenCheck::Unknown,
        };
    }

    match service {
        ServiceCheck::Running => match capacity {
            Some(0) => FailOpenCheck::QueueUnbounded,
            Some(queue_capacity) => FailOpenCheck::Ready { queue_capacity },
            None => FailOpenCheck::Unknown,
        },
        ServiceCheck::Unknown | ServiceCheck::AccessDenied | ServiceCheck::Paused => {
            FailOpenCheck::Unknown
        }
        ServiceCheck::Stopped | ServiceCheck::NotInstalled => FailOpenCheck::AdapterNotRunning,
    }
}

/// Категория проблемы конфигурации.
///
/// Сообщения валидатора не сохраняются: они содержат пользовательские домены,
/// поэтому в отчёт попадают только стабильные коды.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigProblem {
    /// Файл конфигурации не читается.
    Io,
    /// Документ не является корректным TOML или нарушает схему.
    Parse,
    /// Версия схемы не поддерживается сборкой.
    UnsupportedVersion,
    /// Сохранённый active.toml несовместим с этой сборкой.
    IncompatibleSnapshot,
    /// Снимок конфигурации заменён другим писателем.
    StaleState,
    /// Пространство версий исчерпано.
    VersionOverflow,
    /// Числовой порог вне диапазона.
    ThresholdOutOfRange,
    /// Фильтр или очередь шире MVP.
    InvalidFilter,
    /// IPv4 TCP не захватывается или запрошен IPv6.
    UnsafeTransport,
    /// Служба настроена на автозапуск.
    UnsafeStartMode,
    /// Запрошено автоматическое переключение стратегий.
    UnsafeAutoSwitch,
    /// Политика обновлений небезопасна.
    UnsafeUpdatePolicy,
    /// В allowlist нет ни одного правила.
    EmptyAllowlist,
    /// Правило ссылается на отсутствующую или выключенную стратегию.
    UnknownStrategy,
    /// Идентификатор стратегии объявлен дважды.
    DuplicateStrategy,
    /// Идентификатор стратегии имеет недопустимую форму.
    InvalidStrategyId,
    /// У allow-правила нет кандидатов.
    MissingStrategyCandidates,
    /// Шаблон домена недопустим.
    InvalidPattern,
    /// Шаблон домена объявлен дважды.
    DuplicatePattern,
    /// Идентификатор стратегии отсутствует в реестре схем.
    UnknownStrategyId,
    /// Обязательный параметр стратегии отсутствует.
    MissingStrategyParameter,
    /// Параметр стратегии не описан схемой.
    UnknownStrategyParameter,
    /// Параметр стратегии имеет неверный тип или диапазон.
    InvalidStrategyParameter,
    /// Список шагов композиции имеет неверную форму.
    InvalidStrategySteps,
    /// Другой процесс удерживает config lock.
    Locked,
}

impl ConfigProblem {
    /// Возвращает машинный код проблемы.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Parse => "parse",
            Self::UnsupportedVersion => "unsupported_version",
            Self::IncompatibleSnapshot => "incompatible_snapshot",
            Self::StaleState => "stale_state",
            Self::VersionOverflow => "version_overflow",
            Self::ThresholdOutOfRange => "threshold_out_of_range",
            Self::InvalidFilter => "invalid_filter",
            Self::UnsafeTransport => "unsafe_transport",
            Self::UnsafeStartMode => "unsafe_start_mode",
            Self::UnsafeAutoSwitch => "unsafe_auto_switch",
            Self::UnsafeUpdatePolicy => "unsafe_update_policy",
            Self::EmptyAllowlist => "empty_allowlist",
            Self::UnknownStrategy => "unknown_strategy",
            Self::DuplicateStrategy => "duplicate_strategy",
            Self::InvalidStrategyId => "invalid_strategy_id",
            Self::MissingStrategyCandidates => "missing_strategy_candidates",
            Self::InvalidPattern => "invalid_pattern",
            Self::DuplicatePattern => "duplicate_pattern",
            Self::UnknownStrategyId => "unknown_strategy_id",
            Self::MissingStrategyParameter => "missing_strategy_parameter",
            Self::UnknownStrategyParameter => "unknown_strategy_parameter",
            Self::InvalidStrategyParameter => "invalid_strategy_parameter",
            Self::InvalidStrategySteps => "invalid_strategy_steps",
            Self::Locked => "locked",
        }
    }
}

impl fmt::Display for ConfigProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Результат проверки конфигурации.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConfigCheck {
    /// Конфигурация загружается и проходит валидацию.
    Valid,
    /// Состояние не проверялось (например, отчёт службы без валидации).
    Unknown,
    /// Конфигурация отклонена; перечислены только коды проблем.
    Invalid {
        /// Уникальные коды проблем в стабильном порядке.
        problems: Vec<ConfigProblem>,
    },
}

impl ConfigCheck {
    /// Возвращает статус проверки.
    #[must_use]
    pub fn status(&self) -> CheckStatus {
        match self {
            Self::Valid => CheckStatus::Ok,
            Self::Unknown => CheckStatus::Warning,
            Self::Invalid { .. } => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора без значений конфигурации.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Valid => "configuration is valid".to_owned(),
            Self::Unknown => "configuration was not validated".to_owned(),
            Self::Invalid { problems } => {
                let labels: Vec<&str> = problems.iter().map(|problem| problem.label()).collect();
                format!("configuration is invalid: {}", labels.join(", "))
            }
        }
    }
}

/// Результат проверки конфигурации вместе с ёмкостью очереди.
///
/// Обе величины получены из одного чтения, поэтому doctor не открывает файлы
/// конфигурации дважды: второй read мог бы увидеть уже другой снимок.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigObservation {
    /// Проверка схемы и валидация действующей конфигурации.
    pub check: ConfigCheck,
    /// Ёмкость ограниченной очереди из той же конфигурации.
    pub queue_capacity: Option<u32>,
    /// Включённые стратегии, использующие TCP timestamp fooling (`tcp_ts_up` / `tcp_ts_offset`).
    pub active_ts_strategies: Vec<String>,
}

/// Hint printed when active TCP timestamp fooling strategies see disabled/unreadable `Tcp1323Opts`.
pub const TCP_TIMESTAMPS_HINT: &str = "run as Administrator: netsh int tcp set global timestamps=enabled (or set HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Tcp1323Opts bit 0x2, e.g. DWORD 3, then reboot)";

/// Read-only probe result for `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Tcp1323Opts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tcp1323RegistryState {
    /// Registry value is present as `REG_DWORD`.
    Present(u32),
    /// Registry value is absent.
    Absent,
    /// Registry key or value denied read access.
    AccessDenied,
    /// Registry value exists with an unexpected type or size.
    UnsupportedType,
    /// Other Win32 error code returned by the registry API.
    Error(u32),
}

/// Diagnostic check for Windows TCP timestamps when `tcp_ts_up` or `tcp_ts_offset` strategies are enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpTimestampsCheck {
    /// Enabled strategy IDs that require TCP timestamps.
    pub active_ts_strategies: Vec<String>,
    /// Raw `Tcp1323Opts` DWORD value when readable and present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_value: Option<u32>,
    /// True when `Tcp1323Opts` bit `0x2` is set.
    pub timestamps_enabled: bool,
    /// True when the registry value was readable (`Present` or `Absent`).
    pub readable: bool,
    /// Operator remediation hint when timestamps are disabled or unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl TcpTimestampsCheck {
    /// Returns `Ok` when no TS strategies are active or timestamps are enabled, otherwise `Warning`.
    #[must_use]
    pub fn status(&self) -> CheckStatus {
        if self.active_ts_strategies.is_empty() || (self.readable && self.timestamps_enabled) {
            CheckStatus::Ok
        } else {
            CheckStatus::Warning
        }
    }

    /// Returns a concise human-readable summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let joined = self.active_ts_strategies.join(", ");
        if self.active_ts_strategies.is_empty() {
            return "no active tcp_ts strategies".to_owned();
        }
        if self.readable && self.timestamps_enabled {
            match self.registry_value {
                Some(value) => format!("enabled (Tcp1323Opts={value}) for [{joined}]"),
                None => format!("enabled for [{joined}]"),
            }
        } else if self.readable {
            match self.registry_value {
                Some(value) => format!("disabled (Tcp1323Opts={value}) for [{joined}]"),
                None => format!("disabled (Tcp1323Opts absent) for [{joined}]"),
            }
        } else {
            format!("unreadable Tcp1323Opts for [{joined}]")
        }
    }
}

/// Lists enabled strategy IDs that set `tcp_ts_up = true` or `tcp_ts_offset != 0`.
#[must_use]
pub fn active_ts_strategies(bundle: &adpi_config::ConfigBundle) -> Vec<String> {
    let uses_ts = |params: &adpi_config::StrategyParameters| {
        let ts_up = params
            .get("tcp_ts_up")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let ts_offset = params
            .get("tcp_ts_offset")
            .and_then(|value| value.as_integer())
            .unwrap_or(0);
        ts_up || ts_offset != 0
    };
    let mut ids = Vec::new();
    for strategy in &bundle.strategies {
        if !strategy.enabled {
            continue;
        }
        let flat = uses_ts(&strategy.parameters);
        let step = strategy.steps.as_deref().is_some_and(|steps| {
            steps
                .iter()
                .any(|s| s.kind == "fake" && uses_ts(&s.parameters))
        });
        if flat || step {
            ids.push(strategy.id.as_str().to_owned());
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Evaluates `Tcp1323Opts` state against enabled TCP-timestamp strategies.
#[must_use]
pub fn evaluate_tcp_timestamps(
    active_ts_strategies: &[String],
    state: Tcp1323RegistryState,
) -> TcpTimestampsCheck {
    let strategies = active_ts_strategies.to_vec();
    let need_hint = !strategies.is_empty();
    let (registry_value, timestamps_enabled, readable) = match state {
        Tcp1323RegistryState::Present(value) => (Some(value), (value & 0x2) != 0, true),
        Tcp1323RegistryState::Absent => (None, false, true),
        Tcp1323RegistryState::AccessDenied
        | Tcp1323RegistryState::UnsupportedType
        | Tcp1323RegistryState::Error(_) => (None, false, false),
    };
    let hint = if need_hint && !(readable && timestamps_enabled) {
        Some(TCP_TIMESTAMPS_HINT.to_owned())
    } else {
        None
    };
    TcpTimestampsCheck {
        active_ts_strategies: strategies,
        registry_value,
        timestamps_enabled,
        readable,
        hint,
    }
}

/// Probes `Tcp1323Opts` read-only when at least one TCP-timestamp strategy is enabled.
#[must_use]
pub fn probe_tcp_timestamps(active_ts_strategies: &[String]) -> Option<TcpTimestampsCheck> {
    if active_ts_strategies.is_empty() {
        return None;
    }
    #[cfg(windows)]
    let state = windows_probe::read_tcp1323_opts();
    #[cfg(not(windows))]
    let state = Tcp1323RegistryState::Absent;
    Some(evaluate_tcp_timestamps(active_ts_strategies, state))
}

/// Найденные конфликты с другими DPI-компонентами.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReport {
    /// Опрос вообще выполнялся.
    pub checked: bool,
    /// Имя запущенной службы zapret, если найдена.
    pub zapret_service: Option<String>,
    /// PID отдельного процесса winws, если найден.
    pub standalone_winws: Option<u32>,
    /// Имя чужой службы WinDivert, если найдена.
    pub windivert_service: Option<String>,
    /// PID отдельного процесса winws2, если найден.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_winws2: Option<u32>,
    /// Имя запущенной службы GoodbyeDPI, если найдена.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goodbyedpi_service: Option<String>,
    /// PID отдельного процесса GoodbyeDPI, если найден.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_goodbyedpi: Option<u32>,
    /// Имя запущенной службы ByeDPI (`ciadpi`), если найдена.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciadpi_service: Option<String>,
    /// PID отдельного процесса ByeDPI (`ciadpi`), если найден.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_ciadpi: Option<u32>,
    /// Имя запущенной службы SpoofDPI, если найдена.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spoofdpi_service: Option<String>,
    /// PID отдельного процесса SpoofDPI, если найден.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_spoofdpi: Option<u32>,
}

impl ConflictReport {
    /// Возвращает результат проверки, которая выполнялась и ничего не нашла.
    #[must_use]
    pub fn checked() -> Self {
        Self {
            checked: true,
            ..Self::default()
        }
    }

    /// Возвращает true, если найден хотя бы один конфликт.
    #[must_use]
    pub fn detected(&self) -> bool {
        self.zapret_service.is_some()
            || self.standalone_winws.is_some()
            || self.standalone_winws2.is_some()
            || self.goodbyedpi_service.is_some()
            || self.standalone_goodbyedpi.is_some()
            || self.ciadpi_service.is_some()
            || self.standalone_ciadpi.is_some()
            || self.spoofdpi_service.is_some()
            || self.standalone_spoofdpi.is_some()
            || self.windivert_service.is_some()
    }

    /// Возвращает статус проверки.
    #[must_use]
    pub fn status(&self) -> CheckStatus {
        if !self.checked {
            return CheckStatus::Warning;
        }
        if self.windivert_service.is_some() {
            return CheckStatus::Error;
        }
        if self.detected() {
            return CheckStatus::Warning;
        }
        CheckStatus::Ok
    }

    /// Возвращает описание для оператора без пользовательских доменов.
    #[must_use]
    pub fn summary(&self) -> String {
        if !self.checked {
            return "conflict check was not performed".to_owned();
        }
        let mut parts = Vec::new();
        if let Some(service) = &self.zapret_service {
            parts.push(format!("zapret service \"{service}\" is running"));
        }
        if let Some(pid) = self.standalone_winws {
            parts.push(format!("standalone winws process {pid} is running"));
        }
        if let Some(pid) = self.standalone_winws2 {
            parts.push(format!("standalone winws2 process {pid} is running"));
        }
        if let Some(service) = &self.goodbyedpi_service {
            parts.push(format!("goodbyedpi service \"{service}\" is running"));
        }
        if let Some(pid) = self.standalone_goodbyedpi {
            parts.push(format!("standalone goodbyedpi process {pid} is running"));
        }
        if let Some(service) = &self.ciadpi_service {
            parts.push(format!("ciadpi service \"{service}\" is running"));
        }
        if let Some(pid) = self.standalone_ciadpi {
            parts.push(format!("standalone ciadpi process {pid} is running"));
        }
        if let Some(service) = &self.spoofdpi_service {
            parts.push(format!("spoofdpi service \"{service}\" is running"));
        }
        if let Some(pid) = self.standalone_spoofdpi {
            parts.push(format!("standalone spoofdpi process {pid} is running"));
        }
        if let Some(service) = &self.windivert_service {
            parts.push(format!(
                "conflicting WinDivert service \"{service}\" is present"
            ));
        }
        if parts.is_empty() {
            "no conflicting DPI components detected".to_owned()
        } else {
            parts.join("; ")
        }
    }
}

/// Состояние fail-open пути.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FailOpenCheck {
    /// Адаптер открыт, очередь ограничена.
    ///
    /// Только служба/IPC может подтвердить это наблюдение; локальные пробы
    /// никогда не возвращают `Ready`.
    Ready {
        /// Ёмкость ограниченной очереди in-flight.
        queue_capacity: u32,
    },
    /// Адаптер не запущен, проверить passthrough нельзя.
    AdapterNotRunning,
    /// Очередь не ограничена, время возврата пакета не гарантировано.
    QueueUnbounded,
    /// Состояние ещё не опрашивалось.
    Unknown,
}

impl FailOpenCheck {
    /// Возвращает статус проверки.
    #[must_use]
    pub const fn status(self) -> CheckStatus {
        match self {
            Self::Ready { .. } => CheckStatus::Ok,
            Self::AdapterNotRunning | Self::Unknown => CheckStatus::Warning,
            Self::QueueUnbounded => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора.
    #[must_use]
    pub fn summary(self) -> String {
        match self {
            Self::Ready { queue_capacity } => {
                format!("fail-open path is ready (queue capacity {queue_capacity})")
            }
            Self::AdapterNotRunning => {
                "adapter is not running; fail-open is not verified".to_owned()
            }
            Self::QueueUnbounded => {
                "packet queue is unbounded; fail-open latency cannot be bounded".to_owned()
            }
            Self::Unknown => "fail-open state was not probed".to_owned(),
        }
    }
}

/// Состояние адаптивного выбора в отчёте doctor.
///
/// None в [DoctorReport] означает, что data path не прикреплён и наблюдать
/// активную стратегию нечего. Локальный doctor без IPC тоже не выдумывает
/// выбор: он возвращает None.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionCheck {
    /// Явный административный переключатель автоматических смен.
    pub auto_switch: bool,
    /// Число доменов до ограничения IPC-снимка.
    #[serde(default)]
    pub total_domains: usize,
    /// True, когда часть доменов не помещена в отчёт.
    #[serde(default)]
    pub truncated: bool,
    /// Активная стратегия и причина последней смены по доменам.
    pub domains: Vec<SelectionDomainCheck>,
}

/// Активная стратегия одного домена для doctor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionDomainCheck {
    /// Канонический домен или display-label `ip-<address>` для IPv4-правила.
    pub domain: String,
    /// IPv4-адрес, когда состояние создано CIDR-правилом.
    ///
    /// Поле additive и default для старых сериализованных отчётов.
    #[serde(default)]
    pub ipv4: Option<String>,
    /// Активная стратегия; None означает direct или отсутствие выбора.
    pub active_strategy: Option<String>,
    /// Машинное имя причины последней смены.
    pub last_switch_reason: Option<String>,
    /// Число настоящих смен стратегии.
    pub switches: u64,
    /// Израсходованные пробы в текущем окне.
    #[serde(default)]
    pub probe_attempts: u32,
    /// Остаток бюджета проб в текущем окне.
    #[serde(default)]
    pub probe_budget_remaining: u32,
    /// Стратегии в карантине и остаток cooldown.
    #[serde(default)]
    pub quarantined: Vec<SelectionQuarantinedCheck>,
    /// Машинное имя вердикта последней доменной пробы.
    #[serde(default)]
    pub last_probe_outcome: String,
}

/// Стратегия в карантине для doctor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionQuarantinedCheck {
    /// Идентификатор стратегии.
    pub strategy: String,
    /// Остаток cooldown в секундах.
    pub remaining_seconds: u64,
}

/// Deterministic root-cause classification ordered by precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCause {
    /// Windows Defender detected or quarantined a file in the install root.
    DefenderQuarantine,
    /// One or more installed binaries carry Mark of the Web (`ZoneId >= 3`).
    MarkOfTheWeb,
    /// The installation directory path has a Windows deployment hazard.
    InvalidInstallPath,
    /// The service is marked for deletion (Win32 error `1072`).
    ServiceMarkedForDelete,
    /// The service is disabled in SCM or failed with `1058`.
    ServiceDisabled,
    /// SCM logged a startup failure or crash event for the service.
    ScmFatalError,
    /// Base Filtering Engine (`BFE`) is stopped or missing.
    BfeStopped,
    /// WinDivert driver is missing, unsigned, invalid, or unsupported.
    DriverMissingOrUnsigned,
    /// Another DPI tool or conflicting WinDivert service is present.
    ConflictingDpiTool,
    /// Configuration failed validation.
    InvalidConfig,
    /// Fail-open path is degraded or unverified.
    FailOpenDegraded,
    /// Active `tcp_ts_up`/`tcp_ts_offset` strategy needs Windows TCP timestamps enabled.
    TcpTimestampsDisabled,
    /// No problems detected.
    Healthy,
}

impl DoctorCause {
    /// Returns the stable machine-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DefenderQuarantine => "defender_quarantine",
            Self::MarkOfTheWeb => "mark_of_the_web",
            Self::InvalidInstallPath => "invalid_install_path",
            Self::ServiceMarkedForDelete => "service_marked_for_delete",
            Self::ServiceDisabled => "service_disabled",
            Self::ScmFatalError => "scm_fatal_error",
            Self::BfeStopped => "bfe_stopped",
            Self::DriverMissingOrUnsigned => "driver_missing_or_unsigned",
            Self::ConflictingDpiTool => "conflicting_dpi_tool",
            Self::InvalidConfig => "invalid_config",
            Self::FailOpenDegraded => "fail_open_degraded",
            Self::TcpTimestampsDisabled => "tcp_timestamps_disabled",
            Self::Healthy => "healthy",
        }
    }

    /// Returns a concise operator-facing summary without secrets or user paths.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::DefenderQuarantine => "Windows Defender quarantine/detection in install root",
            Self::MarkOfTheWeb => "Mark of the Web (:Zone.Identifier) found on installed binaries",
            Self::InvalidInstallPath => "installation path has Windows deployment hazards",
            Self::ServiceMarkedForDelete => {
                "service is marked for deletion (1072); reboot required"
            }
            Self::ServiceDisabled => "service is disabled (1058)",
            Self::ScmFatalError => "SCM reported a service startup failure or crash",
            Self::BfeStopped => "Base Filtering Engine (BFE) is stopped or missing",
            Self::DriverMissingOrUnsigned => {
                "WinDivert driver is missing, unsigned, or unsupported"
            }
            Self::ConflictingDpiTool => "conflicting DPI tool or WinDivert service detected",
            Self::InvalidConfig => "configuration validation failed",
            Self::FailOpenDegraded => "fail-open path is degraded or not verified",
            Self::TcpTimestampsDisabled => {
                "TCP timestamps (Tcp1323Opts) are disabled or unreadable for active tcp_ts strategies"
            }
            Self::Healthy => "no issues detected",
        }
    }
}

impl fmt::Display for DoctorCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Полный отчёт doctor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Состояние службы.
    pub service: ServiceCheck,
    /// Effective Windows SCM startup mode, when the platform was probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_start_mode: Option<ServiceStartMode>,
    /// Состояние драйвера и подписи.
    pub driver: DriverCheck,
    /// Результат проверки конфигурации.
    pub config: ConfigCheck,
    /// Конфликты с zapret, winws, winws2, goodbyedpi, ciadpi, spoofdpi и чужим WinDivert.
    pub conflicts: ConflictReport,
    /// Состояние службы `BFE` (Base Filtering Engine), когда выполнялась проверка.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfe: Option<ServiceCheck>,
    /// Состояние fail-open.
    pub fail_open: FailOpenCheck,
    /// Активная стратегия и причина последней смены, когда data path прикреплён.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SelectionCheck>,
    /// Возможность резервной DNS-атрибуции. Старые отчёты могут её не указывать.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_fallback: Option<String>,
    /// Environment audit (install path hazards and Mark of the Web).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<EnvironmentCheck>,
    /// Read-only Windows Event Log findings (SCM and Defender).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_log: Option<EventLogReport>,
    /// Read-only `Tcp1323Opts` check when `tcp_ts_up` or `tcp_ts_offset` strategies are active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_timestamps: Option<TcpTimestampsCheck>,
    /// Deterministic root-cause classification ordered by precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_cause: Option<DoctorCause>,
}

impl DoctorReport {
    /// Evaluates whether SCM startup is configured safely.
    #[must_use]
    pub fn service_start_status(&self) -> CheckStatus {
        match self.service_start_mode {
            Some(ServiceStartMode::Auto | ServiceStartMode::Other) => CheckStatus::Error,
            Some(
                ServiceStartMode::Disabled
                | ServiceStartMode::Unknown
                | ServiceStartMode::NotInstalled,
            ) => CheckStatus::Warning,
            Some(ServiceStartMode::DelayedAuto | ServiceStartMode::Demand) | None => {
                CheckStatus::Ok
            }
        }
    }

    /// Evaluates the Base Filtering Engine (`BFE`) service state.
    #[must_use]
    pub fn bfe_status(&self) -> CheckStatus {
        match self.bfe {
            Some(ServiceCheck::Running) | None => CheckStatus::Ok,
            Some(ServiceCheck::Stopped | ServiceCheck::NotInstalled) => CheckStatus::Error,
            Some(ServiceCheck::Paused | ServiceCheck::AccessDenied | ServiceCheck::Unknown) => {
                CheckStatus::Warning
            }
        }
    }

    /// Evaluates the environment audit status.
    #[must_use]
    pub fn environment_status(&self) -> CheckStatus {
        self.environment
            .as_ref()
            .map_or(CheckStatus::Ok, EnvironmentCheck::status)
    }

    /// Evaluates the Event Log status.
    ///
    /// SCM failure events do not degrade a currently `Running` service so
    /// historical restarts/timeouts never turn a healthy machine `Degraded`.
    #[must_use]
    pub fn event_log_status(&self) -> CheckStatus {
        let Some(event_log) = &self.event_log else {
            return CheckStatus::Ok;
        };
        if !event_log.defender_events.is_empty() {
            CheckStatus::Error
        } else if !event_log.scm_events.is_empty() && self.service != ServiceCheck::Running {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        }
    }

    /// Computes the deterministic root cause ordered by precedence.
    #[must_use]
    pub fn classify_cause(&self) -> DoctorCause {
        if let Some(event_log) = &self.event_log {
            if !event_log.defender_events.is_empty() {
                return DoctorCause::DefenderQuarantine;
            }
        }
        if let Some(env) = &self.environment {
            if !env.motw_files.is_empty() {
                return DoctorCause::MarkOfTheWeb;
            }
            if !env.path_issues.is_empty() {
                return DoctorCause::InvalidInstallPath;
            }
        }
        let service_not_running = self.service != ServiceCheck::Running;
        if service_not_running {
            if let Some(event_log) = &self.event_log {
                if event_log
                    .scm_events
                    .iter()
                    .any(|e| e.decoded_error.map(|d| d.code) == Some(1072))
                {
                    return DoctorCause::ServiceMarkedForDelete;
                }
            }
        }
        if self.service_start_mode == Some(ServiceStartMode::Disabled)
            || (service_not_running
                && self.event_log.as_ref().is_some_and(|log| {
                    log.scm_events
                        .iter()
                        .any(|e| e.decoded_error.map(|d| d.code) == Some(1058))
                }))
        {
            return DoctorCause::ServiceDisabled;
        }
        if service_not_running
            && self
                .event_log
                .as_ref()
                .is_some_and(|log| !log.scm_events.is_empty())
        {
            return DoctorCause::ScmFatalError;
        }
        if matches!(
            self.bfe,
            Some(ServiceCheck::Stopped | ServiceCheck::NotInstalled)
        ) {
            return DoctorCause::BfeStopped;
        }
        if matches!(
            self.driver,
            DriverCheck::Missing
                | DriverCheck::AccessDenied
                | DriverCheck::InvalidSignature
                | DriverCheck::Unsigned
                | DriverCheck::UnsupportedVersion { .. }
        ) {
            return DoctorCause::DriverMissingOrUnsigned;
        }
        if self.conflicts.detected() {
            return DoctorCause::ConflictingDpiTool;
        }
        if matches!(self.config, ConfigCheck::Invalid { .. }) {
            return DoctorCause::InvalidConfig;
        }
        if self.fail_open.status() != CheckStatus::Ok {
            return DoctorCause::FailOpenDegraded;
        }
        if self.tcp_timestamps_status() != CheckStatus::Ok {
            return DoctorCause::TcpTimestampsDisabled;
        }
        DoctorCause::Healthy
    }

    /// Evaluates the optional TCP timestamps check status.
    #[must_use]
    pub fn tcp_timestamps_status(&self) -> CheckStatus {
        self.tcp_timestamps
            .as_ref()
            .map_or(CheckStatus::Ok, TcpTimestampsCheck::status)
    }

    /// Возвращает итог по худшему статусу проверок.
    #[must_use]
    pub fn verdict(&self) -> DoctorVerdict {
        let statuses = [
            self.service.status(),
            self.service_start_status(),
            self.driver.status(),
            self.config.status(),
            self.conflicts.status(),
            self.bfe_status(),
            self.fail_open.status(),
            self.environment_status(),
            self.event_log_status(),
            self.tcp_timestamps_status(),
        ];
        if statuses.contains(&CheckStatus::Error) {
            DoctorVerdict::Failed
        } else if statuses.contains(&CheckStatus::Warning) {
            DoctorVerdict::Degraded
        } else {
            DoctorVerdict::Healthy
        }
    }

    /// Возвращает true только при полностью здоровой системе.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.verdict() == DoctorVerdict::Healthy
    }
}

/// Read-only источник наблюдений для doctor.
///
/// Все методы принимают `&self` и возвращают уже сформированное наблюдение;
/// мутаторов нет, поэтому запуск doctor не может изменить систему.
pub trait DoctorProbes {
    /// Наблюдает состояние службы AdaptiveDPI.
    fn service(&self) -> ServiceCheck;
    /// Observes the SCM startup mode when available.
    fn service_start_mode(&self) -> Option<ServiceStartMode> {
        None
    }
    /// Наблюдает состояние драйвера и подписи.
    fn driver(&self) -> DriverCheck;
    /// Загружает и валидирует конфигурацию без активации.
    fn config(&self) -> ConfigObservation;
    /// Ищет конфликтующие службы и процессы.
    fn conflicts(&self) -> ConflictReport;
    /// Наблюдает состояние службы `BFE` (Base Filtering Engine), когда доступно.
    fn bfe(&self) -> Option<ServiceCheck> {
        None
    }
    /// Audits the install path and `:Zone.Identifier` markers when available.
    fn environment(&self) -> Option<EnvironmentCheck> {
        None
    }
    /// Queries Windows Event Log (SCM + Defender) read-only when available.
    fn event_log(&self) -> Option<EventLogReport> {
        None
    }
    /// Probes Windows `Tcp1323Opts` read-only when `tcp_ts` strategies are enabled.
    fn tcp_timestamps(&self, _active_ts_strategies: &[String]) -> Option<TcpTimestampsCheck> {
        None
    }
    /// Наблюдает состояние fail-open по уже собранным наблюдениям.
    ///
    /// Служба и ёмкость очереди передаются аргументами: doctor опрашивает их
    /// один раз за запуск, а не повторно внутри fail-open.
    fn fail_open(&self, service: ServiceCheck, queue_capacity: Option<u32>) -> FailOpenCheck;
}

/// Собирает отчёт, опрашивая каждую проверку ровно один раз.
///
/// Служба и конфигурация передаются в fail-open, поэтому второй запрос SCM и
/// второе чтение конфигурации не выполняются.
#[must_use]
pub fn run(probes: &dyn DoctorProbes) -> DoctorReport {
    let service = probes.service();
    let config = probes.config();
    let tcp_timestamps = probes.tcp_timestamps(&config.active_ts_strategies);
    let mut report = DoctorReport {
        service,
        service_start_mode: probes.service_start_mode(),
        driver: probes.driver(),
        config: config.check,
        conflicts: probes.conflicts(),
        bfe: probes.bfe(),
        fail_open: probes.fail_open(service, config.queue_capacity),
        selection: None,
        dns_fallback: Some(DNS_FALLBACK_NO_SOURCE.to_owned()),
        environment: probes.environment(),
        event_log: probes.event_log(),
        tcp_timestamps,
        primary_cause: None,
    };
    report.primary_cause = Some(report.classify_cause());
    report
}

/// Набор заранее заданных наблюдений без опроса машины.
///
/// Конструктор принимает наблюдения явно: это литеральный набор для тестов
/// контрактов, а не доказательство состояния системы. Production-пути
/// обязаны использовать [`SystemProbes`] или отчёт службы.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticProbes {
    service: ServiceCheck,
    driver: DriverCheck,
    config: ConfigCheck,
    conflicts: ConflictReport,
    bfe: Option<ServiceCheck>,
    fail_open: FailOpenCheck,
}

impl StaticProbes {
    /// Создаёт набор из явно переданных наблюдений.
    ///
    /// Значения не получены с машины и не являются evidence; production-код
    /// не должен строить отчёт из этого конструктора.
    #[must_use]
    pub fn new(
        service: ServiceCheck,
        driver: DriverCheck,
        config: ConfigCheck,
        conflicts: ConflictReport,
        fail_open: FailOpenCheck,
    ) -> Self {
        Self {
            service,
            driver,
            config,
            conflicts,
            bfe: None,
            fail_open,
        }
    }

    /// Заменяет наблюдение службы `BFE`.
    #[must_use]
    pub fn with_bfe(mut self, bfe: ServiceCheck) -> Self {
        self.bfe = Some(bfe);
        self
    }

    /// Заменяет наблюдение службы.
    #[must_use]
    pub fn with_service(mut self, service: ServiceCheck) -> Self {
        self.service = service;
        self
    }

    /// Заменяет наблюдение драйвера.
    #[must_use]
    pub fn with_driver(mut self, driver: DriverCheck) -> Self {
        self.driver = driver;
        self
    }

    /// Заменяет результат проверки конфигурации.
    #[must_use]
    pub fn with_config(mut self, config: ConfigCheck) -> Self {
        self.config = config;
        self
    }

    /// Заменяет наблюдение конфликтов.
    #[must_use]
    pub fn with_conflicts(mut self, conflicts: ConflictReport) -> Self {
        self.conflicts = conflicts;
        self
    }

    /// Заменяет наблюдение fail-open.
    #[must_use]
    pub fn with_fail_open(mut self, fail_open: FailOpenCheck) -> Self {
        self.fail_open = fail_open;
        self
    }
}

impl DoctorProbes for StaticProbes {
    fn service(&self) -> ServiceCheck {
        self.service
    }

    fn driver(&self) -> DriverCheck {
        self.driver
    }

    fn config(&self) -> ConfigObservation {
        ConfigObservation {
            check: self.config.clone(),
            queue_capacity: None,
            active_ts_strategies: Vec::new(),
        }
    }

    fn conflicts(&self) -> ConflictReport {
        self.conflicts.clone()
    }

    fn bfe(&self) -> Option<ServiceCheck> {
        self.bfe
    }

    fn fail_open(&self, _service: ServiceCheck, _queue_capacity: Option<u32>) -> FailOpenCheck {
        self.fail_open
    }
}

/// Read-only наблюдения с локальной машины.
///
/// Проверяются служба AdaptiveDPI, драйвер/подпись WinDivert, конфликты и
/// конфигурация. Fail-open локально остаётся `Unknown` или
/// `AdapterNotRunning`: адаптер и очередь не наблюдаются, а `Ready` требует
/// evidence от службы через IPC. Поэтому локальный отчёт не может быть
/// `Healthy` по fail-open до подключения сервиса.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemProbes {
    config_dir: PathBuf,
    driver_path: PathBuf,
    install_root: Option<PathBuf>,
}

impl SystemProbes {
    /// Создаёт наблюдения для явных путей.
    #[must_use]
    pub fn new(config_dir: impl Into<PathBuf>, driver_path: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            driver_path: driver_path.into(),
            install_root: None,
        }
    }

    /// Sets the explicit AdaptiveDPI installation root for environment and
    /// Defender Event Log audits.
    #[must_use]
    pub fn with_install_root(mut self, install_root: impl Into<PathBuf>) -> Self {
        self.install_root = Some(install_root.into());
        self
    }

    /// Подбирает пути рядом с бинарником и в системном каталоге драйверов.
    ///
    /// Конфигурация ищется рядом с бинарником, затем в
    /// `%ProgramData%\AdaptiveDPI` (куда её кладёт установщик) и
    /// только потом в текущем каталоге. Каталоги без документов конфигурации
    /// пропускаются, чтобы пустая распаковка не перекрывала установленную.
    #[must_use]
    pub fn discover() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf));
        let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let config_dir = first_usable_config_dir(config_dir_candidates(
            exe_dir.as_deref(),
            program_data_config_dir(),
            &current_dir,
        ));
        let driver_path = discover_driver_path(
            exe_dir.as_deref(),
            program_files_driver_path(),
            system_driver_path(),
        );
        let install_root = discover_install_root(exe_dir, program_files_driver_path());
        Self {
            config_dir,
            driver_path,
            install_root,
        }
    }

    /// Возвращает каталог конфигурации.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Возвращает проверяемый путь драйвера.
    #[must_use]
    pub fn driver_path(&self) -> &Path {
        &self.driver_path
    }
}

/// Reads the registered startup mode on Windows.
#[must_use]
pub fn probe_service_start_mode() -> Option<ServiceStartMode> {
    #[cfg(windows)]
    return Some(crate::service_manager_windows::service_start_mode());
    #[cfg(not(windows))]
    None
}

impl DoctorProbes for SystemProbes {
    fn service_start_mode(&self) -> Option<ServiceStartMode> {
        probe_service_start_mode()
    }

    fn service(&self) -> ServiceCheck {
        #[cfg(windows)]
        let state = windows_probe::service_state(SERVICE_NAME);
        #[cfg(not(windows))]
        let state = ServiceCheck::Unknown;
        state
    }

    fn driver(&self) -> DriverCheck {
        #[cfg(windows)]
        let check = windows_probe::driver_check(&self.driver_path);
        #[cfg(not(windows))]
        let check = driver_file_state(&self.driver_path);
        check
    }

    fn config(&self) -> ConfigObservation {
        config_observation(&self.config_dir)
    }

    fn conflicts(&self) -> ConflictReport {
        #[cfg(windows)]
        let conflicts = windows_probe::conflicts();
        #[cfg(not(windows))]
        let conflicts = ConflictReport::default();
        conflicts
    }

    fn bfe(&self) -> Option<ServiceCheck> {
        Some(probe_bfe())
    }

    fn environment(&self) -> Option<EnvironmentCheck> {
        let install_root = self.install_root.as_deref()?;
        Some(EnvironmentCheck {
            path_issues: audit_install_path(install_root),
            motw_files: check_zone_identifiers(install_root),
        })
    }

    fn event_log(&self) -> Option<EventLogReport> {
        #[cfg(windows)]
        {
            let install_root = self.install_root.as_deref().unwrap_or(Path::new(""));
            Some(query_event_log(SERVICE_NAME, install_root))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn fail_open(&self, service: ServiceCheck, queue_capacity: Option<u32>) -> FailOpenCheck {
        local_fail_open(service, queue_capacity)
    }

    fn tcp_timestamps(&self, active_ts_strategies: &[String]) -> Option<TcpTimestampsCheck> {
        probe_tcp_timestamps(active_ts_strategies)
    }
}

/// Picks the AdaptiveDPI install root without falling back to `System32\drivers` or `.`.
fn discover_install_root(
    exe_dir: Option<PathBuf>,
    program_files_driver: Option<PathBuf>,
) -> Option<PathBuf> {
    let pf_root = program_files_driver
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|d| is_candidate_install_root(d));
    if let Some(dir) = exe_dir.filter(|d| is_candidate_install_root(d)) {
        let has_service_artifacts =
            dir.join(DRIVER_FILE).exists() || dir.join("adpi-service.exe").exists();
        if !has_service_artifacts {
            let is_service_subdir = dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("service"));
            if is_service_subdir {
                if let Some(parent) = dir.parent().filter(|p| is_candidate_install_root(p)) {
                    if parent.join(DRIVER_FILE).exists() || parent.join("adpi-service.exe").exists()
                    {
                        return Some(parent.to_path_buf());
                    }
                }
            }
            if let Some(pf) = pf_root {
                return Some(pf);
            }
        }
        return Some(dir);
    }
    pf_root
}

fn is_candidate_install_root(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
    !norm.is_empty() && norm != "." && !norm.ends_with(r"\system32\drivers")
}

/// Production-путь локального doctor: adapter_observed всегда false.
fn local_fail_open(service: ServiceCheck, capacity: Option<u32>) -> FailOpenCheck {
    fail_open_check(service, capacity, LOCAL_ADAPTER_OBSERVED)
}

/// Кандидаты каталога конфигурации в порядке приоритета.
fn config_dir_candidates(
    exe_dir: Option<&Path>,
    program_data: Option<PathBuf>,
    current_dir: &Path,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(3);
    if let Some(directory) = exe_dir {
        candidates.push(directory.join("config"));
    }
    if let Some(directory) = program_data {
        candidates.push(directory);
    }
    candidates.push(current_dir.join("config"));
    candidates
}

/// Возвращает первый пригодный каталог, иначе последний кандидат.
fn first_usable_config_dir(candidates: Vec<PathBuf>) -> PathBuf {
    let fallback = candidates
        .last()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("config"));
    candidates
        .into_iter()
        .find(|directory| is_usable_config_dir(directory))
        .unwrap_or(fallback)
}

/// Каталог пригоден, если в нём есть активный снимок или полный набор
/// исходных документов.
///
/// Пустой или неполный каталог рядом с бинарником (например, от неполной
/// распаковки) не должен скрывать установленную конфигурацию в ProgramData.
/// Каталог с полным, но испорченным набором остаётся выбранным: doctor обязан
/// сообщить об ошибке, а не молча взять другую копию.
fn is_usable_config_dir(directory: &Path) -> bool {
    if !directory.is_dir() {
        return false;
    }
    if directory.join(ACTIVE_FILE_NAME).is_file() {
        return true;
    }
    [DOMAINS_FILE, SERVICE_FILE, STRATEGIES_FILE]
        .iter()
        .all(|name| directory.join(name).is_file())
}

/// Каталог конфигурации установщика в `%ProgramData%\AdaptiveDPI`.
fn program_data_config_dir() -> Option<PathBuf> {
    std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map(|root| root.join("AdaptiveDPI"))
}

fn program_files_driver_path() -> Option<PathBuf> {
    let root = std::env::var_os("ProgramFiles").filter(|value| !value.is_empty())?;
    let path = PathBuf::from(root).join("AdaptiveDPI").join(DRIVER_FILE);
    path.is_file().then_some(path)
}

fn discover_driver_path(
    exe_dir: Option<&Path>,
    program_files_driver: Option<PathBuf>,
    system_driver: Option<PathBuf>,
) -> PathBuf {
    exe_dir
        .map(|directory| directory.join(DRIVER_FILE))
        .filter(|path| path.is_file())
        .or(program_files_driver)
        .or(system_driver)
        .unwrap_or_else(|| PathBuf::from(DRIVER_FILE))
}

fn system_driver_path() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot")?;
    let path = PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join(DRIVER_FILE);
    path.is_file().then_some(path)
}

fn driver_file_state(path: &Path) -> DriverCheck {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => DriverCheck::PresentUnverified,
        Ok(_) => DriverCheck::Missing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DriverCheck::Missing,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            DriverCheck::AccessDenied
        }
        Err(_) => DriverCheck::Unknown,
    }
}

/// Читает действующую конфигурацию один раз и отдаёт проверку вместе с ёмкостью.
///
/// `FileConfigStore::open` предпочитает `active.toml`, если снимок существует,
/// и только иначе читает три исходных документа. Валидация выполняется тем же
/// store, поэтому doctor не открывает конфигурацию повторно.
fn config_observation(directory: &Path) -> ConfigObservation {
    match FileConfigStore::open(directory, Arc::new(SystemClock::new())) {
        Ok(store) => {
            let bundle = store.current();
            let active_ts_strategies = active_ts_strategies(&bundle);
            ConfigObservation {
                check: ConfigCheck::Valid,
                queue_capacity: Some(bundle.service.queue.capacity),
                active_ts_strategies,
            }
        }
        Err(error) => ConfigObservation {
            check: ConfigCheck::Invalid {
                problems: config_error_problems(&error),
            },
            queue_capacity: None,
            active_ts_strategies: Vec::new(),
        },
    }
}

#[cfg(test)]
fn config_check(directory: &Path) -> ConfigCheck {
    config_observation(directory).check
}

fn validation_problems(issues: &[ValidationIssue]) -> Vec<ConfigProblem> {
    let mut problems: Vec<ConfigProblem> = issues
        .iter()
        .map(|issue| match issue.code() {
            ValidationCode::UnsupportedVersion => ConfigProblem::UnsupportedVersion,
            ValidationCode::ThresholdOutOfRange => ConfigProblem::ThresholdOutOfRange,
            ValidationCode::InvalidFilter
            | ValidationCode::InvalidQuicConfig
            | ValidationCode::InvalidVoiceConfig
            | ValidationCode::InvalidDnsPin => ConfigProblem::InvalidFilter,
            ValidationCode::UnsafeTransport => ConfigProblem::UnsafeTransport,
            ValidationCode::UnsafeStartMode => ConfigProblem::UnsafeStartMode,
            ValidationCode::UnsafeAutoSwitch => ConfigProblem::UnsafeAutoSwitch,
            ValidationCode::UnsafeUpdatePolicy => ConfigProblem::UnsafeUpdatePolicy,
            ValidationCode::EmptyAllowlist => ConfigProblem::EmptyAllowlist,
            ValidationCode::UnknownStrategy => ConfigProblem::UnknownStrategy,
            ValidationCode::DuplicateStrategy => ConfigProblem::DuplicateStrategy,
            ValidationCode::InvalidStrategyId => ConfigProblem::InvalidStrategyId,
            ValidationCode::MissingStrategyCandidates => ConfigProblem::MissingStrategyCandidates,
            ValidationCode::InvalidPattern => ConfigProblem::InvalidPattern,
            ValidationCode::DuplicatePattern => ConfigProblem::DuplicatePattern,
            ValidationCode::UnknownStrategyId => ConfigProblem::UnknownStrategyId,
            ValidationCode::MissingStrategyParameter => ConfigProblem::MissingStrategyParameter,
            ValidationCode::UnknownStrategyParameter => ConfigProblem::UnknownStrategyParameter,
            ValidationCode::InvalidStrategyParameter => ConfigProblem::InvalidStrategyParameter,
            ValidationCode::InvalidStrategySteps => ConfigProblem::InvalidStrategySteps,
        })
        .collect();
    problems.sort_unstable();
    problems.dedup();
    problems
}

fn config_error_problems(error: &ConfigError) -> Vec<ConfigProblem> {
    match error {
        ConfigError::Validation(validation) => validation_problems(validation.issues()),
        ConfigError::Io { .. } => vec![ConfigProblem::Io],
        ConfigError::Parse { .. } => vec![ConfigProblem::Parse],
        ConfigError::UnsupportedVersion { .. } => vec![ConfigProblem::UnsupportedVersion],
        ConfigError::IncompatibleSnapshot { .. } => vec![ConfigProblem::IncompatibleSnapshot],
        ConfigError::StaleState { .. } => vec![ConfigProblem::StaleState],
        ConfigError::VersionOverflow => vec![ConfigProblem::VersionOverflow],
        ConfigError::Locked { .. } => vec![ConfigProblem::Locked],
    }
}

/// Read-only пробы через Win32 API.
///
/// Только запросы состояния: SCM query/enumerate, снимок процессов, проверка
/// подписи и версии файла. Ни один вызов не запускает, не останавливает и не
/// устанавливает службы, драйверы или маршруты.
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_probe {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA,
        ERROR_SERVICE_DOES_NOT_EXIST, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_SAFER_FLAG, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FFI_SIGNATURE,
        VS_FIXEDFILEINFO,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceStatusEx, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE,
        SERVICE_DRIVER, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS, SERVICE_WIN32,
    };

    use super::{
        classify_conflicts, driver_file_state, service_check_from_state, ConflictReport,
        DriverCheck, ServiceCheck, WINDIVERT_SERVICE_NAME,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SignatureState {
        Valid,
        Invalid,
        Unsigned,
        Unverified,
    }

    pub(super) fn read_tcp1323_opts() -> super::Tcp1323RegistryState {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
            KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_DWORD,
        };

        struct KeyGuard(HKEY);
        impl Drop for KeyGuard {
            fn drop(&mut self) {
                // SAFETY: handle was returned by RegOpenKeyExW and is closed exactly once.
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }

        let subkey = wide(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
        let value_name = wide("Tcp1323Opts");
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: subkey is NUL-terminated UTF-16; strictly read-only flags are used.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if open_status == ERROR_ACCESS_DENIED {
            return super::Tcp1323RegistryState::AccessDenied;
        }
        if open_status != ERROR_SUCCESS {
            return super::Tcp1323RegistryState::Error(open_status);
        }
        let _guard = KeyGuard(hkey);

        let mut reg_type = 0u32;
        let mut value = 0u32;
        let mut len = u32::try_from(size_of::<u32>()).unwrap_or(4);
        // SAFETY: hkey is open for query, value_name is NUL-terminated UTF-16,
        // and the output buffer is a valid 4-byte u32.
        let query_status = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                (&mut value as *mut u32).cast::<u8>(),
                &mut len,
            )
        };
        match query_status {
            ERROR_SUCCESS => {
                if reg_type == REG_DWORD && len == 4 {
                    super::Tcp1323RegistryState::Present(value)
                } else {
                    super::Tcp1323RegistryState::UnsupportedType
                }
            }
            ERROR_FILE_NOT_FOUND => super::Tcp1323RegistryState::Absent,
            ERROR_ACCESS_DENIED => super::Tcp1323RegistryState::AccessDenied,
            other => super::Tcp1323RegistryState::Error(other),
        }
    }

    pub(super) fn service_state(name: &str) -> ServiceCheck {
        let scm = match open_sc_manager(SC_MANAGER_CONNECT) {
            Ok(handle) => handle,
            Err(state) => return state,
        };
        let name = wide(name);

        // SAFETY: описатель SCM валиден, строка имени NUL-терминирована и
        // живёт до конца вызова; доступ запрошен только на чтение статуса.
        let service = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if service.is_null() {
            // SAFETY: GetLastError безопасен сразу после неуспешного вызова.
            let code = unsafe { GetLastError() };
            // SAFETY: описатель SCM получен выше и больше не используется.
            unsafe { CloseServiceHandle(scm) };
            return service_error(code);
        }

        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        // SAFETY: буфер указывает на SERVICE_STATUS_PROCESS и имеет его размер,
        // needed — валидный out-параметр; описатель службы открыт на чтение.
        let queried = unsafe {
            QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        let code = if queried == 0 {
            // SAFETY: GetLastError безопасен сразу после неуспешного вызова.
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: оба описателя получены в этой функции и больше не нужны.
        unsafe {
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
        }

        if queried == 0 {
            service_error(code)
        } else {
            service_check_from_state(status.dwCurrentState)
        }
    }

    pub(super) fn driver_check(path: &Path) -> DriverCheck {
        match driver_file_state(path) {
            DriverCheck::PresentUnverified => {}
            other => return other,
        }

        match signature_state(path) {
            SignatureState::Invalid => return DriverCheck::InvalidSignature,
            SignatureState::Unsigned => return DriverCheck::Unsigned,
            SignatureState::Unverified => return DriverCheck::PresentUnverified,
            SignatureState::Valid => {}
        }

        match service_state(WINDIVERT_SERVICE_NAME) {
            ServiceCheck::Running => {}
            ServiceCheck::AccessDenied => return DriverCheck::AccessDenied,
            ServiceCheck::Paused
            | ServiceCheck::Stopped
            | ServiceCheck::NotInstalled
            | ServiceCheck::Unknown => {
                return DriverCheck::PresentUnverified;
            }
        }

        match file_version(path) {
            Some((major, minor))
                if major == crate::divert::SUPPORTED_VERSION_MAJOR
                    && minor == crate::divert::SUPPORTED_VERSION_MINOR =>
            {
                DriverCheck::Ready { major, minor }
            }
            Some((major, minor)) => DriverCheck::UnsupportedVersion { major, minor },
            None => DriverCheck::PresentUnverified,
        }
    }

    pub(super) fn conflicts() -> ConflictReport {
        let Some(names) = active_service_names() else {
            return ConflictReport::default();
        };
        let Ok(processes) = list_processes() else {
            return ConflictReport::default();
        };

        classify_conflicts(&names, &processes)
    }

    fn open_sc_manager(access: u32) -> Result<*mut c_void, ServiceCheck> {
        // SAFETY: локальная машина и активная база данных заданы как null,
        // запрошен только доступ, перечисленный вызывающим кодом.
        let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        if handle.is_null() {
            // SAFETY: GetLastError безопасен сразу после неуспешного вызова.
            Err(service_error(unsafe { GetLastError() }))
        } else {
            Ok(handle)
        }
    }

    fn service_error(code: u32) -> ServiceCheck {
        match code {
            ERROR_ACCESS_DENIED => ServiceCheck::AccessDenied,
            ERROR_SERVICE_DOES_NOT_EXIST => ServiceCheck::NotInstalled,
            _ => ServiceCheck::Unknown,
        }
    }

    fn active_service_names() -> Option<Vec<String>> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE).ok()?;
        // Буфер выровнен под ENUM_SERVICE_STATUS_PROCESSW: API возвращает
        // массив структур, поэтому чтение через Vec<u8> и from_raw_parts было
        // бы UB при недостаточном выравнивании.
        let mut buffer: Vec<ENUM_SERVICE_STATUS_PROCESSW> = Vec::new();
        let mut returned = 0u32;
        let mut attempts = 0u32;

        loop {
            let mut needed = 0u32;
            let mut resume = 0u32;
            let byte_len = buffer
                .len()
                .saturating_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>());
            // SAFETY: буфер либо пуст с размером 0 (запрос нужного размера),
            // либо выровнен под структуры и вмещает byte_len байт; остальные
            // параметры — валидные out-указатели, SCM открыт на перечисление.
            let listed = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32 | SERVICE_DRIVER,
                    SERVICE_ACTIVE,
                    buffer.as_mut_ptr().cast(),
                    u32::try_from(byte_len).unwrap_or(u32::MAX),
                    &mut needed,
                    &mut returned,
                    &mut resume,
                    std::ptr::null(),
                )
            };
            if listed != 0 {
                break;
            }
            // SAFETY: GetLastError безопасен сразу после неуспешного вызова.
            let code = unsafe { GetLastError() };
            attempts += 1;
            if code != ERROR_MORE_DATA || needed == 0 || attempts > 4 {
                // SAFETY: описатель SCM больше не нужен.
                unsafe { CloseServiceHandle(scm) };
                return None;
            }
            let elements = (needed as usize)
                .div_ceil(size_of::<ENUM_SERVICE_STATUS_PROCESSW>())
                .max(1);
            buffer = vec![ENUM_SERVICE_STATUS_PROCESSW::default(); elements];
        }

        let count = returned as usize;
        if count > buffer.len() {
            // SAFETY: описатель SCM больше не нужен.
            unsafe { CloseServiceHandle(scm) };
            return None;
        }
        let names = names_from_entries(&buffer[..count]);
        // SAFETY: описатель SCM больше не нужен.
        unsafe { CloseServiceHandle(scm) };
        Some(names)
    }

    pub(super) fn names_from_entries(entries: &[ENUM_SERVICE_STATUS_PROCESSW]) -> Vec<String> {
        entries
            .iter()
            .filter_map(|entry| wide_at(entry.lpServiceName))
            .collect()
    }

    fn list_processes() -> Result<Vec<(String, u32)>, ()> {
        // SAFETY: снимок создаётся только для чтения списка процессов.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(());
        }

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..PROCESSENTRY32W::default()
        };

        let mut processes = Vec::new();
        // SAFETY: структура инициализирована, dwSize задан, снимок валиден.
        let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
        while more != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            processes.push((name, entry.th32ProcessID));
            // SAFETY: снимок и структура те же, что и для первого вызова.
            more = unsafe { Process32NextW(snapshot, &mut entry) };
        }

        // SAFETY: снимок получен выше и больше не используется.
        unsafe { CloseHandle(snapshot) };
        Ok(processes)
    }

    fn signature_state(path: &Path) -> SignatureState {
        let path = wide(&path.to_string_lossy());
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            ..WINTRUST_FILE_INFO::default()
        };

        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            // CACHE_ONLY_URL_RETRIEVAL не даёт WinVerifyTrust ходить в сеть:
            // doctor остаётся локальным. Цепочка, которой нет в кэше, может
            // вернуть CERT_E_CHAINING и тогда трактуется как PresentUnverified.
            dwProvFlags: WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..WINTRUST_DATA::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: путь жив до конца вызова, WINTRUST_DATA заполнена по
        // контракту WinVerifyTrust, окно не создаётся (WTD_UI_NONE).
        let status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        };

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: закрывает состояние предыдущего вызова с теми же данными.
        let _ = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        };

        if status == 0 {
            SignatureState::Valid
        } else {
            classify_signature(status)
        }
    }

    fn classify_signature(status: i32) -> SignatureState {
        // TRUST_E_NOSIGNATURE — файл без подписи.
        // TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, CERT_E_CHAINING
        // и CRYPT_E_NOT_FOUND означают, что провайдер не смог оценить файл
        // (в том числе из-за CACHE_ONLY), а не что подпись поддельна.
        match status as u32 {
            0x800B_0100 => SignatureState::Unsigned,
            0x800B_0001 | 0x800B_0003 | 0x800B_010A | 0x8009_2004 => SignatureState::Unverified,
            _ => SignatureState::Invalid,
        }
    }

    fn file_version(path: &Path) -> Option<(u64, u64)> {
        let path = wide(&path.to_string_lossy());
        let mut handle = 0u32;
        // SAFETY: путь NUL-терминирован и жив до конца функции.
        let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut handle) };
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: буфер выделен под size байт, путь валиден.
        let loaded =
            unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, buffer.as_mut_ptr().cast()) };
        if loaded == 0 {
            return None;
        }

        let root = wide("\\");
        let mut value: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: buffer содержит блок версии, root — NUL-терминированный
        // подблок; value и len — валидные out-параметры.
        let found =
            unsafe { VerQueryValueW(buffer.as_ptr().cast(), root.as_ptr(), &mut value, &mut len) };
        if found == 0 || value.is_null() {
            return None;
        }

        // SAFETY: VerQueryValueW для корневого блока возвращает указатель на
        // буфер длиной len байт внутри buffer, который живёт до конца функции.
        let bytes = unsafe { std::slice::from_raw_parts(value.cast::<u8>(), len as usize) };
        parse_fixed_file_version_bytes(bytes)
    }

    /// Reads `(major, minor)` from a raw `VS_FIXEDFILEINFO` byte slice without assuming alignment.
    pub(super) fn parse_fixed_file_version_bytes(bytes: &[u8]) -> Option<(u64, u64)> {
        if bytes.len() < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        // SAFETY: `bytes.len() >= size_of::<VS_FIXEDFILEINFO>()`; `read_unaligned`
        // avoids alignment UB on byte buffers returned by `GetFileVersionInfoW`.
        let info = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<VS_FIXEDFILEINFO>()) };
        if info.dwSignature != VS_FFI_SIGNATURE as u32 {
            return None;
        }
        Some((
            u64::from(info.dwFileVersionMS >> 16),
            u64::from(info.dwFileVersionMS & 0xffff),
        ))
    }

    fn wide_at(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: указатель получен из буфера Win32 API и NUL-терминирован;
        // ограничение длины не даёт уйти за пределы при неожиданных данных.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
            if len > 1_024 {
                return None;
            }
        }
        // SAFETY: первые len единиц проверены как ненулевые и доступные.
        Some(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(ptr, len)
        }))
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_accepts_delayed_auto_and_rejects_plain_auto() {
        let mut report = run(&healthy_probes());
        report.service_start_mode = Some(crate::service_manager::ServiceStartMode::DelayedAuto);
        assert_eq!(report.verdict(), DoctorVerdict::Healthy);
        report.service_start_mode = Some(crate::service_manager::ServiceStartMode::Auto);
        assert_eq!(report.verdict(), DoctorVerdict::Failed);
    }

    fn healthy_probes() -> StaticProbes {
        StaticProbes::new(
            ServiceCheck::Running,
            DriverCheck::Ready { major: 2, minor: 2 },
            ConfigCheck::Valid,
            ConflictReport::checked(),
            FailOpenCheck::Ready {
                queue_capacity: 4096,
            },
        )
    }

    #[test]
    fn verdict_uses_the_worst_status() {
        let mut report = run(&healthy_probes());
        assert_eq!(report.verdict(), DoctorVerdict::Healthy);

        report.service = ServiceCheck::Stopped;
        assert_eq!(report.verdict(), DoctorVerdict::Degraded);

        report.driver = DriverCheck::Missing;
        assert_eq!(report.verdict(), DoctorVerdict::Failed);
        assert!(!report.is_healthy());
    }

    #[test]
    fn unchecked_conflicts_are_not_success() {
        let conflicts = ConflictReport::default();
        assert!(!conflicts.checked);
        assert_eq!(conflicts.status(), CheckStatus::Warning);
    }

    #[test]
    fn missing_driver_file_is_reported_without_touching_the_system() {
        let path = std::env::temp_dir().join("adpi-absent-driver-for-doctor.sys");
        assert_eq!(driver_file_state(&path), DriverCheck::Missing);
    }

    #[test]
    fn incompatible_snapshot_has_a_stable_doctor_problem() {
        let error = adpi_config::ConfigError::IncompatibleSnapshot {
            path: std::path::PathBuf::from("active.toml"),
            message: "future schema".to_owned(),
        };
        assert_eq!(
            config_error_problems(&error),
            vec![ConfigProblem::IncompatibleSnapshot]
        );
        assert_eq!(
            ConfigProblem::IncompatibleSnapshot.label(),
            "incompatible_snapshot"
        );
    }

    #[test]
    fn missing_config_directory_is_reported_as_io() {
        let path = std::env::temp_dir().join("adpi-absent-config-for-doctor");
        let _ = std::fs::remove_dir_all(&path);

        match config_check(&path) {
            ConfigCheck::Invalid { problems } => {
                assert!(problems.contains(&ConfigProblem::Io), "{problems:?}");
            }
            other => panic!("expected invalid config, got {other:?}"),
        }
    }

    #[test]
    fn config_directory_prefers_the_copy_next_to_the_binary() {
        let root =
            std::env::temp_dir().join(format!("adpi-doctor-discovery-exe-{}", std::process::id()));
        let exe = root.join("exe");
        let program_data = root.join("program-data");
        let current = root.join("current");
        let _ = std::fs::remove_dir_all(&root);
        for directory in [
            exe.join("config"),
            program_data.join("config"),
            current.join("config"),
        ] {
            std::fs::create_dir_all(&directory).unwrap();
            for name in [SERVICE_FILE, DOMAINS_FILE, STRATEGIES_FILE] {
                std::fs::write(directory.join(name), "version = 1\n").unwrap();
            }
        }

        let selected = first_usable_config_dir(config_dir_candidates(
            Some(&exe),
            Some(program_data.join("config")),
            &current,
        ));

        assert_eq!(selected, exe.join("config"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_directory_skips_incomplete_candidates_and_uses_program_data() {
        let root =
            std::env::temp_dir().join(format!("adpi-doctor-discovery-pd-{}", std::process::id()));
        let exe = root.join("exe");
        let program_data = root.join("program-data");
        let current = root.join("current");
        let _ = std::fs::remove_dir_all(&root);
        // Каталог рядом с бинарником неполон: его нельзя выбирать, иначе
        // doctor потеряет установленную конфигурацию.
        std::fs::create_dir_all(exe.join("config")).unwrap();
        std::fs::write(exe.join("config").join(SERVICE_FILE), "version = 1\n").unwrap();
        for directory in [program_data.join("config"), current.join("config")] {
            std::fs::create_dir_all(&directory).unwrap();
            for name in [SERVICE_FILE, DOMAINS_FILE, STRATEGIES_FILE] {
                std::fs::write(directory.join(name), "version = 1\n").unwrap();
            }
        }

        let selected = first_usable_config_dir(config_dir_candidates(
            Some(&exe),
            Some(program_data.join("config")),
            &current,
        ));

        assert_eq!(selected, program_data.join("config"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_directory_skips_an_empty_candidate() {
        let root = std::env::temp_dir().join(format!(
            "adpi-doctor-discovery-empty-{}",
            std::process::id()
        ));
        let exe = root.join("exe");
        let program_data = root.join("program-data");
        let current = root.join("current");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(exe.join("config")).unwrap();
        std::fs::create_dir_all(program_data.join("config")).unwrap();
        for name in [SERVICE_FILE, DOMAINS_FILE, STRATEGIES_FILE] {
            std::fs::write(program_data.join("config").join(name), "version = 1\n").unwrap();
        }

        let selected = first_usable_config_dir(config_dir_candidates(
            Some(&exe),
            Some(program_data.join("config")),
            &current,
        ));

        assert_eq!(selected, program_data.join("config"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn service_states_map_to_non_success_when_unverified() {
        use windows_sys::Win32::System::Services::{
            SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
        };

        assert_eq!(
            service_check_from_state(SERVICE_RUNNING),
            ServiceCheck::Running
        );
        assert_eq!(
            service_check_from_state(SERVICE_PAUSED),
            ServiceCheck::Paused
        );
        assert_eq!(
            service_check_from_state(SERVICE_STOPPED),
            ServiceCheck::Stopped
        );
        assert_eq!(
            service_check_from_state(SERVICE_START_PENDING),
            ServiceCheck::Stopped
        );
        assert_eq!(service_check_from_state(999), ServiceCheck::Unknown);
    }

    #[cfg(windows)]
    #[test]
    fn service_names_are_classified_without_touching_the_system() {
        assert_eq!(conflict_match("zapret"), Some(ConflictMatch::Zapret));
        assert_eq!(conflict_match("ZapretService"), Some(ConflictMatch::Zapret));
        assert_eq!(
            conflict_match("WinDivert1.4"),
            Some(ConflictMatch::ForeignWinDivert)
        );
        assert_eq!(conflict_match(WINDIVERT_SERVICE_NAME), None);
        assert_eq!(conflict_match("AdaptiveDPI"), None);
        assert_eq!(conflict_match("Dnscache"), None);
    }

    #[test]
    fn fail_open_requires_adapter_evidence_not_only_static_preconditions() {
        assert_eq!(
            fail_open_check(ServiceCheck::Running, Some(4096), true),
            FailOpenCheck::Ready {
                queue_capacity: 4096
            }
        );
        assert_eq!(
            fail_open_check(ServiceCheck::Running, Some(0), true),
            FailOpenCheck::QueueUnbounded
        );
        assert_eq!(
            fail_open_check(ServiceCheck::Running, None, true),
            FailOpenCheck::Unknown
        );
        assert_eq!(
            fail_open_check(ServiceCheck::Stopped, Some(4096), true),
            FailOpenCheck::AdapterNotRunning
        );
        assert_eq!(
            fail_open_check(ServiceCheck::AccessDenied, Some(4096), true),
            FailOpenCheck::Unknown
        );
        assert_eq!(
            fail_open_check(ServiceCheck::Unknown, Some(4096), true),
            FailOpenCheck::Unknown
        );
    }

    #[test]
    fn local_static_preconditions_cannot_report_fail_open_ready() {
        let check = fail_open_check(ServiceCheck::Running, Some(4096), false);

        assert_eq!(check, FailOpenCheck::Unknown);
        assert_ne!(check.status(), CheckStatus::Ok);
    }

    #[test]
    fn local_wiring_never_reports_fail_open_ready_even_for_a_running_service() {
        // Симулирует лучший локальный случай: служба Running и валидная
        // очередь. Если production-wiring заменит false на true, тест упадёт.
        let check = local_fail_open(ServiceCheck::Running, Some(4096));

        assert_eq!(check, FailOpenCheck::Unknown);
        assert_ne!(check.status(), CheckStatus::Ok);
    }

    #[test]
    fn system_probes_never_report_fail_open_ready_without_adapter_evidence() {
        let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let driver = std::env::temp_dir().join("adpi-absent-driver-for-fail-open.sys");
        let probes = SystemProbes::new(config, driver);

        let report = run(&probes);
        let check = report.fail_open;

        assert!(!matches!(check, FailOpenCheck::Ready { .. }), "{check:?}");
        assert_ne!(check.status(), CheckStatus::Ok);
    }

    #[cfg(windows)]
    #[test]
    fn service_name_parsing_reads_nul_terminated_entries() {
        use windows_sys::Win32::System::Services::ENUM_SERVICE_STATUS_PROCESSW;

        use super::windows_probe::names_from_entries;

        let first: Vec<u16> = "zapret\0".encode_utf16().collect();
        let second: Vec<u16> = "AdaptiveDPI\0".encode_utf16().collect();
        let entries = [
            ENUM_SERVICE_STATUS_PROCESSW {
                lpServiceName: first.as_ptr().cast_mut(),
                ..ENUM_SERVICE_STATUS_PROCESSW::default()
            },
            ENUM_SERVICE_STATUS_PROCESSW {
                lpServiceName: second.as_ptr().cast_mut(),
                ..ENUM_SERVICE_STATUS_PROCESSW::default()
            },
            ENUM_SERVICE_STATUS_PROCESSW {
                lpServiceName: std::ptr::null_mut(),
                ..ENUM_SERVICE_STATUS_PROCESSW::default()
            },
        ];

        assert_eq!(
            names_from_entries(&entries),
            vec!["zapret".to_owned(), "AdaptiveDPI".to_owned()]
        );
    }

    #[test]
    fn a_foreign_windivert_service_outranks_other_conflicts() {
        let report = ConflictReport {
            checked: true,
            zapret_service: Some("zapret".to_owned()),
            standalone_winws: Some(11),
            windivert_service: Some("WinDivert".to_owned()),
            ..ConflictReport::default()
        };

        assert_eq!(report.status(), CheckStatus::Error);
        assert!(report.summary().contains("zapret"));
        assert!(report.summary().contains("winws"));
        assert!(report.summary().contains("WinDivert"));
    }

    #[cfg(windows)]
    #[test]
    fn fixed_file_version_reads_unaligned_and_rejects_short_buffers() {
        use std::mem::size_of;
        use windows_sys::Win32::Storage::FileSystem::{VS_FFI_SIGNATURE, VS_FIXEDFILEINFO};

        use super::windows_probe::parse_fixed_file_version_bytes;

        let mut unaligned = vec![0u8; 1 + size_of::<VS_FIXEDFILEINFO>()];
        // VS_FIXEDFILEINFO layout: dwSignature (u32 @ 0), dwStrucVersion (u32 @ 4), dwFileVersionMS (u32 @ 8)
        unaligned[1..5].copy_from_slice(&(VS_FFI_SIGNATURE as u32).to_le_bytes());
        unaligned[9..13].copy_from_slice(&((2u32 << 16) | 2u32).to_le_bytes());

        assert_eq!(
            parse_fixed_file_version_bytes(&unaligned[1..]),
            Some((2, 2))
        );
        assert_eq!(
            parse_fixed_file_version_bytes(&unaligned[1..size_of::<VS_FIXEDFILEINFO>()]),
            None
        );
        assert_eq!(parse_fixed_file_version_bytes(&[]), None);
        let mut bad_sig = unaligned[1..].to_vec();
        bad_sig[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(parse_fixed_file_version_bytes(&bad_sig), None);
    }

    #[test]
    fn program_data_config_dir_points_to_product_root_without_config_subdir() {
        if let Some(dir) = super::program_data_config_dir() {
            assert!(dir.ends_with("AdaptiveDPI"), "{}", dir.display());
            assert!(
                !dir.ends_with("config"),
                "must not append legacy config subdir: {}",
                dir.display()
            );
        }
    }

    #[test]
    fn discover_driver_path_prefers_exe_dir_then_program_files_then_system32() {
        let fallback = super::discover_driver_path(
            None,
            Some(PathBuf::from(
                r"C:\Program Files\AdaptiveDPI\WinDivert64.sys",
            )),
            Some(PathBuf::from(
                r"C:\Windows\System32\drivers\WinDivert64.sys",
            )),
        );
        assert_eq!(
            fallback,
            PathBuf::from(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys")
        );
    }

    #[test]
    fn legacy_conflict_and_doctor_json_deserialize_with_defaults() {
        let legacy_conflicts = r#"{
            "checked": true,
            "zapret_service": null,
            "standalone_winws": 1234,
            "windivert_service": null
        }"#;
        let parsed_conflicts: ConflictReport =
            serde_json::from_str(legacy_conflicts).expect("legacy ConflictReport must parse");
        assert!(parsed_conflicts.checked);
        assert_eq!(parsed_conflicts.standalone_winws, Some(1234));
        assert_eq!(parsed_conflicts.standalone_winws2, None);
        assert_eq!(parsed_conflicts.goodbyedpi_service, None);
        assert_eq!(parsed_conflicts.standalone_goodbyedpi, None);
        assert_eq!(parsed_conflicts.ciadpi_service, None);
        assert_eq!(parsed_conflicts.standalone_ciadpi, None);
        assert_eq!(parsed_conflicts.spoofdpi_service, None);
        assert_eq!(parsed_conflicts.standalone_spoofdpi, None);
        assert_eq!(parsed_conflicts.status(), CheckStatus::Warning);

        let legacy_doctor = r#"{
            "service": { "state": "running" },
            "driver": { "state": "ready", "major": 2, "minor": 2 },
            "config": { "state": "valid" },
            "conflicts": {
                "checked": true,
                "zapret_service": null,
                "standalone_winws": null,
                "windivert_service": null
            },
            "fail_open": { "state": "ready", "queue_capacity": 4096 }
        }"#;
        let parsed_doctor: DoctorReport =
            serde_json::from_str(legacy_doctor).expect("legacy DoctorReport must parse");
        assert_eq!(parsed_doctor.bfe, None);
        assert_eq!(parsed_doctor.bfe_status(), CheckStatus::Ok);
        assert_eq!(parsed_doctor.verdict(), DoctorVerdict::Healthy);
    }

    #[test]
    fn synthetic_conflicts_detect_new_processes_and_services_without_os() {
        let services = vec![
            "GoodbyeDPI".to_owned(),
            "ByeDpiSvc".to_owned(),
            "SpoofDPI".to_owned(),
        ];
        let processes = vec![
            ("winws2.exe".to_owned(), 2001),
            ("GoodbyeDPI.EXE".to_owned(), 2002),
            ("ciadpi.exe".to_owned(), 2003),
            ("spoofdpi.exe".to_owned(), 2004),
        ];
        let report = classify_conflicts(&services, &processes);
        assert!(report.checked);
        assert!(report.detected());
        assert_eq!(report.status(), CheckStatus::Warning);
        assert_eq!(report.standalone_winws2, Some(2001));
        assert_eq!(report.goodbyedpi_service.as_deref(), Some("GoodbyeDPI"));
        assert_eq!(report.standalone_goodbyedpi, Some(2002));
        assert_eq!(report.ciadpi_service.as_deref(), Some("ByeDpiSvc"));
        assert_eq!(report.standalone_ciadpi, Some(2003));
        assert_eq!(report.spoofdpi_service.as_deref(), Some("SpoofDPI"));
        assert_eq!(report.standalone_spoofdpi, Some(2004));

        let summary = report.summary();
        assert!(summary.contains("winws2"), "{summary}");
        assert!(summary.contains("goodbyedpi"), "{summary}");
        assert!(summary.contains("ciadpi"), "{summary}");
        assert!(summary.contains("spoofdpi"), "{summary}");
    }

    #[test]
    fn synthetic_bfe_states_drive_doctor_verdict_without_os() {
        let running = run(&healthy_probes().with_bfe(ServiceCheck::Running));
        assert_eq!(running.bfe_status(), CheckStatus::Ok);
        assert_eq!(running.verdict(), DoctorVerdict::Healthy);

        let stopped = run(&healthy_probes().with_bfe(ServiceCheck::Stopped));
        assert_eq!(stopped.bfe_status(), CheckStatus::Error);
        assert_eq!(stopped.verdict(), DoctorVerdict::Failed);

        let missing = run(&healthy_probes().with_bfe(ServiceCheck::NotInstalled));
        assert_eq!(missing.bfe_status(), CheckStatus::Error);
        assert_eq!(missing.verdict(), DoctorVerdict::Failed);

        let unknown = run(&healthy_probes().with_bfe(ServiceCheck::Unknown));
        assert_eq!(unknown.bfe_status(), CheckStatus::Warning);
        assert_eq!(unknown.verdict(), DoctorVerdict::Degraded);
    }

    #[test]
    fn tcp_timestamps_evaluation_covers_all_states_and_degrades_report() {
        let active = vec!["tls_fake_ts_md5".to_owned()];

        let enabled = evaluate_tcp_timestamps(&active, Tcp1323RegistryState::Present(3));
        assert_eq!(enabled.status(), CheckStatus::Ok);
        assert!(enabled.timestamps_enabled);
        assert!(enabled.readable);
        assert_eq!(enabled.registry_value, Some(3));
        assert!(enabled.hint.is_none());

        for state in [
            Tcp1323RegistryState::Present(0),
            Tcp1323RegistryState::Absent,
        ] {
            let check = evaluate_tcp_timestamps(&active, state);
            assert_eq!(check.status(), CheckStatus::Warning);
            assert!(!check.timestamps_enabled);
            assert!(check.readable);
            assert_eq!(check.hint.as_deref(), Some(TCP_TIMESTAMPS_HINT));
        }

        for state in [
            Tcp1323RegistryState::AccessDenied,
            Tcp1323RegistryState::UnsupportedType,
            Tcp1323RegistryState::Error(5),
        ] {
            let check = evaluate_tcp_timestamps(&active, state);
            assert_eq!(check.status(), CheckStatus::Warning);
            assert!(!check.timestamps_enabled);
            assert!(!check.readable);
            assert_eq!(check.registry_value, None);
            assert_eq!(check.hint.as_deref(), Some(TCP_TIMESTAMPS_HINT));
        }

        let mut report = run(&healthy_probes());
        report.tcp_timestamps = Some(evaluate_tcp_timestamps(
            &active,
            Tcp1323RegistryState::Present(0),
        ));
        assert_eq!(report.tcp_timestamps_status(), CheckStatus::Warning);
        assert_eq!(report.verdict(), DoctorVerdict::Degraded);
        assert_eq!(report.classify_cause(), DoctorCause::TcpTimestampsDisabled);
        assert_eq!(
            DoctorCause::TcpTimestampsDisabled.label(),
            "tcp_timestamps_disabled"
        );
    }

    #[test]
    fn active_ts_strategies_detects_enabled_flat_and_step_ts_params() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let mut bundle = adpi_config::ConfigBundle::load(&dir).expect("load config");
        assert!(active_ts_strategies(&bundle).is_empty());

        bundle
            .strategies
            .iter_mut()
            .find(|s| s.id.as_str() == "tls_fake_ts_md5")
            .expect("tls_fake_ts_md5")
            .enabled = true;
        assert_eq!(
            active_ts_strategies(&bundle),
            vec!["tls_fake_ts_md5".to_owned()]
        );
    }

    #[test]
    fn discover_install_root_handles_split_service_and_portable_layouts() {
        let base = std::env::temp_dir().join(format!("adpi-doctor-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Split layout: install_root has WinDivert64.sys / adpi-service.exe,
        // install_root/service has adpi-cli.exe / adpi-gui.exe.
        let split_root = base.join("split");
        let split_service = split_root.join("service");
        std::fs::create_dir_all(&split_service).expect("create split layout");
        std::fs::write(split_root.join(DRIVER_FILE), b"").expect("write driver");
        std::fs::write(split_root.join("adpi-service.exe"), b"").expect("write service exe");
        std::fs::write(split_service.join("adpi-cli.exe"), b"").expect("write cli exe");

        assert_eq!(
            discover_install_root(Some(split_service.clone()), None),
            Some(split_root.clone())
        );

        // Portable layout: exe_dir itself has WinDivert64.sys / adpi-service.exe.
        let portable_root = base.join("portable");
        std::fs::create_dir_all(&portable_root).expect("create portable layout");
        std::fs::write(portable_root.join(DRIVER_FILE), b"").expect("write portable driver");
        assert_eq!(
            discover_install_root(Some(portable_root.clone()), None),
            Some(portable_root.clone())
        );

        // Unrelated exe_dir without service artifacts prefers program_files_driver parent.
        let unrelated = base.join("unrelated");
        std::fs::create_dir_all(&unrelated).expect("create unrelated dir");
        let pf_driver = split_root.join(DRIVER_FILE);
        assert_eq!(
            discover_install_root(Some(unrelated), Some(pf_driver)),
            Some(split_root)
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
