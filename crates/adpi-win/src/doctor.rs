//! Read-only диагностика: сервис, драйвер, подпись, конфигурация и конфликты.
//!
//! Doctor ничего не запускает, не останавливает, не устанавливает и не меняет:
//! все наблюдения приходят через [`DoctorProbes`]. Тесты подставляют
//! [`StaticProbes`], а CLI — [`SystemProbes`], который читает только файлы
//! конфигурации и наличие файла драйвера.
//!
//! Состояния SCM, процессов и подписи требуют Windows-адаптера службы и до его
//! подключения честно возвращаются как `Unknown`; непроверенное состояние
//! никогда не считается успехом.

use std::fmt;
use std::path::{Path, PathBuf};

use adpi_config::{validate_bundle, ConfigBundle, ConfigError, ValidationCode, ValidationIssue};
use serde::{Deserialize, Serialize};

/// Имя файла x64-драйвера WinDivert 2.2.
pub const DRIVER_FILE: &str = "WinDivert64.sys";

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
    /// Служба запущена.
    Running,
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
            Self::Stopped | Self::NotInstalled | Self::Unknown => CheckStatus::Warning,
            Self::AccessDenied => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора без путей и секретов.
    #[must_use]
    pub fn summary(self) -> String {
        match self {
            Self::Running => "service is running".to_owned(),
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
            Self::Missing | Self::AccessDenied | Self::InvalidSignature => CheckStatus::Error,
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
            Self::PresentUnverified => {
                "WinDivert driver file is present; signature was not verified".to_owned()
            }
            Self::Unknown => "WinDivert driver state was not probed".to_owned(),
        }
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
    /// Снимок конфигурации заменён другим писателем.
    StaleState,
    /// Пространство версий исчерпано.
    VersionOverflow,
    /// Числовой порог вне диапазона.
    ThresholdOutOfRange,
    /// Фильтр или очередь шире MVP.
    InvalidFilter,
    /// Запрошен UDP, QUIC или IPv6.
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
}

impl ConfigProblem {
    /// Возвращает машинный код проблемы.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Parse => "parse",
            Self::UnsupportedVersion => "unsupported_version",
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
            Self::Invalid { .. } => CheckStatus::Error,
        }
    }

    /// Возвращает описание для оператора без значений конфигурации.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Valid => "configuration is valid".to_owned(),
            Self::Invalid { problems } => {
                let labels: Vec<&str> = problems.iter().map(|problem| problem.label()).collect();
                format!("configuration is invalid: {}", labels.join(", "))
            }
        }
    }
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

/// Полный отчёт doctor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Состояние службы.
    pub service: ServiceCheck,
    /// Состояние драйвера и подписи.
    pub driver: DriverCheck,
    /// Результат проверки конфигурации.
    pub config: ConfigCheck,
    /// Конфликты с zapret, winws и чужим WinDivert.
    pub conflicts: ConflictReport,
    /// Состояние fail-open.
    pub fail_open: FailOpenCheck,
}

impl DoctorReport {
    /// Возвращает итог по худшему статусу проверок.
    #[must_use]
    pub fn verdict(&self) -> DoctorVerdict {
        let statuses = [
            self.service.status(),
            self.driver.status(),
            self.config.status(),
            self.conflicts.status(),
            self.fail_open.status(),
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
    /// Наблюдает состояние драйвера и подписи.
    fn driver(&self) -> DriverCheck;
    /// Загружает и валидирует конфигурацию без активации.
    fn config(&self) -> ConfigCheck;
    /// Ищет конфликтующие службы и процессы.
    fn conflicts(&self) -> ConflictReport;
    /// Наблюдает состояние fail-open пути.
    fn fail_open(&self) -> FailOpenCheck;
}

/// Собирает отчёт, опрашивая каждую проверку ровно один раз.
#[must_use]
pub fn run(probes: &dyn DoctorProbes) -> DoctorReport {
    DoctorReport {
        service: probes.service(),
        driver: probes.driver(),
        config: probes.config(),
        conflicts: probes.conflicts(),
        fail_open: probes.fail_open(),
    }
}

/// Детерминированные наблюдения для тестов и офлайн-диагностики.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticProbes {
    service: ServiceCheck,
    driver: DriverCheck,
    config: ConfigCheck,
    conflicts: ConflictReport,
    fail_open: FailOpenCheck,
}

impl StaticProbes {
    /// Возвращает полностью исправную систему без конфликтов.
    #[must_use]
    pub fn healthy() -> Self {
        Self {
            service: ServiceCheck::Running,
            driver: DriverCheck::Ready { major: 2, minor: 2 },
            config: ConfigCheck::Valid,
            conflicts: ConflictReport::checked(),
            fail_open: FailOpenCheck::Ready {
                queue_capacity: 4096,
            },
        }
    }

    /// Возвращает исправную систему; то же, что [`Self::healthy`].
    #[must_use]
    pub fn new() -> Self {
        Self::healthy()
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

impl Default for StaticProbes {
    fn default() -> Self {
        Self::healthy()
    }
}

impl DoctorProbes for StaticProbes {
    fn service(&self) -> ServiceCheck {
        self.service
    }

    fn driver(&self) -> DriverCheck {
        self.driver
    }

    fn config(&self) -> ConfigCheck {
        self.config.clone()
    }

    fn conflicts(&self) -> ConflictReport {
        self.conflicts.clone()
    }

    fn fail_open(&self) -> FailOpenCheck {
        self.fail_open
    }
}

/// Наблюдения из файловой системы без обращения к SCM, процессам и подписи.
///
/// Проверяются только наличие файла драйвера и конфигурация. Служба, процессы,
/// подпись и fail-open остаются `Unknown`: их адаптер появится в сервисном слое,
/// а до этого doctor не выдаёт непроверенное состояние за успех.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemProbes {
    config_dir: PathBuf,
    driver_path: PathBuf,
}

impl SystemProbes {
    /// Создаёт наблюдения для явных путей.
    #[must_use]
    pub fn new(config_dir: impl Into<PathBuf>, driver_path: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            driver_path: driver_path.into(),
        }
    }

    /// Подбирает пути рядом с бинарником и в системном каталоге драйверов.
    #[must_use]
    pub fn discover() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf));
        let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let config_dir = exe_dir
            .as_ref()
            .map(|directory| directory.join("config"))
            .filter(|directory| directory.is_dir())
            .unwrap_or_else(|| current_dir.join("config"));
        let driver_path = exe_dir
            .as_ref()
            .map(|directory| directory.join(DRIVER_FILE))
            .filter(|path| path.is_file())
            .or_else(system_driver_path)
            .unwrap_or_else(|| PathBuf::from(DRIVER_FILE));
        Self {
            config_dir,
            driver_path,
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

impl DoctorProbes for SystemProbes {
    fn service(&self) -> ServiceCheck {
        ServiceCheck::Unknown
    }

    fn driver(&self) -> DriverCheck {
        driver_check(&self.driver_path)
    }

    fn config(&self) -> ConfigCheck {
        config_check(&self.config_dir)
    }

    fn conflicts(&self) -> ConflictReport {
        ConflictReport::default()
    }

    fn fail_open(&self) -> FailOpenCheck {
        FailOpenCheck::Unknown
    }
}

fn system_driver_path() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot")?;
    let path = PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join(DRIVER_FILE);
    path.is_file().then_some(path)
}

fn driver_check(path: &Path) -> DriverCheck {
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

fn config_check(directory: &Path) -> ConfigCheck {
    match ConfigBundle::load(directory) {
        Ok(bundle) => match validate_bundle(&bundle) {
            Ok(_) => ConfigCheck::Valid,
            Err(error) => ConfigCheck::Invalid {
                problems: validation_problems(error.issues()),
            },
        },
        Err(error) => ConfigCheck::Invalid {
            problems: config_error_problems(&error),
        },
    }
}

fn validation_problems(issues: &[ValidationIssue]) -> Vec<ConfigProblem> {
    let mut problems: Vec<ConfigProblem> = issues
        .iter()
        .map(|issue| match issue.code() {
            ValidationCode::UnsupportedVersion => ConfigProblem::UnsupportedVersion,
            ValidationCode::ThresholdOutOfRange => ConfigProblem::ThresholdOutOfRange,
            ValidationCode::InvalidFilter => ConfigProblem::InvalidFilter,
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
        ConfigError::StaleState { .. } => vec![ConfigProblem::StaleState],
        ConfigError::VersionOverflow => vec![ConfigProblem::VersionOverflow],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_uses_the_worst_status() {
        let mut report = run(&StaticProbes::healthy());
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
        assert_eq!(driver_check(&path), DriverCheck::Missing);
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
    fn a_foreign_windivert_service_outranks_other_conflicts() {
        let report = ConflictReport {
            checked: true,
            zapret_service: Some("zapret".to_owned()),
            standalone_winws: Some(11),
            windivert_service: Some("WinDivert".to_owned()),
        };

        assert_eq!(report.status(), CheckStatus::Error);
        assert!(report.summary().contains("zapret"));
        assert!(report.summary().contains("winws"));
        assert!(report.summary().contains("WinDivert"));
    }
}
