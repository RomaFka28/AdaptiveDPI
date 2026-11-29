//! Локальный аудит: rolling-файл с ограничением размера и Event Log writer.
//!
//! Записи строятся из [`AuditEvent`] и содержат только метаданные: категорию,
//! стратегию и короткую причину. Домен и flow по умолчанию вырезаются; включить
//! их может только оператор через [`PrivacyPolicy::operator_opted_in`]. Пакетных
//! байтов, секретов и исходящей телеметрии здесь нет.
//!
//! Регистрация источника Event Log и вызов `ReportEventW` относятся к
//! Windows-слою службы; этот модуль объявляет контракт записи
//! (`EventLogWriter`), имя источника [`EVENT_LOG_SOURCE`] и тестовый
//! [`FakeEventLog`]. Тесты не регистрируют источник в системе.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

use adpi_model::{AuditCategory, AuditEvent, FlowKey};
use serde::Serialize;

/// Имя источника Windows Event Log.
pub const EVENT_LOG_SOURCE: &str = "AdaptiveDPI";
/// Имя текущего лог-файла внутри каталога логов.
pub const DEFAULT_LOG_FILE: &str = "adaptivedpi.log";
/// Суффикс единственного ротированного файла.
pub const ROTATED_SUFFIX: &str = ".1";
/// Ограничение размера по умолчанию: 4 МиБ.
pub const DEFAULT_MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;

/// Политика приватности для локальных записей.
///
/// По умолчанию домен и flow (IP-адреса и порты) не пишутся. Флаг включается
/// только явной командой оператора и никогда не включается автоматически.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivacyPolicy {
    include_domain_details: bool,
}

impl PrivacyPolicy {
    /// Политика по умолчанию: домен и flow вырезаны.
    #[must_use]
    pub const fn redacted() -> Self {
        Self {
            include_domain_details: false,
        }
    }

    /// Политика с явным согласием оператора на домен и flow.
    #[must_use]
    pub const fn operator_opted_in() -> Self {
        Self {
            include_domain_details: true,
        }
    }

    /// Возвращает true, если домен и flow разрешены в записи.
    #[must_use]
    pub const fn includes_domain_details(self) -> bool {
        self.include_domain_details
    }
}

/// Возвращает UTC-метку в формате ISO 8601 с миллисекундами.
///
/// Время берётся из `timestamp_ms` события; локальная зона не применяется.
#[must_use]
pub fn format_utc(timestamp_ms: u64) -> String {
    let seconds = timestamp_ms / 1_000;
    let millis = timestamp_ms % 1_000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let seconds_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Переводит дни от 1970-01-01 в гражданскую дату UTC.
///
/// Алгоритм Howard Hinnant не использует таблицы и корректен для всего
/// представимого диапазона.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[derive(Serialize)]
struct AuditLine<'a> {
    timestamp: String,
    timestamp_ms: u64,
    category: &'static str,
    domain: Option<&'a str>,
    flow: Option<&'a FlowKey>,
    strategy: Option<&'a str>,
    reason: Option<&'a str>,
}

/// Сериализует одно событие аудита в JSON-строку без перевода строки.
///
/// Домен и flow попадают в строку только при [`PrivacyPolicy::operator_opted_in`].
///
/// # Errors
///
/// Ошибка сериализации JSON; для полей события она практически недостижима, но
/// не заменяется паникой в пути логирования.
pub fn render_event(
    event: &AuditEvent,
    policy: PrivacyPolicy,
) -> Result<String, serde_json::Error> {
    let line = AuditLine {
        timestamp: format_utc(event.timestamp_ms),
        timestamp_ms: event.timestamp_ms,
        category: category_label(event.category),
        domain: if policy.includes_domain_details() {
            event.domain.as_ref().map(|domain| domain.as_str())
        } else {
            None
        },
        flow: if policy.includes_domain_details() {
            event.flow.as_ref()
        } else {
            None
        },
        strategy: event.strategy.as_ref().map(|strategy| strategy.as_str()),
        reason: event.reason.as_deref(),
    };
    serde_json::to_string(&line)
}

fn category_label(category: AuditCategory) -> &'static str {
    match category {
        AuditCategory::Service => "service",
        AuditCategory::Configuration => "configuration",
        AuditCategory::Classification => "classification",
        AuditCategory::Decision => "decision",
        AuditCategory::Observation => "observation",
        AuditCategory::Fault => "fault",
    }
}

fn event_level(category: AuditCategory) -> EventLevel {
    match category {
        AuditCategory::Fault => EventLevel::Error,
        _ => EventLevel::Information,
    }
}

/// Куда пишется построчный локальный лог.
pub trait LogSink {
    /// Записывает одну строку без завершающего перевода.
    ///
    /// # Errors
    ///
    /// Ошибка ввода-вывода конкретного файла или канала.
    fn write_line(&mut self, line: &str) -> io::Result<()>;
}

/// Rolling-файл: текущий лог и один ротированный файл.
///
/// Файл открывается на дозапись при каждой строке, поэтому размер проверяется
/// на актуальном содержимом, а не на устаревшем handle. Если строка сама
/// больше лимита, она всё равно записывается целиком: терять запись хуже, чем
/// превысить лимит на одну строку.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollingFileLog {
    directory: PathBuf,
    max_bytes: u64,
}

impl RollingFileLog {
    /// Создаёт писатель для каталога с ограничением размера в байтах.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            directory: directory.into(),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Возвращает путь текущего файла.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.directory.join(DEFAULT_LOG_FILE)
    }

    /// Возвращает путь ротированного файла.
    #[must_use]
    pub fn rotated_path(&self) -> PathBuf {
        self.directory
            .join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}"))
    }

    /// Возвращает настроенный лимит размера.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
}

impl LogSink for RollingFileLog {
    fn write_line(&mut self, line: &str) -> io::Result<()> {
        fs::create_dir_all(&self.directory)?;

        let mut record = String::with_capacity(line.len() + 1);
        record.push_str(line.trim_end_matches('\n').trim_end_matches('\r'));
        record.push('\n');

        let path = self.path();
        let current_len = fs::metadata(&path).map_or(0, |metadata| metadata.len());
        let projected = current_len.saturating_add(u64::try_from(record.len()).unwrap_or(u64::MAX));
        if current_len > 0 && projected > self.max_bytes {
            let rotated = self.rotated_path();
            if rotated.exists() {
                fs::remove_file(&rotated)?;
            }
            fs::rename(&path, &rotated)?;
        }

        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(record.as_bytes())
    }
}

/// Уровень записи Windows Event Log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventLevel {
    /// Обычное событие.
    Information,
    /// Предупреждение.
    Warning,
    /// Ошибка или отказ.
    Error,
}

impl EventLevel {
    /// Возвращает машинное имя уровня.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Information => "information",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// Одна запись для Windows Event Log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogRecord {
    /// Уровень события.
    pub level: EventLevel,
    /// Источник; всегда [`EVENT_LOG_SOURCE`] в текущем контракте.
    pub source: &'static str,
    /// Уже отредактированное однострочное сообщение.
    pub message: String,
}

impl EventLogRecord {
    /// Собирает запись источника AdaptiveDPI из уровня и сообщения.
    #[must_use]
    pub fn new(level: EventLevel, message: impl Into<String>) -> Self {
        Self {
            level,
            source: EVENT_LOG_SOURCE,
            message: message.into(),
        }
    }
}

/// Ошибка записи в Event Log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventLogError {
    /// Нет прав на запись в журнал.
    AccessDenied,
    /// Источник AdaptiveDPI не зарегистрирован.
    NotRegistered,
    /// Прочая ошибка канала с сообщением без секретов.
    Channel(String),
}

impl fmt::Display for EventLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => f.write_str("event log access denied"),
            Self::NotRegistered => f.write_str("event log source is not registered"),
            Self::Channel(message) => write!(f, "event log channel failed: {message}"),
        }
    }
}

impl std::error::Error for EventLogError {}

/// Контракт записи в Windows Event Log.
///
/// Реальная реализация регистрирует источник [`EVENT_LOG_SOURCE`] и вызывает
/// `ReportEventW` в сервисном слое. Тесты подставляют [`FakeEventLog`] и не
/// создают записей в системе.
pub trait EventLogWriter {
    /// Записывает одно событие.
    ///
    /// # Errors
    ///
    /// Ошибка регистрации источника, прав или канала.
    fn write(&mut self, record: &EventLogRecord) -> Result<(), EventLogError>;
}

/// Event Log sink, который складывает записи в память.
///
/// Это тестовый двойник: он никогда не регистрирует источник и не пишет в
/// системный журнал.
#[derive(Debug, Default)]
pub struct FakeEventLog {
    records: Vec<EventLogRecord>,
}

impl FakeEventLog {
    /// Создаёт пустой sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Возвращает записанные события в порядке поступления.
    #[must_use]
    pub fn records(&self) -> &[EventLogRecord] {
        &self.records
    }
}

impl EventLogWriter for FakeEventLog {
    fn write(&mut self, record: &EventLogRecord) -> Result<(), EventLogError> {
        self.records.push(record.clone());
        Ok(())
    }
}

/// Ошибка аудита: файл или Event Log или сериализация.
#[derive(Debug)]
pub enum AuditError {
    /// Не удалось сериализовать запись.
    Serialize(serde_json::Error),
    /// Не удалось записать локальный файл.
    Log(io::Error),
    /// Не удалось записать Event Log.
    EventLog(EventLogError),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialize(error) => write!(f, "audit record serialization failed: {error}"),
            Self::Log(error) => write!(f, "local audit log failed: {error}"),
            Self::EventLog(error) => write!(f, "event log failed: {error}"),
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
            Self::Log(error) => Some(error),
            Self::EventLog(error) => Some(error),
        }
    }
}

/// Пишет одно событие в rolling-файл и в Event Log.
///
/// Обе записи получают одну и ту же отредактированную JSON-строку, поэтому
/// приватность не зависит от sink.
pub struct AuditLogger<L: LogSink, E: EventLogWriter> {
    log: L,
    events: E,
    policy: PrivacyPolicy,
}

impl<L: LogSink, E: EventLogWriter> AuditLogger<L, E> {
    /// Создаёт журнал с явной политикой приватности.
    pub fn new(log: L, events: E, policy: PrivacyPolicy) -> Self {
        Self {
            log,
            events,
            policy,
        }
    }

    /// Возвращает действующую политику приватности.
    #[must_use]
    pub const fn policy(&self) -> PrivacyPolicy {
        self.policy
    }

    /// Записывает событие в оба sink.
    ///
    /// # Errors
    ///
    /// Первая возникшая ошибка; второй sink при этом уже мог получить запись,
    /// потому что аудит не должен терять событие из-за одного сломанного канала.
    pub fn record(&mut self, event: &AuditEvent) -> Result<(), AuditError> {
        let line = render_event(event, self.policy).map_err(AuditError::Serialize)?;
        self.log.write_line(&line).map_err(AuditError::Log)?;
        let record = EventLogRecord::new(event_level(event.category), line);
        self.events.write(&record).map_err(AuditError::EventLog)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use adpi_model::{DomainName, Protocol, StrategyId};

    use super::*;

    fn sample_event(timestamp_ms: u64, category: AuditCategory) -> AuditEvent {
        AuditEvent::new(timestamp_ms, category)
            .with_domain(DomainName::parse("example.com").unwrap())
            .with_flow(FlowKey::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                "203.0.113.7".parse().unwrap(),
                50_000,
                443,
                Protocol::Tcp,
            ))
            .with_strategy(StrategyId::new("tls_split"))
            .with_reason("policy selected the strategy")
    }

    #[derive(Default)]
    struct MemoryLog {
        lines: Vec<String>,
    }

    impl LogSink for MemoryLog {
        fn write_line(&mut self, line: &str) -> io::Result<()> {
            self.lines.push(line.to_owned());
            Ok(())
        }
    }

    #[test]
    fn utc_timestamps_are_iso_8601() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        assert_eq!(format_utc(1_709_164_800_000), "2024-02-29T00:00:00.000Z");
    }

    #[test]
    fn default_policy_redacts_domain_and_flow() {
        let line = render_event(
            &sample_event(1_700_000_000_123, AuditCategory::Decision),
            PrivacyPolicy::redacted(),
        )
        .unwrap();

        assert!(!line.contains("example.com"), "{line}");
        assert!(!line.contains("203.0.113.7"), "{line}");
        assert!(!line.contains("10.0.0.1"), "{line}");
        assert!(line.contains("tls_split"), "{line}");
        assert!(
            line.contains("\"timestamp\":\"2023-11-14T22:13:20.123Z\""),
            "{line}"
        );
        assert!(line.contains("\"category\":\"decision\""), "{line}");
    }

    #[test]
    fn operator_opt_in_keeps_domain_and_flow() {
        let line = render_event(
            &sample_event(1_700_000_000_123, AuditCategory::Decision),
            PrivacyPolicy::operator_opted_in(),
        )
        .unwrap();

        assert!(line.contains("example.com"), "{line}");
        assert!(line.contains("203.0.113.7"), "{line}");
    }

    #[test]
    fn rolling_log_rotates_at_the_size_limit() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut log = RollingFileLog::new(&dir, 120);

        let first = "a".repeat(50);
        let second = "b".repeat(50);
        let third = "c".repeat(50);
        log.write_line(&first).unwrap();
        log.write_line(&second).unwrap();
        log.write_line(&third).unwrap();

        let rotated = fs::read_to_string(log.rotated_path()).unwrap();
        let current = fs::read_to_string(log.path()).unwrap();
        assert_eq!(rotated, format!("{first}\n{second}\n"));
        assert_eq!(current, format!("{third}\n"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_log_keeps_an_oversized_line_intact() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-big-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut log = RollingFileLog::new(&dir, 1);
        let line = "x".repeat(200);

        log.write_line(&line).unwrap();

        assert_eq!(fs::read_to_string(log.path()).unwrap(), format!("{line}\n"));
        assert!(!log.rotated_path().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_logger_writes_redacted_lines_to_both_sinks() {
        let mut logger = AuditLogger::new(
            MemoryLog::default(),
            FakeEventLog::new(),
            PrivacyPolicy::redacted(),
        );

        logger
            .record(&sample_event(1_700_000_000_123, AuditCategory::Decision))
            .unwrap();

        let line = &logger.log.lines[0];
        assert!(!line.contains("example.com"), "{line}");
        let record = &logger.events.records()[0];
        assert_eq!(record.source, EVENT_LOG_SOURCE);
        assert_eq!(record.level, EventLevel::Information);
        assert_eq!(&record.message, line);
    }

    #[test]
    fn fault_events_are_written_at_error_level() {
        let mut logger = AuditLogger::new(
            MemoryLog::default(),
            FakeEventLog::new(),
            PrivacyPolicy::redacted(),
        );

        logger
            .record(&sample_event(1, AuditCategory::Fault))
            .unwrap();

        assert_eq!(logger.events.records()[0].level, EventLevel::Error);
    }

    #[test]
    fn event_log_source_is_adaptive_dpi() {
        assert_eq!(EVENT_LOG_SOURCE, "AdaptiveDPI");
    }

    fn line_unique() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }
}
