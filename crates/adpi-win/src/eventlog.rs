//! Windows Event Log writer и канонический UTC-формат.
//!
//! Источник `AdaptiveDPI` регистрируется установщиком, а не сервисом и не
//! тестами. Тесты используют `MemoryEventLog`, поэтому не открывают Event Log
//! handle и не требуют прав администратора. Контракт sink, уровни и
//! форматтер времени общие для сервисных событий и локального аудита.
//!
//! Модуль компилируется на любой платформе: Windows-часть
//! (`WindowsEventLog`) включается только под `cfg(windows)`.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
};

/// Имя источника Event Log.
pub const EVENT_SOURCE: &str = "AdaptiveDPI";
/// Сервис запущен.
pub const SERVICE_STARTED_EVENT_ID: u32 = 1000;
/// Сервис остановлен.
pub const SERVICE_STOPPED_EVENT_ID: u32 = 1001;
/// Maintenance direct mode включён.
pub const SERVICE_PAUSED_EVENT_ID: u32 = 1002;
/// Maintenance direct mode выключен.
pub const SERVICE_RESUMED_EVENT_ID: u32 = 1003;
/// Внутренняя ошибка сервиса.
pub const SERVICE_ERROR_EVENT_ID: u32 = 1004;
/// Ошибка IPC-сервера.
pub const IPC_ERROR_EVENT_ID: u32 = 1005;

/// Уровень записи Event Log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventLevel {
    /// Информационное событие.
    Information,
    /// Предупреждение.
    Warning,
    /// Ошибка.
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

    #[cfg(windows)]
    fn native_type(self) -> u16 {
        match self {
            Self::Information => EVENTLOG_INFORMATION_TYPE,
            Self::Warning => EVENTLOG_WARNING_TYPE,
            Self::Error => EVENTLOG_ERROR_TYPE,
        }
    }
}

/// Запись, сохранённая fake-приёмником.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRecord {
    /// Уровень.
    pub level: EventLevel,
    /// Источник события; всегда [`EVENT_SOURCE`].
    pub source: &'static str,
    /// Числовой Event ID.
    pub event_id: u32,
    /// Текст без payload и секретов.
    pub message: String,
    /// Время в каноническом UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`.
    pub utc: String,
}

/// Ошибка Event Log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogError {
    /// Операция, которая завершилась ошибкой.
    pub operation: &'static str,
    /// Код Win32.
    pub code: u32,
}

#[cfg(windows)]
impl EventLogError {
    fn new(operation: &'static str) -> Self {
        // SAFETY: GetLastError не принимает аргументов и безопасен в любом потоке.
        Self {
            operation,
            code: unsafe { GetLastError() },
        }
    }
}

impl fmt::Display for EventLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Event Log {} failed with Win32 error {}",
            self.operation, self.code
        )
    }
}

impl std::error::Error for EventLogError {}

/// Приёмник событий.
pub trait EventLogSink {
    /// Записывает событие.
    fn write(
        &mut self,
        level: EventLevel,
        event_id: u32,
        message: &str,
    ) -> Result<(), EventLogError>;
}

/// Fake-приёмник для тестов и локального лога.
#[derive(Clone, Debug, Default)]
pub struct MemoryEventLog {
    records: Vec<EventRecord>,
}

impl MemoryEventLog {
    /// Возвращает записи в порядке добавления.
    #[must_use]
    pub fn records(&self) -> &[EventRecord] {
        &self.records
    }
}

impl EventLogSink for MemoryEventLog {
    fn write(
        &mut self,
        level: EventLevel,
        event_id: u32,
        message: &str,
    ) -> Result<(), EventLogError> {
        self.records.push(EventRecord {
            level,
            source: EVENT_SOURCE,
            event_id,
            message: message.to_owned(),
            utc: format_utc(SystemTime::now()),
        });
        Ok(())
    }
}

/// Настоящий Event Log writer. Источник должен быть зарегистрирован
/// установщиком; сервис не создаёт записи реестра.
#[cfg(windows)]
pub struct WindowsEventLog {
    handle: HANDLE,
}

#[cfg(windows)]
impl WindowsEventLog {
    /// Открывает источник `AdaptiveDPI`.
    pub fn open() -> Result<Self, EventLogError> {
        Self::open_source(EVENT_SOURCE)
    }

    /// Открывает произвольный источник.
    pub fn open_source(source: &str) -> Result<Self, EventLogError> {
        let source = wide(source);
        // SAFETY: указатель на NUL-terminated UTF-16 строку живёт до конца вызова.
        let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
        if handle.is_null() {
            return Err(EventLogError::new("RegisterEventSourceW"));
        }
        Ok(Self { handle })
    }
}

#[cfg(windows)]
impl EventLogSink for WindowsEventLog {
    fn write(
        &mut self,
        level: EventLevel,
        event_id: u32,
        message: &str,
    ) -> Result<(), EventLogError> {
        // The Event Log stores its own UTC timestamp; the prefix keeps the
        // message portable across viewers and exported logs.
        let message = wide(&format!("[{}] {message}", format_utc(SystemTime::now())));
        let strings = [message.as_ptr()];
        // SAFETY: handle получен из RegisterEventSourceW и жив до Drop; массив
        // строк и raw data имеют корректные размеры для вызова.
        let written = unsafe {
            ReportEventW(
                self.handle,
                level.native_type(),
                0,
                event_id,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        if written == 0 {
            return Err(EventLogError::new("ReportEventW"));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WindowsEventLog {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle принадлежит этому writer и ещё не освобождён.
            unsafe {
                DeregisterEventSource(self.handle);
            }
        }
    }
}

/// Записывает отказ запуска службы с `SERVICE_ERROR_EVENT_ID`.
pub fn log_startup_failure(
    sink: &mut dyn EventLogSink,
    message: &str,
) -> Result<(), EventLogError> {
    sink.write(EventLevel::Error, SERVICE_ERROR_EVENT_ID, message)
}

/// Записывает отказ IPC-сервера с `IPC_ERROR_EVENT_ID`.
pub fn log_ipc_failure(sink: &mut dyn EventLogSink, message: &str) -> Result<(), EventLogError> {
    sink.write(EventLevel::Error, IPC_ERROR_EVENT_ID, message)
}

/// Форматирует момент времени как UTC без внешних зависимостей.
///
/// Единственный форматтер UTC в проекте: им пользуются сервисные события и
/// строки локального аудита, поэтому метки времени сравнимы напрямую.
#[must_use]
pub fn format_utc(time: SystemTime) -> String {
    let millis = time.duration_since(UNIX_EPOCH).map_or(0, |duration| {
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    });
    format_utc_ms(millis)
}

/// Форматирует Unix-миллисекунды как UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`.
#[must_use]
pub fn format_utc_ms(timestamp_ms: u64) -> String {
    let seconds = timestamp_ms / 1_000;
    let millis = timestamp_ms % 1_000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm for the proleptic Gregorian
/// calendar. Returns `(year, month, day)` for days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = u64::try_from(z - era * 146_097).unwrap_or(0);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = i64::try_from(year_of_era).unwrap_or(0) + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * month_prime + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    })
    .unwrap_or(1);
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
