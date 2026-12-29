//! Локальный аудит: rolling-файл с ограничением размера и Event Log writer.
//!
//! Записи строятся из [`AuditEvent`] и содержат только метаданные: категорию,
//! стратегию и короткую причину. Домен и flow по умолчанию вырезаются; включить
//! их может только оператор через [`PrivacyPolicy::operator_opted_in`]. Пакетных
//! байтов, секретов и исходящей телеметрии здесь нет.
//!
//! События уходят в канонический [`crate::eventlog`]: тот же `EventLogSink`,
//! [`EventLevel`] и форматтер UTC, что и у жизненного цикла службы. Аудит
//! использует свои Event ID (2xxx), поэтому service-start 1000 не подменяет
//! запись решения. Тесты не регистрируют источник в системе.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adpi_core::traits::{Controller, FlowProbeOwnership, HandshakeOutcome};
use adpi_core::{IpFlowDecision, RuleKey};
use adpi_model::{AuditCategory, AuditEvent, Decision, DomainName, FlowKey, StrategyId};
use serde::Serialize;

use crate::eventlog::{format_utc_ms, EventLevel, EventLogError, EventLogSink};

/// Имя текущего лог-файла внутри каталога логов.
pub const DEFAULT_LOG_FILE: &str = "adaptivedpi.log";
/// Суффикс единственного ротированного файла.
pub const ROTATED_SUFFIX: &str = ".1";
/// Ограничение размера по умолчанию: 4 МиБ.
pub const DEFAULT_MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Имя межпроцессного lock-файла ротации.
pub const ROTATION_LOCK_FILE: &str = "adaptivedpi.log.rotate";
/// Возраст lock-файла, после которого его считают брошенным упавшим процессом.
#[cfg(not(windows))]
const ROTATION_LOCK_STALE: Duration = Duration::from_secs(30);
/// Верхняя граница ответа `log-tail` в байтах.
///
/// 8 КиБ оставляют запас до `MAX_FRAME_SIZE` (64 КиБ) даже с JSON-экранированием
/// и обрезанной строкой.
pub const LOG_TAIL_MAX_BYTES: usize = 8 * 1024;
/// Маркер обрезанной строки в `log-tail`.
const TRUNCATED_MARKER: &str = "…[truncated]";
/// Имя метрики неудачных записей аудита.
///
/// Счётчик увеличивает `AuditController`, когда событие не удалось записать ни
/// в один канал; значение доступно через его метод без обращения к сети.
pub const AUDIT_FAILURE_METRIC: &str = "audit.failures";
/// Ёмкость ограниченной очереди асинхронного аудита.
pub const ASYNC_AUDIT_CAPACITY: usize = 1024;

/// Запись аудита: событие жизненного цикла.
pub const AUDIT_SERVICE_EVENT_ID: u32 = 2_000;
/// Запись аудита: конфигурация.
pub const AUDIT_CONFIGURATION_EVENT_ID: u32 = 2_001;
/// Запись аудита: классификация потока.
pub const AUDIT_CLASSIFICATION_EVENT_ID: u32 = 2_002;
/// Запись аудита: решение по потоку.
pub const AUDIT_DECISION_EVENT_ID: u32 = 2_003;
/// Запись аудита: наблюдение или проба.
pub const AUDIT_OBSERVATION_EVENT_ID: u32 = 2_004;
/// Запись аудита: отказ или fail-open.
pub const AUDIT_FAULT_EVENT_ID: u32 = 2_005;

/// Политика приватности для локальных записей.
///
/// По умолчанию домен, flow (IP-адреса и порты) и свободный `reason` не
/// пишутся: `reason` может содержать домен. Флаг включается только явной
/// командой оператора и никогда не включается автоматически.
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
/// Домен, flow и свободный `reason` попадают в строку только при
/// [`PrivacyPolicy::operator_opted_in`]; иначе поля остаются `null`.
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
        timestamp: format_utc_ms(event.timestamp_ms),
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
        reason: if policy.includes_domain_details() {
            event.reason.as_deref()
        } else {
            None
        },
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

/// Возвращает Event ID для категории аудита.
///
/// Идентификаторы аудита лежат в диапазоне 2xxx и не пересекаются с
/// жизненным циклом службы (1000-1005): событие service-start не должно
/// подменять запись решения по потоку.
#[must_use]
pub const fn audit_event_id(category: AuditCategory) -> u32 {
    match category {
        AuditCategory::Service => AUDIT_SERVICE_EVENT_ID,
        AuditCategory::Configuration => AUDIT_CONFIGURATION_EVENT_ID,
        AuditCategory::Classification => AUDIT_CLASSIFICATION_EVENT_ID,
        AuditCategory::Decision => AUDIT_DECISION_EVENT_ID,
        AuditCategory::Observation => AUDIT_OBSERVATION_EVENT_ID,
        AuditCategory::Fault => AUDIT_FAULT_EVENT_ID,
    }
}

/// Куда пишется построчный локальный лог.
pub trait LogSink {
    /// Записывает одну строку.
    ///
    /// Завершающие `\n` и `\r` отбрасываются, затем добавляется ровно один
    /// `\n`: каждая запись занимает ровно одну строку файла.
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
///
/// Ротация сериализуется межпроцессным lock-файлом
/// [`ROTATION_LOCK_FILE`], а rename выполняется best effort: если lock занят
/// или rename не удался, запись дописывается в текущий файл и не теряется.
pub struct RollingFileLog {
    directory: PathBuf,
    max_bytes: u64,
    file: Option<File>,
    current_len: u64,
    dir_ready: bool,
}

impl fmt::Debug for RollingFileLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollingFileLog")
            .field("directory", &self.directory)
            .field("max_bytes", &self.max_bytes)
            .field("open", &self.file.is_some())
            .field("current_len", &self.current_len)
            .finish()
    }
}

impl PartialEq for RollingFileLog {
    fn eq(&self, other: &Self) -> bool {
        self.directory == other.directory && self.max_bytes == other.max_bytes
    }
}

impl Eq for RollingFileLog {}

impl RollingFileLog {
    /// Создаёт писатель для каталога с ограничением размера в байтах.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            directory: directory.into(),
            max_bytes: max_bytes.max(1),
            file: None,
            current_len: 0,
            dir_ready: false,
        }
    }

    fn ensure_open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.path())?;
            self.current_len = file.metadata().map_or(0, |m| m.len());
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("opened above"))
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
        if !self.dir_ready {
            fs::create_dir_all(&self.directory)?;
            self.dir_ready = true;
        }

        let mut record = String::with_capacity(line.len() + 1);
        record.push_str(line.trim_end_matches('\n').trim_end_matches('\r'));
        record.push('\n');

        self.ensure_open()?;
        let rec_len = u64::try_from(record.len()).unwrap_or(u64::MAX);
        let projected = self.current_len.saturating_add(rec_len);
        if self.current_len > 0 && projected > self.max_bytes {
            // Ротация best effort: при занятом lock или неудачном rename
            // запись всё равно дописывается в текущий файл.
            if let Some(lock) = RotationLock::acquire(&self.directory) {
                // Закрываем открытый дескриптор перед переименованием на Windows.
                self.file.take();
                self.rotate_locked(&record, lock.nonce());
            }
        }

        let file = match self.ensure_open() {
            Ok(file) => file,
            Err(err) => {
                self.dir_ready = false;
                return Err(err);
            }
        };
        if let Err(err) = file.write_all(record.as_bytes()) {
            self.file.take();
            self.dir_ready = false;
            return Err(err);
        }
        self.current_len = self.current_len.saturating_add(rec_len);
        Ok(())
    }
}

impl RollingFileLog {
    /// Ротирует текущий файл под захваченным lock.
    ///
    /// Запись не теряется: если замену выполнить не удалось, файл остаётся на
    /// месте, а строка дописывается в него. Предыдущий архив при этом не
    /// удаляется до успешной замены.
    fn rotate_locked(&self, record: &str, nonce: &str) {
        let path = self.path();
        let current_len = fs::metadata(&path).map_or(0, |metadata| metadata.len());
        let projected = current_len.saturating_add(u64::try_from(record.len()).unwrap_or(u64::MAX));
        if current_len == 0 || projected <= self.max_bytes {
            // Другой writer уже ротировал файл, пока мы ждали lock.
            return;
        }

        let _ = replace_rotated(&path, &self.rotated_path(), nonce);
    }
}

/// Заменяет архив новым содержимым, сохраняя прежний при неудаче.
///
/// Прежний `.1` сначала уводится в уникальный backup: если rename текущего
/// файла не удался, backup возвращается на место. Удаление архива до
/// успешной замены потеряло бы единственную предыдущую копию.
fn replace_rotated(current: &Path, rotated: &Path, nonce: &str) -> io::Result<()> {
    let backup = backup_path(rotated, nonce);
    let had_previous = match fs::metadata(rotated) {
        Ok(metadata) if metadata.is_file() => true,
        Ok(_) => return Err(io::Error::other("rotated archive is not a file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };

    if had_previous {
        // Явная проверка делает поведение одинаковым на всех платформах:
        // существующий backup не перезаписывается, ротация пропускается.
        if backup.exists() {
            return Err(io::Error::other("rotation backup already exists"));
        }
        fs::rename(rotated, &backup)?;
    }

    match fs::rename(current, rotated) {
        Ok(()) => {
            if had_previous {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(error) => {
            if had_previous {
                // Возвращаем прежний архив; при неудаче он остаётся под
                // backup-именем, то есть данные всё равно не потеряны.
                let _ = fs::rename(&backup, rotated);
            }
            Err(error)
        }
    }
}

fn backup_path(rotated: &Path, nonce: &str) -> PathBuf {
    let name = rotated
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(DEFAULT_LOG_FILE);
    rotated.with_file_name(format!("{name}.old.{nonce}"))
}

/// Межпроцессная блокировка ротации.
///
/// На Windows блокировка удерживается эксклюзивным файловым дескриптором
/// (`share_mode(0)`), поэтому осиротевший lock-файл от упавшего процесса
/// сразу перехватывается ядром, а `Drop` закрывает дескриптор перед
/// удалением и не может удалить активную блокировку другого процесса.
/// На других платформах блокировка берётся атомарно через `create_new` и
/// подтверждается nonce в содержимом файла, а брошенный lock снимается
/// после [`ROTATION_LOCK_STALE`].
struct RotationLock {
    path: PathBuf,
    nonce: String,
    #[cfg(windows)]
    _file: Option<File>,
}

impl RotationLock {
    fn acquire(directory: &Path) -> Option<Self> {
        let path = directory.join(ROTATION_LOCK_FILE);
        let nonce = lock_nonce();
        #[cfg(windows)]
        {
            const ERROR_SHARING_VIOLATION: i32 = 32;
            const ERROR_LOCK_VIOLATION: i32 = 33;
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).share_mode(0);
            match options.open(&path) {
                Ok(mut file) => {
                    if file
                        .set_len(0)
                        .and_then(|()| writeln!(file, "pid {} nonce {nonce}", std::process::id()))
                        .is_err()
                    {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return None;
                    }
                    Some(Self {
                        path,
                        nonce,
                        _file: Some(file),
                    })
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                    ) =>
                {
                    None
                }
                Err(_) => None,
            }
        }
        #[cfg(not(windows))]
        {
            match create_lock(&path, &nonce) {
                Ok(()) => Some(Self { path, nonce }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if !lock_is_stale(&path) {
                        return None;
                    }
                    // Брошенный lock снимается, только если его содержимое не
                    // изменилось с момента проверки: иначе его уже перехватили.
                    let observed = fs::read_to_string(&path).unwrap_or_default();
                    if !reclaim_if_unchanged(&path, &observed) {
                        return None;
                    }
                    create_lock(&path, &nonce)
                        .ok()
                        .map(|()| Self { path, nonce })
                }
                Err(_) => None,
            }
        }
    }

    fn nonce(&self) -> &str {
        &self.nonce
    }
}

impl Drop for RotationLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            // Сначала закрываем дескриптор, затем удаляем файл: если другой
            // процесс уже перехватил lock с `share_mode(0)`, удаление не пройдёт.
            drop(self._file.take());
            let _ = fs::remove_file(&self.path);
        }
        #[cfg(not(windows))]
        {
            // Файл мог быть перехвачен как stale или заменён другим процессом:
            // удаляем только тот lock, который всё ещё принадлежит нашему nonce.
            let owned = fs::read_to_string(&self.path)
                .is_ok_and(|content| lock_owned_by(&content, &self.nonce));
            if owned {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(not(windows))]
fn create_lock(path: &Path, nonce: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    writeln!(file, "pid {} nonce {nonce}", std::process::id())
}

/// Содержит ли lock ровно наш nonce.
///
/// Сравнивается последний токен файла, а не подстрока: чужой nonce не должен
/// совпасть с хвостом нашего.
#[cfg(not(windows))]
fn lock_owned_by(content: &str, nonce: &str) -> bool {
    content.split_whitespace().last() == Some(nonce)
}

/// Удаляет stale-lock, только если его содержимое не изменилось.
#[cfg(not(windows))]
fn reclaim_if_unchanged(path: &Path, observed: &str) -> bool {
    match fs::read_to_string(path) {
        Ok(current) if current == observed => fs::remove_file(path).is_ok(),
        _ => false,
    }
}

/// Уникальный идентификатор владельца lock между процессами и потоками.
fn lock_nonce() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "{}-{nanos:x}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(not(windows))]
fn lock_is_stale(path: &Path) -> bool {
    let age = fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok());
    age.is_some_and(is_stale_lock_age)
}

#[cfg(not(windows))]
fn is_stale_lock_age(age: Duration) -> bool {
    age >= ROTATION_LOCK_STALE
}

/// Хвост локального лога.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogTail {
    /// Строки от старых к новым; не-UTF8 заменён, оборванная строка сохранена.
    pub lines: Vec<String>,
    /// Сколько строк было доступно до ограничения по количеству.
    pub available: usize,
    /// Сколько файлов не удалось прочитать (имена не раскрываются).
    pub unreadable: usize,
}

/// Читает последние `lines` строк из ротированного и текущего файла.
///
/// Порядок — от старых к новым: сначала ротированный файл, затем текущий.
/// Файлы читаются как байты, поэтому не-UTF8 и оборванная последняя строка
/// не ломают весь хвост. Ошибка чтения одного файла увеличивает
/// [`LogTail::unreadable`]; путь в результат не попадает.
const READ_TAIL_WINDOW_BYTES: u64 = 128 * 1024;
const READ_TAIL_MAX_WINDOW_BYTES: u64 = 512 * 1024;

/// Читает последние `lines` строк локального аудита из хвостового окна файлов.
pub fn read_tail(directory: &Path, lines: u32) -> LogTail {
    let mut tail = LogTail::default();
    let requested = usize::try_from(lines).unwrap_or(usize::MAX);
    for path in [
        directory.join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}")),
        directory.join(DEFAULT_LOG_FILE),
    ] {
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                tail.unreadable += 1;
                continue;
            }
        };
        let file_len = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(_) => {
                tail.unreadable += 1;
                continue;
            }
        };
        if file_len == 0 {
            continue;
        }
        let mut window = READ_TAIL_WINDOW_BYTES;
        let file_lines = loop {
            let offset = file_len.saturating_sub(window);
            if file.seek(io::SeekFrom::Start(offset)).is_err() {
                tail.unreadable += 1;
                break Vec::new();
            }
            let mut bytes = Vec::with_capacity(usize::try_from(file_len - offset).unwrap_or(0));
            if file.read_to_end(&mut bytes).is_err() {
                tail.unreadable += 1;
                break Vec::new();
            }
            // If we started in the middle of a line, discard the partial prefix.
            let slice = if offset > 0 {
                match bytes.iter().position(|b| *b == b'\n') {
                    Some(pos) => &bytes[pos + 1..],
                    None => &bytes[..],
                }
            } else {
                &bytes[..]
            };
            let parsed = lines_from_bytes(slice);
            if parsed.len() >= requested || offset == 0 || window >= READ_TAIL_MAX_WINDOW_BYTES {
                break parsed;
            }
            window = (window * 2).min(READ_TAIL_MAX_WINDOW_BYTES);
        };
        tail.available += file_lines.len();
        tail.lines.extend(file_lines);
    }
    let start = tail.lines.len().saturating_sub(requested);
    tail.lines.drain(..start);
    tail
}

fn lines_from_bytes(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let line = match line.last() {
                Some(b'\r') => &line[..line.len() - 1],
                _ => line,
            };
            (!line.is_empty()).then(|| String::from_utf8_lossy(line).into_owned())
        })
        .collect()
}

/// Ограничивает хвост по строкам и байтам ответа.
///
/// Строки идут от старых к новым. Управляющие символы заменяются на `?`,
/// чтобы JSON-ответ не раздувался экранированием; слишком длинная последняя
/// строка обрезается по границе символа и помечается.
#[must_use]
pub fn bound_tail(lines: &[String], max_lines: usize, max_bytes: usize) -> Vec<String> {
    if max_lines == 0 || max_bytes == 0 {
        return Vec::new();
    }
    let mut selected: Vec<String> = Vec::new();
    let mut used = 0usize;
    for line in lines.iter().rev() {
        if selected.len() >= max_lines {
            break;
        }
        let sanitized = sanitize_line(line);
        let cost = sanitized.len() + 1;
        if used + cost > max_bytes {
            if selected.is_empty() {
                selected.push(truncate_line(&sanitized, max_bytes));
            }
            break;
        }
        used += cost;
        selected.push(sanitized);
    }
    selected.reverse();
    selected
}

fn sanitize_line(line: &str) -> String {
    line.chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

fn truncate_line(line: &str, max_bytes: usize) -> String {
    // Маркер, перевод строки и хотя бы один байт полезной нагрузки.
    if max_bytes < TRUNCATED_MARKER.len() + 2 {
        return String::new();
    }
    if line.len() + TRUNCATED_MARKER.len() < max_bytes {
        let mut truncated = line.to_owned();
        truncated.push_str(TRUNCATED_MARKER);
        return truncated;
    }

    let budget = max_bytes - TRUNCATED_MARKER.len() - 1;
    let mut cut = 0usize;
    for (index, character) in line.char_indices() {
        if index + character.len_utf8() > budget {
            break;
        }
        cut = index + character.len_utf8();
    }
    let mut truncated = line[..cut].to_owned();
    truncated.push_str(TRUNCATED_MARKER);
    truncated
}

/// Каталог rolling-лога по умолчанию.
///
/// `%ProgramData%\AdaptiveDPI\logs` — каталог установщика; без ProgramData
/// используется временный каталог, чтобы локальный запуск всё равно имел
/// место для записи.
#[must_use]
pub fn default_log_directory() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .map(|root| root.join("AdaptiveDPI").join("logs"))
        .unwrap_or_else(|| std::env::temp_dir().join("AdaptiveDPI").join("logs"))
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
    /// Не удались обе записи; оба ошибки сохранены.
    Both {
        /// Ошибка локального файла.
        log: io::Error,
        /// Ошибка Event Log.
        event: EventLogError,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialize(error) => write!(f, "audit record serialization failed: {error}"),
            Self::Log(error) => write!(f, "local audit log failed: {error}"),
            Self::EventLog(error) => write!(f, "event log failed: {error}"),
            Self::Both { log, event } => {
                write!(
                    f,
                    "local audit log failed: {log}; event log failed: {event}"
                )
            }
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
            Self::Log(error) => Some(error),
            Self::EventLog(error) => Some(error),
            Self::Both { log, .. } => Some(log),
        }
    }
}

/// Пишет одно событие в rolling-файл и в Event Log.
///
/// Обе записи получают одну и ту же отредактированную JSON-строку, поэтому
/// приватность не зависит от sink. Уровень и Event ID выбираются по
/// категории; идентификаторы аудита не пересекаются с жизненным циклом
/// службы.
pub struct AuditLogger<L: LogSink, E: EventLogSink> {
    log: L,
    events: E,
    policy: PrivacyPolicy,
}

impl<L: LogSink, E: EventLogSink> AuditLogger<L, E> {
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

    /// Возвращает Event Log sink.
    #[must_use]
    pub const fn events(&self) -> &E {
        &self.events
    }

    /// Записывает событие в оба sink.
    ///
    /// Оба канала пробуются независимо: сбой файла не отменяет запись в Event
    /// Log и наоборот. Если отказали оба, возвращается [`AuditError::Both`] с
    /// обеими причинами.
    ///
    /// # Errors
    ///
    /// Первая по порядку канала ошибка или агрегат обеих ошибок.
    pub fn record(&mut self, event: &AuditEvent) -> Result<(), AuditError> {
        let line = render_event(event, self.policy).map_err(AuditError::Serialize)?;
        let log_result = self.log.write_line(&line);
        let event_result = self.events.write(
            event_level(event.category),
            audit_event_id(event.category),
            &line,
        );

        match (log_result, event_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(log), Ok(())) => Err(AuditError::Log(log)),
            (Ok(()), Err(event)) => Err(AuditError::EventLog(event)),
            (Err(log), Err(event)) => Err(AuditError::Both { log, event }),
        }
    }
}

/// Адаптер [`Controller`], который дублирует события аудита в локальный лог.
///
/// Обёртка не меняет решения вложенного controller и не имеет собственной
/// политики: события пишет [`AuditLogger`] с политикой из конструктора
/// (production-путь — [`PrivacyPolicy::redacted`]). Ошибка записи аудита не
/// прерывает обработку пакета: путь данных остаётся fail-open.
///
/// Это адаптер и общий путь лога, а не полная production-композиция
/// Pipeline: селектор, адаптер и цикл обработки собираются отдельно.
///
/// Запись синхронная: на каждое событие вызывающий поток делает append в файл
/// и, если Event Log подключён, вызывает sink, удерживая внутренний `Mutex`.
/// Поэтому адаптер `Send + Sync` только когда `C`, `L` и `E` тоже `Send`, а
/// события сериализуются. Ограниченная асинхронная очередь в этом проходе не
/// вводится: без backpressure и join-контракта при завершении она может
/// молча терять записи. Вместо неё отказы считает
/// [`AUDIT_FAILURE_METRIC`] и доступны через [`AuditController::audit_failures`].
enum AuditBackend<L: LogSink, E: EventLogSink> {
    Sync(Mutex<AuditLogger<L, E>>),
    Async {
        tx: Option<SyncSender<AuditEvent>>,
        worker: Option<JoinHandle<()>>,
    },
}

type FailureHook = Box<dyn Fn(u64) + Send + Sync>;

/// Адаптер [`Controller`], который дублирует события аудита в локальный лог.
///
/// Поддерживает синхронный режим ([`AuditController::new`]) для тестов и
/// неблокирующий фоновый поток записи ([`AuditController::new_async`] /
/// [`AuditController::new_async_with`]) для горячего пути пакетов.
pub struct AuditController<C, L: LogSink, E: EventLogSink> {
    inner: C,
    backend: AuditBackend<L, E>,
    failures: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    /// Called after every failed write with the running failure count, so the
    /// production composition can publish [`AUDIT_FAILURE_METRIC`].
    on_failure: Arc<OnceLock<FailureHook>>,
}

impl<C, L: LogSink, E: EventLogSink> Drop for AuditController<C, L, E> {
    fn drop(&mut self) {
        if let AuditBackend::Async { tx, worker } = &mut self.backend {
            drop(tx.take());
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
    }
}

impl<C, L: LogSink, E: EventLogSink> AuditController<C, L, E> {
    /// Создаёт адаптер с политикой [`PrivacyPolicy::redacted`].
    ///
    /// Redacted — единственный production-путь: домен, flow и свободный
    /// `reason` не попадают в лог.
    pub fn new(inner: C, log: L, events: E) -> Self {
        Self::with_policy(inner, log, events, PrivacyPolicy::redacted())
    }

    /// Создаёт адаптер с явной политикой приватности.
    ///
    /// Opt-in политика допустима только по явной команде оператора.
    pub fn with_policy(inner: C, log: L, events: E, policy: PrivacyPolicy) -> Self {
        Self {
            inner,
            backend: AuditBackend::Sync(Mutex::new(AuditLogger::new(log, events, policy))),
            failures: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            on_failure: Arc::new(OnceLock::new()),
        }
    }

    /// Создаёт неблокирующий адаптер с фоновым потоком записи и ограниченной
    /// очередью [`ASYNC_AUDIT_CAPACITY`].
    pub fn new_async(inner: C, log: L, events: E) -> Self
    where
        L: Send + 'static,
        E: Send + 'static,
    {
        Self::new_async_with(inner, log, move || events)
    }

    /// Создаёт неблокирующий адаптер, конструируя `E` внутри фонового потока
    /// (полезно для `!Send` Win32 HANDLE-обёрток вроде `WindowsEventLog`).
    pub fn new_async_with<F>(inner: C, log: L, make_events: F) -> Self
    where
        L: Send + 'static,
        F: FnOnce() -> E + Send + 'static,
        E: 'static,
    {
        Self::with_async_capacity_from(
            inner,
            log,
            make_events,
            PrivacyPolicy::redacted(),
            ASYNC_AUDIT_CAPACITY,
        )
    }

    /// Создаёт неблокирующий адаптер с заданной ёмкостью очереди.
    pub fn with_async_capacity(
        inner: C,
        log: L,
        events: E,
        policy: PrivacyPolicy,
        capacity: usize,
    ) -> Self
    where
        L: Send + 'static,
        E: Send + 'static,
    {
        Self::with_async_capacity_from(inner, log, move || events, policy, capacity)
    }

    fn with_async_capacity_from<F>(
        inner: C,
        log: L,
        make_events: F,
        policy: PrivacyPolicy,
        capacity: usize,
    ) -> Self
    where
        L: Send + 'static,
        F: FnOnce() -> E + Send + 'static,
        E: 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<AuditEvent>(capacity.max(1));
        let failures = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let on_failure: Arc<OnceLock<FailureHook>> = Arc::new(OnceLock::new());

        let worker_failures = Arc::clone(&failures);
        let worker_hook = Arc::clone(&on_failure);
        let worker = thread::Builder::new()
            .name("adpi-audit-writer".to_owned())
            .spawn(move || {
                let mut logger = AuditLogger::new(log, make_events(), policy);
                while let Ok(event) = rx.recv() {
                    if logger.record(&event).is_err() {
                        let total = worker_failures.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(hook) = worker_hook.get() {
                            hook(total);
                        }
                    }
                }
            })
            .ok();

        Self {
            inner,
            backend: AuditBackend::Async {
                tx: Some(tx),
                worker,
            },
            failures,
            dropped,
            on_failure,
        }
    }

    /// Пишет событие в журнал.
    ///
    /// # Errors
    ///
    /// Ошибка сериализации, локального файла, Event Log или переполнения очереди.
    pub fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        match &self.backend {
            AuditBackend::Sync(logger) => logger
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record(event),
            AuditBackend::Async { tx, .. } => {
                let Some(tx) = tx.as_ref() else {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return Err(AuditError::Log(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "async audit channel closed",
                    )));
                };
                match tx.try_send(event.clone()) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        Err(AuditError::Log(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "async audit queue full",
                        )))
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        Err(AuditError::Log(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "async audit channel disconnected",
                        )))
                    }
                }
            }
        }
    }

    /// Возвращает значение из Event Log sink под блокировкой (только для sync-режима).
    ///
    /// # Panics
    ///
    /// Паникует, если вызвано в async-режиме, где sink принадлежит фоновому потоку.
    pub fn with_events<T>(&self, read: impl FnOnce(&E) -> T) -> T {
        match &self.backend {
            AuditBackend::Sync(logger) => read(
                logger
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .events(),
            ),
            AuditBackend::Async { .. } => {
                panic!("with_events is only supported on synchronous AuditController")
            }
        }
    }

    /// Возвращает вложенный controller для чтения состояния селектора.
    pub fn inner(&self) -> &C {
        &self.inner
    }

    /// Возвращает вложенный controller для замены правил.
    ///
    /// Меняются только данные селектора; журнал и его политика остаются
    /// прежними, поэтому hot-reload не открывает второй writer.
    pub fn inner_mut(&mut self) -> &mut C {
        &mut self.inner
    }

    /// Возвращает число событий, которые не удалось записать в аудит.
    ///
    /// Значение соответствует метрике [`AUDIT_FAILURE_METRIC`] и не сбрасывается
    /// автоматически.
    #[must_use]
    pub fn audit_failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// Возвращает число событий, отброшенных при переполнении асинхронной очереди.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Publishes every failed write to `hook` with the running count.
    ///
    /// The composition root uses it to increment [`AUDIT_FAILURE_METRIC`]; a
    /// failing log directory or Event Log must be visible in `status`, not
    /// only inside a thread that owns the controller.
    #[must_use]
    pub fn with_failure_hook(self, hook: FailureHook) -> Self {
        let _ = self.on_failure.set(hook);
        self
    }
}

impl<C: Controller, L: LogSink, E: EventLogSink> Controller for AuditController<C, L, E> {
    fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        self.inner.decide(flow, domain)
    }

    fn decide_at(
        &mut self,
        flow: &FlowKey,
        domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        self.inner.decide_at(flow, domain, now)
    }

    fn decide_ip(&mut self, flow: &FlowKey, ip: Ipv4Addr, now: Duration) -> Option<IpFlowDecision> {
        self.inner.decide_ip(flow, ip, now)
    }

    fn passive_timeout_active(&self) -> bool {
        // Прокси обязан пробрасывать runtime-гейт: production оборачивает
        // SelectorController в AuditController, и дефолт true включил бы
        // сокращённый дедлайн в адаптивном режиме.
        self.inner.passive_timeout_active()
    }

    fn publish_traffic(&self, traffic: &adpi_core::traffic::TrafficLedger) {
        // Production wraps the selector in this audit proxy: not forwarding
        // would leave the control-plane traffic summary permanently empty.
        self.inner.publish_traffic(traffic);
    }

    fn observe(&self, event: &AuditEvent) {
        // Fail-open: сбой аудита не останавливает обработку трафика, но
        // учитывается счётчиком, а не проглатывается молча.
        if self.record(event).is_err() {
            let total = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(hook) = self.on_failure.get() {
                hook(total);
            }
        }
        self.inner.observe(event);
    }

    fn complete_flow(&mut self, flow: &FlowKey) {
        self.inner.complete_flow(flow);
    }

    fn network_changed(&mut self) {
        self.inner.network_changed();
    }

    fn is_override_flow(&self, flow: &FlowKey) -> bool {
        self.inner.is_override_flow(flow)
    }

    fn record_success(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.inner
            .record_success(flow, domain, strategy, latency, now);
    }

    fn record_failure(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        now: Duration,
    ) {
        self.inner
            .record_failure(flow, domain, strategy, latency, now);
    }

    fn record_outcome(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
    ) {
        self.inner
            .record_outcome(flow, domain, strategy, outcome, latency, now);
    }

    fn flow_probe_ownership(&self, flow: &FlowKey) -> FlowProbeOwnership {
        self.inner.flow_probe_ownership(flow)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome_with_probe(
        &mut self,
        flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        self.inner
            .record_outcome_with_probe(flow, domain, strategy, outcome, latency, now, ownership);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome_for_key_with_probe(
        &mut self,
        flow: &FlowKey,
        key: &RuleKey,
        strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        self.inner.record_outcome_for_key_with_probe(
            flow, key, strategy, outcome, latency, now, ownership,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use adpi_model::{DomainName, Protocol, StrategyId};

    use super::*;
    use crate::eventlog::MemoryEventLog;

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
    fn the_audit_wrapper_forwards_the_passive_deadline_gate() {
        struct Gate(bool);
        impl Controller for Gate {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Direct
            }
            fn observe(&self, _event: &AuditEvent) {}
            fn passive_timeout_active(&self) -> bool {
                self.0
            }
        }
        let controller =
            AuditController::new(Gate(false), MemoryLog::default(), MemoryEventLog::default());
        assert!(
            !controller.passive_timeout_active(),
            "the production wrapper must not mask the adaptive gate"
        );
    }

    #[test]
    fn the_audit_wrapper_forwards_traffic_publication() {
        use std::cell::Cell;

        #[derive(Default)]
        struct Recorder {
            published: Cell<usize>,
        }

        impl Controller for Recorder {
            fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
                Decision::Direct
            }

            fn observe(&self, _event: &AuditEvent) {}

            fn publish_traffic(&self, _traffic: &adpi_core::traffic::TrafficLedger) {
                self.published.set(self.published.get() + 1);
            }
        }

        let controller = AuditController::new(
            Recorder::default(),
            MemoryLog::default(),
            MemoryEventLog::default(),
        );
        controller.publish_traffic(&adpi_core::traffic::TrafficLedger::new(1));
        assert_eq!(
            controller.inner().published.get(),
            1,
            "the production wrapper must forward the traffic snapshot"
        );
    }

    #[test]
    fn utc_timestamps_are_iso_8601() {
        assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc_ms(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        assert_eq!(format_utc_ms(1_709_164_800_000), "2024-02-29T00:00:00.000Z");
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
            MemoryEventLog::default(),
            PrivacyPolicy::redacted(),
        );

        logger
            .record(&sample_event(1_700_000_000_123, AuditCategory::Decision))
            .unwrap();

        let line = &logger.log.lines[0];
        assert!(!line.contains("example.com"), "{line}");
        let record = &logger.events().records()[0];
        assert_eq!(record.source, crate::eventlog::EVENT_SOURCE);
        assert_eq!(record.level, EventLevel::Information);
        assert_eq!(&record.message, line);
    }

    #[test]
    fn fault_events_are_written_at_error_level() {
        let mut logger = AuditLogger::new(
            MemoryLog::default(),
            MemoryEventLog::default(),
            PrivacyPolicy::redacted(),
        );

        logger
            .record(&sample_event(1, AuditCategory::Fault))
            .unwrap();

        assert_eq!(logger.events().records()[0].level, EventLevel::Error);
    }

    #[test]
    fn event_log_source_is_shared_with_the_service_lifecycle() {
        assert_eq!(crate::eventlog::EVENT_SOURCE, "AdaptiveDPI");
    }

    #[derive(Debug)]
    struct FailingLog;

    impl LogSink for FailingLog {
        fn write_line(&mut self, _line: &str) -> io::Result<()> {
            Err(io::Error::other("disk is full"))
        }
    }

    #[derive(Debug)]
    struct FailingEventLog;

    impl EventLogSink for FailingEventLog {
        fn write(
            &mut self,
            _level: EventLevel,
            _event_id: u32,
            _message: &str,
        ) -> Result<(), EventLogError> {
            Err(EventLogError {
                operation: "ReportEventW",
                code: 5,
            })
        }
    }

    #[test]
    fn redacted_policy_drops_free_form_reason_with_domain() {
        let event = sample_event(1_700_000_000_123, AuditCategory::Fault)
            .with_reason("reset seen for blocked.example");
        let redacted = render_event(&event, PrivacyPolicy::redacted()).unwrap();
        let opted_in = render_event(&event, PrivacyPolicy::operator_opted_in()).unwrap();

        assert!(!redacted.contains("blocked.example"), "{redacted}");
        assert!(redacted.contains("\"reason\":null"), "{redacted}");
        assert!(opted_in.contains("blocked.example"), "{opted_in}");
    }

    #[test]
    fn file_failure_does_not_lose_the_event_log_write() {
        let mut logger = AuditLogger::new(
            FailingLog,
            MemoryEventLog::default(),
            PrivacyPolicy::redacted(),
        );

        let error = logger
            .record(&sample_event(1, AuditCategory::Fault))
            .unwrap_err();

        assert!(matches!(error, AuditError::Log(_)), "{error:?}");
        assert_eq!(logger.events().records().len(), 1);
    }

    #[test]
    fn event_log_failure_does_not_lose_the_file_write() {
        let mut logger = AuditLogger::new(
            MemoryLog::default(),
            FailingEventLog,
            PrivacyPolicy::redacted(),
        );

        let error = logger
            .record(&sample_event(1, AuditCategory::Fault))
            .unwrap_err();

        assert!(matches!(error, AuditError::EventLog(_)), "{error:?}");
        assert_eq!(logger.log.lines.len(), 1);
    }

    #[test]
    fn both_sink_failures_are_aggregated() {
        let mut logger = AuditLogger::new(FailingLog, FailingEventLog, PrivacyPolicy::redacted());

        let error = logger
            .record(&sample_event(1, AuditCategory::Fault))
            .unwrap_err();

        assert!(matches!(error, AuditError::Both { .. }), "{error:?}");
        let text = error.to_string();
        assert!(text.contains("local audit log"), "{text}");
        assert!(text.contains("event log"), "{text}");
    }

    #[cfg(not(windows))]
    #[test]
    fn rotation_lock_age_policy_reclaims_only_old_locks() {
        assert!(!is_stale_lock_age(
            ROTATION_LOCK_STALE - Duration::from_secs(1)
        ));
        assert!(is_stale_lock_age(ROTATION_LOCK_STALE));
    }

    #[cfg(not(windows))]
    #[test]
    fn lock_ownership_matches_the_exact_nonce_not_a_substring() {
        assert!(lock_owned_by("pid 1 nonce 12-abc-0", "12-abc-0"));
        assert!(!lock_owned_by("pid 1 nonce 12-abc-0", "2-abc-0"));
        assert!(!lock_owned_by("pid 1 nonce other", "12-abc-0"));
    }

    #[cfg(not(windows))]
    #[test]
    fn rotation_lock_drop_does_not_remove_another_owners_lock() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-owner-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lock = RotationLock::acquire(&dir).expect("lock is free");
        let path = dir.join(ROTATION_LOCK_FILE);
        fs::write(&path, "pid 1 nonce other-owner").unwrap();
        drop(lock);

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "pid 1 nonce other-owner",
            "drop must not remove a lock it no longer owns"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn stale_reclaim_only_removes_the_observed_lock_content() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-reclaim-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ROTATION_LOCK_FILE);

        fs::write(&path, "pid 1 nonce a").unwrap();
        assert!(reclaim_if_unchanged(&path, "pid 1 nonce a"));
        assert!(!path.exists());

        fs::write(&path, "pid 1 nonce a").unwrap();
        assert!(!reclaim_if_unchanged(&path, "pid 2 nonce b"));
        assert!(path.exists(), "a changed lock must not be removed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn rotation_lock_recovers_orphaned_file_and_blocks_concurrent_acquire() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-win-lock-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ROTATION_LOCK_FILE);

        fs::write(&path, "pid 99999 nonce orphaned\n").unwrap();
        let lock = RotationLock::acquire(&dir)
            .expect("orphaned lock file without open handle recovers immediately");
        assert!(
            RotationLock::acquire(&dir).is_none(),
            "live exclusive handle must block concurrent acquire"
        );

        drop(lock);
        assert!(!path.exists(), "drop cleans up released lock file");
        let reacquired = RotationLock::acquire(&dir).expect("reacquire after drop");
        drop(reacquired);
        assert!(!path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_lock_stress_test_enforces_strict_mutual_exclusion() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Barrier;

        const THREADS: usize = 8;
        const ITERATIONS: usize = 200;

        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-lock-stress-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let barrier = Arc::new(Barrier::new(THREADS));
        let active_owners = Arc::new(AtomicUsize::new(0));
        let max_active_owners = Arc::new(AtomicUsize::new(0));
        let successful_acquires = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let dir = dir.clone();
            let barrier = Arc::clone(&barrier);
            let active_owners = Arc::clone(&active_owners);
            let max_active_owners = Arc::clone(&max_active_owners);
            let successful_acquires = Arc::clone(&successful_acquires);

            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..ITERATIONS {
                    if let Some(lock) = RotationLock::acquire(&dir) {
                        let current = active_owners.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active_owners.fetch_max(current, Ordering::SeqCst);
                        assert_eq!(current, 1, "RotationLock allowed concurrent owners");
                        thread::yield_now();
                        assert_eq!(
                            active_owners.fetch_sub(1, Ordering::SeqCst),
                            1,
                            "RotationLock active owner count corrupted"
                        );
                        successful_acquires.fetch_add(1, Ordering::Relaxed);
                        drop(lock);
                    } else {
                        thread::yield_now();
                    }
                }
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(active_owners.load(Ordering::SeqCst), 0);
        assert_eq!(max_active_owners.load(Ordering::SeqCst), 1);
        assert!(successful_acquires.load(Ordering::Relaxed) > 0);
        assert!(
            !dir.join(ROTATION_LOCK_FILE).exists(),
            "released rotation lock file must be cleaned up"
        );
        let final_lock =
            RotationLock::acquire(&dir).expect("lock must be acquirable after contention");
        drop(final_lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_logger_concurrent_rotation_stress_test_has_no_races() {
        use std::sync::Barrier;

        const THREADS: usize = 6;
        const EVENTS_PER_THREAD: u64 = 40;

        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-rotate-stress-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for worker in 0..THREADS {
            let dir = dir.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut logger = AuditLogger::new(
                    RollingFileLog::new(&dir, 256),
                    MemoryEventLog::default(),
                    PrivacyPolicy::redacted(),
                );
                barrier.wait();
                for seq in 0..EVENTS_PER_THREAD {
                    let ts = u64::try_from(worker).unwrap_or(0) * 1_000 + seq;
                    logger
                        .record(&sample_event(ts, AuditCategory::Decision))
                        .unwrap();
                }
                assert_eq!(
                    logger.events().records().len(),
                    usize::try_from(EVENTS_PER_THREAD).unwrap()
                );
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert!(
            !dir.join(ROTATION_LOCK_FILE).exists(),
            "rotation lock file must not remain after threads exit"
        );
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".old."),
                "leftover rotation backup file found: {name}"
            );
        }

        let current_path = dir.join(DEFAULT_LOG_FILE);
        let rotated_path = dir.join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}"));
        assert!(current_path.exists(), "current log file must exist");
        assert!(rotated_path.exists(), "rotated archive must exist");

        let mut total_lines = 0usize;
        for path in [current_path, rotated_path] {
            let content = fs::read_to_string(&path).unwrap();
            for line in content.lines() {
                let parsed: serde_json::Value =
                    serde_json::from_str(line).expect("log line must remain valid JSON");
                assert_eq!(parsed["category"], "decision");
                total_lines += 1;
            }
        }
        assert!(total_lines > 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_rotation_restores_the_previous_archive() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-archive-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let current = dir.join(DEFAULT_LOG_FILE);
        let rotated = dir.join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}"));
        fs::write(&rotated, "old archive\n").unwrap();

        // Текущего файла нет: rename не удастся, архив обязан остаться.
        let result = replace_rotated(&current, &rotated, "nonce");

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&rotated).unwrap(), "old archive\n");
        assert!(!dir
            .join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}.old.nonce"))
            .exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_tail_seeks_from_end_on_large_log_file() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-tail-large-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DEFAULT_LOG_FILE);
        {
            let mut file = fs::File::create(&path).unwrap();
            let filler = "line-padding-0123456789abcdef0123456789abcdef0123456789abcdef\n";
            for _ in 0..12_000 {
                file.write_all(filler.as_bytes()).unwrap();
            }
            file.write_all(b"final-1\nfinal-2\nfinal-3\n").unwrap();
        }

        let tail = read_tail(&dir, 3);
        assert_eq!(tail.lines, vec!["final-1", "final-2", "final-3"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_replaces_the_archive_and_removes_the_backup() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-replace-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let current = dir.join(DEFAULT_LOG_FILE);
        let rotated = dir.join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}"));
        fs::write(&current, "new archive\n").unwrap();
        fs::write(&rotated, "old archive\n").unwrap();

        replace_rotated(&current, &rotated, "nonce").unwrap();

        assert!(!current.exists());
        assert_eq!(fs::read_to_string(&rotated).unwrap(), "new archive\n");
        assert!(!dir
            .join(format!("{DEFAULT_LOG_FILE}{ROTATED_SUFFIX}.old.nonce"))
            .exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_audit_controller_drops_without_blocking_when_channel_is_full() {
        struct BlockingLog {
            gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
        }
        impl LogSink for BlockingLog {
            fn write_line(&mut self, _line: &str) -> io::Result<()> {
                let (lock, cvar) = &*self.gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cvar.wait(open).unwrap();
                }
                Ok(())
            }
        }

        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let controller = AuditController::with_async_capacity(
            (),
            BlockingLog {
                gate: Arc::clone(&gate),
            },
            MemoryEventLog::default(),
            PrivacyPolicy::redacted(),
            2,
        );
        let event = AuditEvent::new(1, AuditCategory::Decision);

        for _ in 0..20 {
            let _ = controller.record(&event);
        }
        assert!(controller.dropped_events() > 0);

        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
    }

    #[test]
    fn async_audit_controller_flushes_queued_events_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-audit-async-flush-{}-{}",
            std::process::id(),
            line_unique()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log = RollingFileLog::new(&dir, 64 * 1024);
        let path = log.path();

        {
            let controller = AuditController::new_async((), log, MemoryEventLog::default());
            for i in 0..5 {
                let event = AuditEvent::new(i, AuditCategory::Decision);
                controller.record(&event).unwrap();
            }
            // Drop joins worker and flushes all 5 queued events.
        }

        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    fn line_unique() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }
}
