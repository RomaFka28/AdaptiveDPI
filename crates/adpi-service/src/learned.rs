//! Персистентность выученного ранга на стороне службы.
//!
//! Единственный писатель `%ProgramData%\AdaptiveDPI\learned-state.json` —
//! служба. Кооперативный lock-файл в том же каталоге удерживается на всё время
//! жизни службы, поэтому второй инстанс не затирает состояние; lock старше
//! 60 секунд считается оставленным упавшим процессом и может быть перехвачен.
//!
//! Запись атомарная ([`adpi_core::learned::save_atomic`]) и с debounce:
//! тик чаще интервала ничего не пишет. Остановка службы делает финальный
//! flush, поэтому последний снимок ранга не теряется. CLI только читает файл:
//! [`LearnedWriter`] живёт в сервисном процессе.
//!
//! Данные для записи приходят из [`adpi_core::learned::RankSnapshot`], который
//! packet thread публикует в [`SelectionRuntime`]: сам селектор не Send и
//! остаётся в своём потоке.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use adpi_core::learned::{save_atomic, LearnedState, RankSnapshot};
use adpi_core::selection::SelectionRuntime;

use crate::shutdown::ShutdownSignal;

pub use adpi_core::learned::{LEARNED_LOCK_FILE, LEARNED_STATE_FILE};

use adpi_core::learned::LEARNED_TAKEOVER_FILE;

/// Интервал debounce между записями: 45 секунд, внутри требуемых 30–60.
pub const LEARNED_WRITE_INTERVAL: Duration = Duration::from_secs(45);

/// Возраст lock-файла, после которого он считается оставленным упавшим
/// процессом.
pub const LEARNED_LOCK_STALE: Duration = Duration::from_secs(60);

/// Период проверки остановки и снимка ранга в фоновом потоке.
const WRITER_TICK: Duration = Duration::from_secs(5);

static LOCK_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Фоновый писатель ранга с debounce и финальным flush.
#[derive(Debug)]
pub struct LearnedWriter {
    directory: PathBuf,
    fingerprint: u64,
    interval: Duration,
    state: Option<LearnedState>,
    last_write: Option<Duration>,
    /// Кооперативный lock на время жизни писателя; освобождается в Drop.
    lock: LearnedLock,
}

/// Смена состояния периодической записи без содержимого снимка или пути.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterEvent {
    /// Первая ошибка в серии.
    WriteFailed,
    /// Первая успешная запись после ошибки.
    Recovered,
}

/// Причина завершения потока сохранения оценок.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterExit {
    /// Последний снимок сохранён.
    Flushed,
    /// Владение потеряно, дальнейшие записи запрещены.
    OwnershipLost,
    /// Не удалось сохранить последний снимок.
    FlushFailed,
}

impl LearnedWriter {
    /// Открывает писатель: берёт lock и читает существующее состояние.
    ///
    /// Битый файл не является ошибкой открытия: состояние остаётся None, и
    /// служба стартует без приоров. Ошибка возвращается только для lock,
    /// который держит другой живой писатель.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку ввода-вывода создания каталога, lock-файла или
    /// чтения каталога.
    pub fn open(directory: impl Into<PathBuf>, fingerprint: u64) -> io::Result<Self> {
        let directory = directory.into();
        fs::create_dir_all(&directory)?;
        let lock = LearnedLock::acquire(&directory)?;
        let state = fs::read_to_string(directory.join(LEARNED_STATE_FILE))
            .ok()
            .and_then(|text| LearnedState::from_json(&text));
        Ok(Self {
            directory,
            fingerprint,
            interval: LEARNED_WRITE_INTERVAL,
            state,
            last_write: None,
            lock,
        })
    }

    /// Задаёт интервал debounce; тестовый вход, боевой интервал — константа.
    #[cfg(test)]
    fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Возвращает загруженное состояние, если файл был валиден.
    #[must_use]
    pub fn state(&self) -> Option<&LearnedState> {
        self.state.as_ref()
    }

    /// Возвращает путь файла состояния.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.directory.join(LEARNED_STATE_FILE)
    }

    /// Подтверждает владение lock-файлом.
    ///
    /// Различает потерю владения и временный сбой ввода-вывода: потеря
    /// останавливает писатель, сбой — только откладывает подтверждение.
    pub fn heartbeat(&self) -> Heartbeat {
        self.lock.refresh()
    }

    fn is_due(&self, now: Duration) -> bool {
        self.last_write
            .is_none_or(|last| now.saturating_sub(last) >= self.interval)
    }

    /// Сохраняет снимок, если с прошлой записи прошёл интервал debounce.
    ///
    /// Возвращает true только когда файл действительно перезаписан.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку ввода-вывода атомарной записи.
    pub fn tick(&mut self, snapshot: &RankSnapshot, now: Duration) -> io::Result<bool> {
        if !self.is_due(now) {
            return Ok(false);
        }
        self.write(snapshot)?;
        self.last_write = Some(now);
        Ok(true)
    }

    /// Немедленно сохраняет снимок, игнорируя debounce.
    ///
    /// Вызывается на остановке службы: последний ранг не должен зависеть от
    /// того, успел ли истечь интервал.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку ввода-вывода атомарной записи.
    pub fn flush(&mut self, snapshot: &RankSnapshot) -> io::Result<()> {
        self.write(snapshot)
    }

    fn write(&mut self, snapshot: &RankSnapshot) -> io::Result<()> {
        // Отпечаток пересчитывается на каждой записи: config apply не
        // перезапускает data path, поэтому отпечаток, снятый при старте,
        // устарел бы, и приоры следующего запуска отбросились бы как stale.
        self.fingerprint = fingerprint_for_directory(&self.directory);
        let state = LearnedState::capture_observations(
            &snapshot.entries,
            self.fingerprint,
            snapshot.captured_at,
            wall_clock_ms(),
        );
        save_atomic(&self.path(), state.to_json().as_bytes())?;
        self.state = Some(state);
        Ok(())
    }

    /// Крутится до остановки: тикает debounce и делает финальный flush.
    ///
    /// Ошибки записи не останавливают службу: ранг не участвует в пакетных
    /// решениях, а следующий тик повторит попытку.
    pub fn run(self, runtime: Arc<SelectionRuntime>, shutdown: ShutdownSignal) -> WriterExit {
        self.run_with(&runtime, || shutdown.wait_timeout(WRITER_TICK), |_| {})
    }

    fn run_with(
        self,
        runtime: &SelectionRuntime,
        wait: impl FnMut() -> bool,
        report: impl FnMut(WriterEvent),
    ) -> WriterExit {
        let origin = Instant::now();
        self.run_loop(
            wait,
            || origin.elapsed(),
            || runtime.rank_snapshot(),
            report,
        )
    }

    fn run_loop(
        mut self,
        mut wait: impl FnMut() -> bool,
        elapsed: impl Fn() -> Duration,
        mut snapshot: impl FnMut() -> RankSnapshot,
        mut report: impl FnMut(WriterEvent),
    ) -> WriterExit {
        let mut tracker = HeartbeatTracker::default();
        let mut failed = false;
        loop {
            let stopping = wait();
            // Владение подтверждается до проверки остановки. Потерянный lock
            // означает, что файл мог забрать другой инстанс: писать поверх
            // него нельзя даже на финальном flush. Временный сбой терпится
            // ограниченно: постоянный отказ ФС — тоже потеря владения.
            let heartbeat = self.heartbeat();
            if !tracker.observe(heartbeat) {
                return WriterExit::OwnershipLost;
            }
            if heartbeat == Heartbeat::Retry {
                if stopping {
                    return WriterExit::OwnershipLost;
                }
                continue;
            }
            let now = elapsed();
            if !stopping && !self.is_due(now) {
                continue;
            }
            let snapshot = snapshot();
            if stopping {
                if self.flush(&snapshot).is_err() {
                    return WriterExit::FlushFailed;
                }
                if failed {
                    report(WriterEvent::Recovered);
                }
                return WriterExit::Flushed;
            }
            match self.tick(&snapshot, now) {
                Err(_) if !failed => {
                    failed = true;
                    report(WriterEvent::WriteFailed);
                }
                Ok(true) if failed => {
                    failed = false;
                    report(WriterEvent::Recovered);
                }
                _ => {}
            }
        }
    }

    /// Запускает writer отдельным потоком.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку, если поток не удалось создать.
    pub fn spawn(
        writer: Self,
        runtime: Arc<SelectionRuntime>,
        shutdown: ShutdownSignal,
    ) -> io::Result<JoinHandle<WriterExit>> {
        Self::spawn_reporting(writer, runtime, shutdown, |_| {})
    }

    pub(crate) fn spawn_reporting(
        writer: Self,
        runtime: Arc<SelectionRuntime>,
        shutdown: ShutdownSignal,
        report: impl FnMut(WriterEvent) + Send + 'static,
    ) -> io::Result<JoinHandle<WriterExit>> {
        thread::Builder::new()
            .name("adpi-learned-state".to_owned())
            .spawn(move || writer.run_with(&runtime, || shutdown.wait_timeout(WRITER_TICK), report))
    }
}

/// Результат подтверждения владения lock-файлом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heartbeat {
    /// Lock всё ещё наш.
    Owned,
    /// Lock исчез или принадлежит другому процессу: писать нельзя.
    Lost,
    /// Временный сбой ввода-вывода; владение не опровергнуто.
    Retry,
}

/// Счётчик подряд идущих временных сбоев heartbeat.
///
/// Постоянный отказ ФС нельзя принимать за временный: писатель без
/// подтверждённого владения не должен ни продолжать тики, ни делать финальный
/// flush. После HEARTBEAT_RETRY_LIMIT подряд сбой считается потерей lock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeartbeatTracker {
    retries: u32,
}

/// Сколько подряд временных сбоев терпит писатель (5 с на 12 тиков = 60 с).
pub const HEARTBEAT_RETRY_LIMIT: u32 = 12;

impl HeartbeatTracker {
    /// Учитывает результат heartbeat; false означает остановиться.
    pub fn observe(&mut self, heartbeat: Heartbeat) -> bool {
        match heartbeat {
            Heartbeat::Owned => {
                self.retries = 0;
                true
            }
            Heartbeat::Lost => false,
            Heartbeat::Retry => {
                self.retries = self.retries.saturating_add(1);
                self.retries < HEARTBEAT_RETRY_LIMIT
            }
        }
    }
}

/// Guard-файл перехвата устаревшего lock.
///
/// Удаляется в Drop, поэтому ошибка или ранний выход не оставляют его
/// навсегда: следующий претендент либо увидит свежий guard, либо уберёт
/// устаревший.
#[derive(Debug)]
struct TakeoverGuard {
    path: PathBuf,
}

impl TakeoverGuard {
    fn acquire(path: &Path) -> io::Result<Self> {
        OpenOptions::new().write(true).create_new(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Возвращает guard, если файл устарел по mtime.
    fn stale(path: &Path) -> Option<Self> {
        let age = fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok());
        age.filter(|age| *age > LEARNED_LOCK_STALE).map(|_| Self {
            path: path.to_path_buf(),
        })
    }

    fn remove(self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for TakeoverGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Кооперативный lock одного писателя.
#[derive(Debug)]
struct LearnedLock {
    path: PathBuf,
    nonce: String,
}

impl LearnedLock {
    fn acquire(directory: &Path) -> io::Result<Self> {
        let path = directory.join(LEARNED_LOCK_FILE);
        let takeover = directory.join(LEARNED_TAKEOVER_FILE);
        // Три попытки: вторая и третья только после перехвата устаревшего
        // lock под отдельным guard-файлом.
        for attempt in 0..3 {
            let stamp = wall_clock_ms();
            let nonce = format!(
                "{}-{stamp}-{}",
                process::id(),
                LOCK_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            );
            let contents = format!("pid {}\nwall_ms {}\nnonce {nonce}\n", process::id(), stamp);
            let temp = directory.join(format!(
                ".learned.lock.{}.{stamp}.{}.tmp",
                process::id(),
                LOCK_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            let mut temp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            if let Err(error) = temp_file.write_all(contents.as_bytes()) {
                drop(temp_file);
                let _ = fs::remove_file(&temp);
                return Err(error);
            }
            drop(temp_file);

            let link_result = fs::hard_link(&temp, &path);
            let _ = fs::remove_file(&temp);
            let acquire_result = match link_result {
                Ok(()) => Ok(()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    match OpenOptions::new().write(true).create_new(true).open(&path) {
                        Ok(mut file) => {
                            if let Err(error) = file.write_all(contents.as_bytes()) {
                                drop(file);
                                let _ = fs::remove_file(&path);
                                return Err(error);
                            }
                            Ok(())
                        }
                        Err(err) => Err(err),
                    }
                }
                Err(error) => Err(error),
            };
            match acquire_result {
                Ok(()) => return Ok(Self { path, nonce }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 2 => {
                    if !lock_is_stale(&path) {
                        return Err(error);
                    }
                    // Перехват сериализуется guard-файлом: без него два
                    // претендента могли бы удалить lock друг друга, и оба
                    // стали бы писателями.
                    match TakeoverGuard::acquire(&takeover) {
                        Ok(_guard) => {
                            // Под guard повторно проверяем: пока мы ждали,
                            // владелец мог подтвердить владение heartbeat'ом.
                            if lock_is_stale(&path) {
                                let _ = fs::remove_file(&path);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                            // Другой претендент уже перехватывает. Устаревший
                            // guard (краш претендента) убираем и повторяем
                            // попытку, а не блокируем писатель навсегда.
                            if let Some(guard) = TakeoverGuard::stale(&takeover) {
                                guard.remove();
                                continue;
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!("learned state takeover in progress: {}", path.display()),
                            ));
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("learned state is locked: {}", path.display()),
        ))
    }
}

impl LearnedLock {
    /// Подтверждает владение: сверяет nonce и переписывает lock.
    ///
    /// Проверка nonce обязательна: если писатель залип дольше
    /// LEARNED_LOCK_STALE, файл мог перехватить другой инстанс. Без проверки
    /// возобновившийся писатель «подтверждал» бы чужой lock и продолжал
    /// писать без владения. Переписываются оба признака — mtime и записанное
    /// время, поэтому живой lock не выглядит брошенным ни по одному из них.
    fn refresh(&self) -> Heartbeat {
        let written = format!(
            "pid {}\nwall_ms {}\nnonce {}\n",
            process::id(),
            wall_clock_ms(),
            self.nonce
        );
        // Читаем и пишем через один дескриптор и без truncate: в тексте
        // остаётся nonce, даже если процесс упадёт посреди записи.
        let mut file = match OpenOptions::new().read(true).write(true).open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Heartbeat::Lost,
            Err(_) => return Heartbeat::Retry,
        };
        let mut current = String::new();
        if file.read_to_string(&mut current).is_err() {
            // Нечитаемое содержимое — чужой или испорченный lock, а не
            // временный сбой: продолжать писать под ним нельзя.
            return Heartbeat::Lost;
        }
        if lock_nonce(&current).as_deref() != Some(self.nonce.as_str()) {
            return Heartbeat::Lost;
        }
        if file.seek(SeekFrom::Start(0)).is_err()
            || file.write_all(written.as_bytes()).is_err()
            || file
                .set_len(u64::try_from(written.len()).unwrap_or(u64::MAX))
                .is_err()
        {
            return Heartbeat::Retry;
        }
        if file.set_modified(SystemTime::now()).is_err() {
            return Heartbeat::Retry;
        }
        // Путь мог быть подменён перехватом, пока мы писали: владение
        // подтверждается только если в файле по пути всё ещё наш nonce.
        match fs::read_to_string(&self.path) {
            Ok(text) if lock_nonce(&text).as_deref() == Some(self.nonce.as_str()) => {
                Heartbeat::Owned
            }
            Ok(_) => Heartbeat::Lost,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Heartbeat::Lost,
            Err(_) => Heartbeat::Retry,
        }
    }
}

impl Drop for LearnedLock {
    fn drop(&mut self) {
        // Удаляется только собственный lock: по пути мог уже лежать файл
        // нового владельца.
        if fs::read_to_string(&self.path)
            .ok()
            .is_some_and(|text| lock_nonce(&text).as_deref() == Some(self.nonce.as_str()))
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Возвращает true, когда lock-файл старше [`LEARNED_LOCK_STALE`].
///
/// Возраст берётся из mtime: живой писатель обновляет его каждым heartbeat'ом.
/// Записанный wall_ms — только запасной вариант для файловой системы без
/// mtime; чужой формат не должен навсегда блокировать службу.
fn lock_is_stale(path: &Path) -> bool {
    let file_age = fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .map(|age| u64::try_from(age.as_millis()).unwrap_or(u64::MAX));
    let written_age = fs::read_to_string(path)
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("wall_ms "))
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
        .map(|stamp| wall_clock_ms().saturating_sub(stamp));
    let stale = u64::try_from(LEARNED_LOCK_STALE.as_millis()).unwrap_or(u64::MAX);
    // Живой писатель обновляет оба признака heartbeat'ом. Брошен, если
    // устарел любой из них; отсутствующий признак тоже считается устаревшим.
    // При уходе часов назад записанное время насыщается нулём, но старый mtime
    // всё равно выдаёт брошенный lock.
    let mtime_stale = file_age.is_none_or(|age| age > stale);
    let written_stale = written_age.is_none_or(|age| age > stale);
    // Упавший процесс не успевает состарить lock: SCM может перезапустить
    // службу раньше LEARNED_LOCK_STALE. Записанный pid позволяет забрать lock
    // сразу, если процесса уже нет.
    let pid_dead = fs::read_to_string(path)
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("pid "))
                .and_then(|value| value.trim().parse::<u32>().ok())
        })
        .is_some_and(|pid| !adpi_win::pid::process_is_alive(pid));
    pid_dead || mtime_stale || written_stale
}

/// Считает отпечаток действующей конфигурации каталога.
///
/// Если есть active snapshot, отпечаток берётся по нему: config apply пишет
/// active.toml и не трогает исходные документы, поэтому иначе приоры старого
/// профиля пережили бы смену конфигурации. Без snapshot читаются service.toml,
/// domains.toml, strategies.toml и, при наличии, domains.user.toml.
/// Отсутствующий обязательный документ даёт пустую часть,
/// а не ошибку: служба уже отчитается об этом через config store.
#[must_use]
pub fn fingerprint_for_directory(directory: &Path) -> u64 {
    // Config apply пишет active.toml и не трогает исходные документы, поэтому
    // действующая конфигурация — именно snapshot; иначе приоры старого профиля
    // пережили бы смену. Без snapshot отпечаток считается по источникам.
    if let Ok(active) = fs::read(directory.join(adpi_config::ACTIVE_FILE_NAME)) {
        return adpi_core::learned::config_fingerprint(&[&active]);
    }
    let service = fs::read(directory.join(adpi_config::SERVICE_FILE)).unwrap_or_default();
    let domains = fs::read(directory.join(adpi_config::DOMAINS_FILE)).unwrap_or_default();
    let strategies = fs::read(directory.join(adpi_config::STRATEGIES_FILE)).unwrap_or_default();
    match adpi_config::read_user_domains(directory) {
        Ok(Some(user)) => adpi_core::learned::config_fingerprint(&[
            &service,
            &domains,
            &strategies,
            user.as_bytes(),
        ]),
        _ => adpi_core::learned::config_fingerprint(&[&service, &domains, &strategies]),
    }
}

/// Возвращает nonce из содержимого lock-файла.
fn lock_nonce(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("nonce "))
        .map(|value| value.trim().to_owned())
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::{
        Heartbeat, LearnedWriter, WriterEvent, WriterExit, LEARNED_LOCK_FILE, LEARNED_STATE_FILE,
    };
    use adpi_core::learned::{
        LearnedState, RankObservation, RankSnapshot, LEARNED_STATE_VERSION, PROFILE_VERSION,
    };
    use adpi_core::rules::RuleKey;
    use adpi_core::selection::SelectionRuntime;
    use adpi_model::{DomainName, StrategyId};
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::SystemTime;

    use crate::shutdown::ShutdownSignal;

    const FINGERPRINT: u64 = 0xfeed_face_cafe_beef;
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "adpi-learned-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn observation(
        strategy: &str,
        attempts: u32,
        successes: u32,
        last_seen_ms: u64,
    ) -> RankObservation {
        RankObservation {
            rule: RuleKey::domain(DomainName::parse("example.com").expect("domain")),
            ip: Ipv4Addr::UNSPECIFIED,
            strategy: StrategyId::new(strategy),
            attempts,
            successes,
            last_seen: Duration::from_millis(last_seen_ms),
            last_seen_wall_ms: None,
        }
    }

    fn snapshot(entries: Vec<RankObservation>, captured_at_ms: u64) -> RankSnapshot {
        RankSnapshot {
            captured_at: Duration::from_millis(captured_at_ms),
            entries,
        }
    }

    #[test]
    fn a_corrupt_state_file_starts_clean() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join(LEARNED_STATE_FILE), b"{ truncated").expect("write corrupt");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open despite corrupt state");
        assert!(writer.state().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshots_are_requested_only_when_due_or_stopping() {
        let dir = temp_dir("due");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        let path = writer.path();
        let runtime = SelectionRuntime::new();
        let now = std::cell::Cell::new(0);
        let mut requests = Vec::new();
        let mut ticks = (0_u32..=45).step_by(5).chain([89]);
        let exit = writer.run_loop(
            || {
                let seconds = ticks.next().expect("stop at 89");
                now.set(seconds);
                runtime.publish_rank(snapshot(vec![observation("a", seconds + 1, 0, 0)], 0));
                seconds == 89
            },
            || Duration::from_secs(u64::from(now.get())),
            || {
                requests.push(now.get());
                runtime.rank_snapshot()
            },
            |_| panic!("unexpected event"),
        );
        assert_eq!(exit, WriterExit::Flushed);
        assert_eq!(requests, [0, 45, 89]);
        let saved = LearnedState::from_json(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(saved.entries[0].attempts, 90);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn debounce_does_not_write_more_often_than_the_interval() {
        let dir = temp_dir("debounce");
        let mut writer = LearnedWriter::open(&dir, FINGERPRINT)
            .expect("open")
            .with_interval(Duration::from_secs(10));
        let snap = snapshot(vec![observation("a", 5, 4, 1_000)], 2_000);
        assert!(writer.tick(&snap, Duration::ZERO).expect("first write"));
        let first = fs::read_to_string(writer.path()).expect("read first");

        assert!(
            !writer
                .tick(&snap, Duration::from_secs(9))
                .expect("debounced tick"),
            "a tick inside the interval must not write"
        );
        assert_eq!(fs::read_to_string(writer.path()).expect("read"), first);

        assert!(
            writer
                .tick(&snap, Duration::from_secs(10))
                .expect("tick after interval"),
            "the interval elapsed, the next tick writes"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn flush_writes_even_before_the_interval() {
        let dir = temp_dir("flush");
        let mut writer = LearnedWriter::open(&dir, FINGERPRINT)
            .expect("open")
            .with_interval(Duration::from_secs(60));
        writer
            .tick(
                &snapshot(vec![observation("a", 1, 1, 10)], 20),
                Duration::ZERO,
            )
            .expect("first write");
        writer
            .flush(&snapshot(vec![observation("b", 7, 6, 10)], 20))
            .expect("flush");
        let state = LearnedState::from_json(&fs::read_to_string(writer.path()).expect("read"))
            .expect("valid json");
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].strategy, StrategyId::new("b"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_second_writer_is_refused_while_the_lock_is_held() {
        let dir = temp_dir("lock");
        let first = LearnedWriter::open(&dir, FINGERPRINT).expect("first writer");
        let error = LearnedWriter::open(&dir, FINGERPRINT).expect_err("second writer");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        drop(first);
        assert!(
            LearnedWriter::open(&dir, FINGERPRINT).is_ok(),
            "the lock is released with the writer"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stale_lock_is_taken_over() {
        let dir = temp_dir("stale-lock");
        let lock_path = dir.join(LEARNED_LOCK_FILE);
        fs::write(&lock_path, b"pid 1\nwall_ms 0\nnonce dead").expect("write lock");
        // Брошенный lock упавшего процесса: стары и содержимое, и mtime.
        let old = SystemTime::now() - Duration::from_secs(120);
        fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .expect("lock file")
            .set_modified(old)
            .expect("age the lock");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("take over stale lock");
        drop(writer);
        assert!(!dir.join(LEARNED_LOCK_FILE).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_heartbeat_keeps_a_live_lock_from_looking_stale() {
        let directory = temp_dir("heartbeat");
        let writer = LearnedWriter::open(&directory, 7).expect("writer");
        let lock_path = directory.join(LEARNED_LOCK_FILE);
        // Состариваем mtime так, будто служба работает дольше LEARNED_LOCK_STALE.
        let old = SystemTime::now() - Duration::from_secs(120);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .expect("lock file");
        file.set_modified(old).expect("age the lock");
        // Живой писатель подтверждает владение — lock снова свежий.
        assert_eq!(writer.heartbeat(), Heartbeat::Owned);
        assert!(
            LearnedWriter::open(&directory, 7).is_err(),
            "a live writer that beats is not stale"
        );
    }

    #[test]
    fn a_lost_lock_file_stops_the_writer_instead_of_writing_without_it() {
        let directory = temp_dir("lost-lock");
        let writer = LearnedWriter::open(&directory, 7).expect("writer");
        fs::remove_file(directory.join(LEARNED_LOCK_FILE)).expect("remove lock");
        assert_eq!(
            writer.heartbeat(),
            Heartbeat::Lost,
            "a writer without its lock must notice"
        );
        // Файл больше никем не удерживается: новый писатель вправе занять lock.
        assert!(LearnedWriter::open(&directory, 7).is_ok());
    }

    #[test]
    fn a_transient_heartbeat_failure_is_tolerated_only_for_a_while() {
        let mut tracker = super::HeartbeatTracker::default();
        for _ in 0..(super::HEARTBEAT_RETRY_LIMIT - 1) {
            assert!(tracker.observe(Heartbeat::Retry));
        }
        assert!(
            !tracker.observe(Heartbeat::Retry),
            "a permanent filesystem failure must stop the writer"
        );
        // Успешный heartbeat сбрасывает счётчик.
        let mut tracker = super::HeartbeatTracker::default();
        assert!(tracker.observe(Heartbeat::Retry));
        assert!(tracker.observe(Heartbeat::Owned));
        for _ in 0..(super::HEARTBEAT_RETRY_LIMIT - 1) {
            assert!(tracker.observe(Heartbeat::Retry));
        }
    }

    #[test]
    fn a_lock_without_the_recorded_time_is_stale_even_with_a_fresh_mtime() {
        let directory = temp_dir("garbage-lock");
        let path = directory.join(LEARNED_LOCK_FILE);
        fs::write(&path, b"pid 1\nnonce dead\n").expect("write lock");
        assert!(
            super::lock_is_stale(&path),
            "a fresh mtime must not hide a lock without the recorded time"
        );
    }

    #[test]
    fn a_lock_from_a_dead_process_is_taken_over_immediately() {
        let directory = temp_dir("dead-pid-lock");
        // Свежие mtime и wall_ms, но процесса с таким pid нет: SCM мог
        // перезапустить службу до истечения LEARNED_LOCK_STALE.
        fs::write(
            directory.join(LEARNED_LOCK_FILE),
            b"pid 4000000\nwall_ms 9999999999999\nnonce dead\n",
        )
        .expect("write lock");
        assert!(
            LearnedWriter::open(&directory, 7).is_ok(),
            "a dead owner must not block persistence after a crash"
        );
    }
    #[test]
    fn a_replaced_lock_with_another_nonce_is_detected() {
        let directory = temp_dir("nonce");
        let writer = LearnedWriter::open(&directory, 7).expect("writer");
        fs::write(
            directory.join(LEARNED_LOCK_FILE),
            b"pid 999\nwall_ms 1\nnonce other-writer\n",
        )
        .expect("replace lock");
        assert_eq!(
            writer.heartbeat(),
            Heartbeat::Lost,
            "a heartbeat must never confirm a lock owned by another writer"
        );
    }

    #[test]
    fn the_saved_file_has_the_expected_version_profile_and_fingerprint() {
        let dir = temp_dir("contents");
        let mut writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        writer
            .tick(
                &snapshot(vec![observation("a", 5, 4, 1_000)], 2_000),
                Duration::ZERO,
            )
            .expect("write");
        let state = LearnedState::from_json(&fs::read_to_string(writer.path()).expect("read"))
            .expect("valid json");
        assert_eq!(state.version, LEARNED_STATE_VERSION);
        assert_eq!(state.profile, PROFILE_VERSION);
        // Отпечаток пересчитывается на записи по действующей конфигурации:
        // в пустом каталоге это отпечаток пустых документов.
        assert_eq!(state.fingerprint, super::fingerprint_for_directory(&dir));
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].attempts, 5);
        assert_eq!(state.entries[0].successes, 4);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn write_failures_warn_once_and_the_next_success_reports_recovery() {
        let dir = temp_dir("retry");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        let path = writer.path();
        fs::create_dir(&path).expect("block atomic rename");
        let runtime = SelectionRuntime::new();
        let tick = std::cell::Cell::new(0);
        let mut events = Vec::new();
        let exit = std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::sync_channel(0);
            let (ack, done) = std::sync::mpsc::sync_channel(0);
            let worker_runtime = &runtime;
            scope.spawn(move || {
                for attempts in receive {
                    worker_runtime
                        .publish_rank(snapshot(vec![observation("b", attempts, 0, 500)], 1_000));
                    ack.send(()).expect("acknowledge snapshot");
                }
            });
            writer.run_with(
                &runtime,
                || {
                    tick.set(tick.get() + 1);
                    if tick.get() == 21 {
                        fs::remove_dir(&path).expect("unblock rename");
                    }
                    if tick.get() == 22 {
                        let state = LearnedState::from_json(
                            &fs::read_to_string(&path)
                                .expect("the previous tick must have retried"),
                        )
                        .expect("valid state");
                        assert_eq!(state.entries[0].attempts, 21);
                        return true;
                    }
                    send.send(tick.get()).expect("submit observation");
                    done.recv_timeout(Duration::from_secs(5))
                        .expect("worker still processes observations");
                    assert_eq!(runtime.rank_snapshot().entries[0].attempts, tick.get());
                    false
                },
                |event| events.push((tick.get(), event)),
            )
        });
        assert_eq!(exit, WriterExit::Flushed);
        assert_eq!(
            events,
            [(1, WriterEvent::WriteFailed), (21, WriterEvent::Recovered)]
        );
        assert_eq!(runtime.rank_snapshot().entries.len(), 1);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn final_flush_failure_is_distinct_from_lost_ownership() {
        let dir = temp_dir("flush-error");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        fs::create_dir(writer.path()).expect("block atomic rename");
        assert_eq!(
            writer.run_with(
                &SelectionRuntime::new(),
                || true,
                |_| panic!("unexpected event")
            ),
            WriterExit::FlushFailed
        );
        fs::remove_dir_all(dir).expect("cleanup");
    }

    fn check_inaccessible_lock(stopping: bool) {
        let dir = temp_dir("inaccessible-lock");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        let path = writer.path();
        let lock = dir.join(LEARNED_LOCK_FILE);
        fs::remove_file(&lock).expect("remove original lock");
        let other = LearnedWriter::open(&dir, FINGERPRINT).expect("new owner");
        #[cfg(windows)]
        let exclusive = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&lock)
                .expect("hold foreign lock exclusively")
        };
        #[cfg(not(windows))]
        {
            fs::rename(&lock, dir.join("other-lock")).expect("move foreign lock");
            fs::create_dir(&lock).expect("deny writable open");
        }
        fs::write(&path, "other state").expect("foreign state");
        assert_eq!(writer.heartbeat(), Heartbeat::Retry);
        let mut steps = 0;
        let exit = writer.run_with(
            &SelectionRuntime::new(),
            || {
                steps += 1;
                stopping
            },
            |_| panic!("unexpected write event"),
        );
        assert_eq!(fs::read_to_string(path).expect("state"), "other state");
        assert_eq!(exit, WriterExit::OwnershipLost);
        assert_eq!(
            steps,
            if stopping {
                1
            } else {
                super::HEARTBEAT_RETRY_LIMIT
            }
        );
        #[cfg(windows)]
        drop(exclusive);
        #[cfg(not(windows))]
        {
            fs::remove_dir(&lock).expect("remove blocker");
            fs::rename(dir.join("other-lock"), &lock).expect("restore foreign lock");
        }
        assert_eq!(other.heartbeat(), Heartbeat::Owned);
        drop(other);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn inaccessible_foreign_lock_prevents_ticks() {
        check_inaccessible_lock(false);
    }

    #[test]
    fn inaccessible_foreign_lock_prevents_flush() {
        check_inaccessible_lock(true);
    }

    #[test]
    fn lost_ownership_prevents_the_final_flush() {
        let dir = temp_dir("lost-flush");
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        let path = writer.path();
        fs::remove_file(dir.join(LEARNED_LOCK_FILE)).expect("remove lock");
        let other = LearnedWriter::open(&dir, FINGERPRINT).expect("another owner");
        fs::write(&path, "other state").expect("write foreign state");
        assert_eq!(
            writer.run_with(
                &SelectionRuntime::new(),
                || true,
                |_| panic!("unexpected event")
            ),
            WriterExit::OwnershipLost
        );
        assert_eq!(fs::read_to_string(path).expect("state"), "other state");
        assert_eq!(other.heartbeat(), Heartbeat::Owned);
        drop(other);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn stopping_the_writer_flushes_the_last_snapshot() {
        let dir = temp_dir("stop-flush");
        let runtime = Arc::new(SelectionRuntime::new());
        runtime.publish_rank(snapshot(vec![observation("a", 3, 2, 500)], 1_000));
        let writer = LearnedWriter::open(&dir, FINGERPRINT).expect("open");
        let shutdown = ShutdownSignal::new();
        let handle = LearnedWriter::spawn(writer, Arc::clone(&runtime), shutdown.clone())
            .expect("spawn writer");
        shutdown.request();
        assert_eq!(handle.join().expect("writer joins"), WriterExit::Flushed);
        let state = LearnedState::from_json(
            &fs::read_to_string(dir.join(LEARNED_STATE_FILE)).expect("flushed file"),
        )
        .expect("valid json");
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].strategy, StrategyId::new("a"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn acquired_lock_is_never_observed_empty_and_cleans_temp_files() {
        let dir = temp_dir("atomic-lock-publish");
        let lock = super::LearnedLock::acquire(&dir).expect("acquire lock");
        let contents = fs::read_to_string(&lock.path).expect("read published lock");
        assert!(contents.contains("pid "));
        assert!(contents.contains("wall_ms "));
        assert!(contents.contains(&format!("nonce {}", lock.nonce)));
        assert!(!super::lock_is_stale(&lock.path));
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".learned.lock.")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary lock files must not remain: {leftovers:?}"
        );
        drop(lock);
        let _ = fs::remove_dir_all(dir);
    }
}
