//! Порт управления службой Windows и детерминированный controller.
//!
//! Модуль не вызывает Win32: каждая операция проходит через трейт [`Scm`].
//! Поэтому install/start/stop/status проверяются на fake backend без
//! администратора и без реальной службы. Windows-реализация порта живёт
//! отдельно в `service_manager_windows`.
//!
//! Controller владеет переходами состояния:
//!
//! - elevation проверяется до первого обращения к SCM;
//! - уже достигнутое целевое состояние — no-op, команда не отправляется повторно;
//! - `start` из `StopPending` сначала дожидается `Stopped`; если другой актор уже
//!   перевёл службу в `Running`, это считается успешным запуском; `stop`
//!   принимается из любого состояния, кроме `StopPending` (ожидание) и
//!   `Stopped` (no-op);
//! - терминальное состояние прерывает ожидание сразу: `Stopped` при ожидании
//!   `Running` — `InvalidState`, `NotInstalled` — `NotFound`;
//! - после ошибки `start`/`stop` выполняется ровно один повторный query: если
//!   целевое состояние уже достигнуто, ошибка считается проигранной гонкой, а
//!   подтверждённое состояние возвращается сразу, без дополнительного опроса;
//! - deadline ограничивает операцию целиком и возвращает `StartTimeout` /
//!   `StopTimeout` с фактическим состоянием.

use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Сколько вызывающий ждёт целевого SCM-состояния по умолчанию.
pub const SERVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

/// Интервал опроса SCM во время ожидания перехода.
pub const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Состояние службы в терминах control-plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Служба не зарегистрирована в SCM.
    NotInstalled,
    /// SCM выполняет запуск.
    StartPending,
    /// Служба работает.
    Running,
    /// SCM выполняет переход в paused.
    PausePending,
    /// Служба в maintenance mode.
    Paused,
    /// SCM выполняет возврат из paused.
    ContinuePending,
    /// SCM выполняет остановку.
    StopPending,
    /// Служба остановлена.
    Stopped,
}

/// Effective startup mode observed in the Windows SCM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartMode {
    /// Manual start.
    Demand,
    /// Opt-in delayed automatic start.
    DelayedAuto,
    /// Immediate automatic start.
    Auto,
    /// Start is prohibited.
    Disabled,
    /// Boot or system start, intended for drivers.
    Other,
    /// No SCM registration exists.
    NotInstalled,
    /// SCM configuration could not be read.
    Unknown,
}

impl ServiceStartMode {
    /// Name used in text and JSON reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Demand => "demand",
            Self::DelayedAuto => "delayed_auto",
            Self::Auto => "auto",
            Self::Disabled => "disabled",
            Self::Other => "other",
            Self::NotInstalled => "not_installed",
            Self::Unknown => "unknown",
        }
    }
}

/// Ошибка управления службой.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceControlError {
    /// Нужны права администратора.
    AdminRequired,
    /// Служба уже зарегистрирована.
    AlreadyInstalled,
    /// Служба не найдена в SCM.
    NotFound,
    /// Конфигурация отклонена до изменений системы.
    InvalidConfig(String),
    /// Служба оказалась в состоянии, из которого операция не может продолжаться.
    InvalidState {
        /// Состояние, которое требует операция: целевое состояние ожидания
        /// либо состояние, из которого возможен запуск.
        expected: ServiceState,
        /// Фактически наблюдённое состояние.
        actual: ServiceState,
    },
    /// Служба не дошла до [`ServiceState::Running`] за отведённое время.
    StartTimeout(ServiceState),
    /// Служба не дошла до [`ServiceState::Stopped`] за отведённое время.
    StopTimeout(ServiceState),
    /// The service object is marked for deletion and disappears once its last
    /// handle closes. It cannot be queried, stopped or deleted any more.
    MarkedForDeletion,
    /// The service object stayed registered after a successful delete.
    ///
    /// `DeleteService` only marks the object for deletion; it disappears once
    /// the last handle closes. Deleting files while it is still visible would
    /// leave a registered service without a binary and make the next install
    /// fail with `AlreadyInstalled`.
    DeleteTimeout,
    /// Ошибка файловой системы или ввода-вывода.
    Io(String),
    /// Ошибка SCM API.
    Scm(String),
    /// Install record отсутствует или не совпадает.
    InstallRecord(String),
    /// Uninstall запущен из каталога, который сам же должен удалить.
    UninstallFromInstallRoot(String),
}

impl fmt::Display for ServiceControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminRequired => f.write_str("administrator rights are required"),
            Self::AlreadyInstalled => f.write_str("the service is already installed"),
            Self::NotFound => f.write_str("the service is not installed"),
            Self::InvalidConfig(message) => write!(f, "configuration is invalid: {message}"),
            Self::InvalidState { expected, actual } => {
                write!(
                    f,
                    "service is {actual:?} but the operation requires {expected:?}"
                )
            }
            Self::StartTimeout(actual) => {
                write!(
                    f,
                    "service did not reach Running; current state is {actual:?}"
                )
            }
            Self::StopTimeout(actual) => {
                write!(
                    f,
                    "service did not reach Stopped; current state is {actual:?}"
                )
            }
            Self::MarkedForDeletion => f.write_str(
                "the service is marked for deletion and will disappear when its handles close",
            ),
            Self::DeleteTimeout => {
                f.write_str("the service stayed registered after delete; retry the uninstall")
            }
            Self::Io(message) => write!(f, "I/O error: {message}"),
            Self::Scm(message) => write!(f, "service control manager error: {message}"),
            Self::InstallRecord(message) => write!(f, "install record is invalid: {message}"),
            Self::UninstallFromInstallRoot(message) => {
                write!(
                    f,
                    "cannot uninstall from inside the install root: {message}"
                )
            }
        }
    }
}

impl std::error::Error for ServiceControlError {}

/// Узкий порт к Windows SCM.
///
/// Реализация обязана возвращать [`ServiceControlError::NotFound`] для
/// отсутствующей службы, чтобы controller отличал её от прочих сбоев.
/// Ошибки `start`/`stop` controller сверяет с состоянием одним повторным
/// `query`, поэтому гонки «уже запущена / уже остановлена» реализация может
/// отдавать как есть.
pub trait Scm: Send + Sync {
    /// Возвращает true, если процесс запущен с правами администратора.
    fn is_elevated(&self) -> Result<bool, ServiceControlError>;
    /// Возвращает текущее состояние службы.
    fn query(&self) -> Result<ServiceState, ServiceControlError>;
    /// Регистрирует службу для указанного executable.
    fn create(&self, executable_path: &Path) -> Result<(), ServiceControlError>;
    /// Просит SCM запустить службу.
    fn start(&self) -> Result<(), ServiceControlError>;
    /// Просит SCM остановить службу.
    fn stop(&self) -> Result<(), ServiceControlError>;
    /// Удаляет регистрацию службы.
    fn delete(&self) -> Result<(), ServiceControlError>;
}

/// Детерминированный controller поверх [`Scm`].
pub struct ServiceControl<'a> {
    scm: &'a dyn Scm,
}

impl<'a> ServiceControl<'a> {
    /// Создаёт controller для backend-а.
    #[must_use]
    pub const fn new(scm: &'a dyn Scm) -> Self {
        Self { scm }
    }

    /// Возвращает состояние службы.
    ///
    /// Отсутствие службы — наблюдаемое состояние [`ServiceState::NotInstalled`],
    /// а не ошибка. Прочие ошибки SCM пробрасываются без изменений.
    pub fn status(&self) -> Result<ServiceState, ServiceControlError> {
        self.query_state()
    }

    /// Запускает службу и ждёт [`ServiceState::Running`] в пределах `timeout`.
    ///
    /// Elevation проверяется до первого обращения к SCM. Уже работающая служба
    /// не запускается повторно; из `StartPending` controller только ждёт, а из
    /// `StopPending` сначала дожидается `Stopped` и лишь затем отправляет
    /// `start`; если за это время службу уже запустил другой актор, наблюдённый
    /// `Running` возвращается как успех. `timeout` ограничивает операцию целиком,
    /// включая эту предварительную фазу. Терминальные состояния прерывают
    /// ожидание сразу: `Stopped` даёт [`ServiceControlError::InvalidState`],
    /// `NotInstalled` — [`ServiceControlError::NotFound`]. Если `start` вернул
    /// ошибку, но один повторный query подтвердил `Running`, состояние
    /// возвращается сразу, без дополнительного опроса. Если `Running` не
    /// наступило, возвращается [`ServiceControlError::StartTimeout`] с
    /// фактическим состоянием.
    pub fn start(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        self.ensure_elevated()?;
        let started = Instant::now();
        match self.query_state()? {
            ServiceState::Running => Ok(ServiceState::Running),
            ServiceState::Stopped => self.start_and_wait(started, timeout),
            ServiceState::StartPending => self.wait_for_running(started, timeout),
            ServiceState::StopPending => {
                let ready = match self.wait_until(WaitGoal::StoppedOrRunning, started, timeout)? {
                    WaitOutcome::Reached(state) => state,
                    WaitOutcome::Deadline(actual) => {
                        return Err(ServiceControlError::StartTimeout(actual));
                    }
                };
                if ready == ServiceState::Running {
                    return Ok(ServiceState::Running);
                }
                self.start_and_wait(started, timeout)
            }
            ServiceState::NotInstalled => Err(ServiceControlError::NotFound),
            actual => Err(ServiceControlError::InvalidState {
                expected: ServiceState::Stopped,
                actual,
            }),
        }
    }

    /// Останавливает службу и ждёт [`ServiceState::Stopped`] в пределах `timeout`.
    ///
    /// Elevation проверяется до первого обращения к SCM. `Stopped` — no-op,
    /// `StopPending` — только ожидание; `stop` отправляется из `Running`,
    /// `Paused`, `StartPending`, `PausePending` и `ContinuePending`. Если служба
    /// исчезла во время ожидания, возвращается
    /// [`ServiceControlError::NotFound`]; если `stop` вернул ошибку, но один
    /// повторный query подтвердил `Stopped`, состояние возвращается сразу, без
    /// дополнительного опроса; если `Stopped` не наступило —
    /// [`ServiceControlError::StopTimeout`] с фактическим состоянием.
    pub fn stop(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        self.ensure_elevated()?;
        let started = Instant::now();
        match self.query_state()? {
            ServiceState::Stopped => Ok(ServiceState::Stopped),
            ServiceState::StopPending => self.wait_for_stopped(started, timeout),
            ServiceState::NotInstalled => Err(ServiceControlError::NotFound),
            ServiceState::Running
            | ServiceState::Paused
            | ServiceState::StartPending
            | ServiceState::PausePending
            | ServiceState::ContinuePending => self.stop_and_wait(started, timeout),
        }
    }
}

impl ServiceControl<'_> {
    /// Останавливает работающую службу для автоматического перезапуска.
    /// Успех требует принятия нашей команды SCM и подтверждения остановки.
    /// В отличие от обычного `stop`, чужая остановка не разрешает запуск.
    pub fn stop_running_for_restart(
        &self,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        self.ensure_elevated()?;
        let started = Instant::now();
        match self.query_state()? {
            ServiceState::Running => {
                self.scm.stop()?;
                self.wait_for_stopped(started, timeout)
            }
            ServiceState::NotInstalled => Err(ServiceControlError::NotFound),
            actual => Err(ServiceControlError::InvalidState {
                expected: ServiceState::Running,
                actual,
            }),
        }
    }

    fn ensure_elevated(&self) -> Result<(), ServiceControlError> {
        if self.scm.is_elevated()? {
            Ok(())
        } else {
            Err(ServiceControlError::AdminRequired)
        }
    }

    fn query_state(&self) -> Result<ServiceState, ServiceControlError> {
        match self.scm.query() {
            Ok(state) => Ok(state),
            Err(ServiceControlError::NotFound) => Ok(ServiceState::NotInstalled),
            Err(error) => Err(error),
        }
    }

    /// Отправляет `start`; подтверждённое состояние не требует ожидания.
    fn start_service(&self) -> Result<CommandOutcome, ServiceControlError> {
        match self.scm.start() {
            Ok(()) => Ok(CommandOutcome::Accepted),
            Err(error) => self
                .reconcile_command(ServiceState::Running, error)
                .map(CommandOutcome::Confirmed),
        }
    }

    /// Отправляет `stop`; подтверждённое состояние не требует ожидания.
    fn stop_service(&self) -> Result<CommandOutcome, ServiceControlError> {
        match self.scm.stop() {
            Ok(()) => Ok(CommandOutcome::Accepted),
            Err(error) => self
                .reconcile_command(ServiceState::Stopped, error)
                .map(CommandOutcome::Confirmed),
        }
    }

    fn start_and_wait(
        &self,
        started: Instant,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        match self.start_service()? {
            CommandOutcome::Confirmed(state) => Ok(state),
            CommandOutcome::Accepted => self.wait_for_running(started, timeout),
        }
    }

    fn stop_and_wait(
        &self,
        started: Instant,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        match self.stop_service()? {
            CommandOutcome::Confirmed(state) => Ok(state),
            CommandOutcome::Accepted => self.wait_for_stopped(started, timeout),
        }
    }

    /// Сверяет ошибку команды с фактическим состоянием.
    ///
    /// Выполняется ровно один повторный query. Подтверждённое целевое состояние
    /// возвращается вызывающему, чтобы он не опрашивал SCM ещё раз; `NotFound`
    /// важнее исходной ошибки. Любой другой ответ оставляет исходную ошибку без
    /// изменений, чтобы сбой SCM не превратился в успех.
    fn reconcile_command(
        &self,
        target: ServiceState,
        error: ServiceControlError,
    ) -> Result<ServiceState, ServiceControlError> {
        match self.scm.query() {
            Ok(state) if state == target => Ok(state),
            Ok(_) => Err(error),
            Err(ServiceControlError::NotFound) => Err(ServiceControlError::NotFound),
            Err(_) => Err(error),
        }
    }

    fn wait_for_running(
        &self,
        started: Instant,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        match self.wait_until(WaitGoal::Running, started, timeout)? {
            WaitOutcome::Reached(state) => Ok(state),
            WaitOutcome::Deadline(actual) => Err(ServiceControlError::StartTimeout(actual)),
        }
    }

    fn wait_for_stopped(
        &self,
        started: Instant,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        match self.wait_until(WaitGoal::Stopped, started, timeout)? {
            WaitOutcome::Reached(state) => Ok(state),
            WaitOutcome::Deadline(actual) => Err(ServiceControlError::StopTimeout(actual)),
        }
    }

    /// Опрашивает SCM до состояния, принимаемого целью `goal`.
    ///
    /// Терминальные состояния прерывают ожидание немедленно (см.
    /// [`WaitGoal::terminal_error`]); иначе по истечении бюджета возвращается
    /// [`WaitOutcome::Deadline`] с последним наблюдённым состоянием, а решение о
    /// timeout принимает вызывающий.
    fn wait_until(
        &self,
        goal: WaitGoal,
        started: Instant,
        timeout: Duration,
    ) -> Result<WaitOutcome, ServiceControlError> {
        loop {
            let actual = self.query_state()?;
            if goal.accepts(actual) {
                return Ok(WaitOutcome::Reached(actual));
            }
            if let Some(error) = goal.terminal_error(actual) {
                return Err(error);
            }
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                return Ok(WaitOutcome::Deadline(actual));
            }
            std::thread::sleep(SERVICE_POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
        }
    }
}

/// Результат команды SCM.
enum CommandOutcome {
    /// SCM принял команду; целевое состояние ещё нужно дождаться.
    Accepted,
    /// Команда вернула ошибку, но повторный query уже подтвердил целевое состояние.
    Confirmed(ServiceState),
}

/// Какое состояние ожидает controller.
#[derive(Clone, Copy)]
enum WaitGoal {
    /// `Running` после start.
    Running,
    /// `Stopped` после stop.
    Stopped,
    /// Завершение `StopPending` перед start: `Running` тоже успех, если службу
    /// уже запустил другой актор.
    StoppedOrRunning,
}

impl WaitGoal {
    fn accepts(self, state: ServiceState) -> bool {
        match self {
            Self::Running => state == ServiceState::Running,
            Self::Stopped => state == ServiceState::Stopped,
            Self::StoppedOrRunning => {
                matches!(state, ServiceState::Stopped | ServiceState::Running)
            }
        }
    }

    /// Возвращает ошибку, если ждать цель уже бессмысленно.
    ///
    /// `NotInstalled` — отсутствие службы в любой операции. `Stopped` при
    /// ожидании `Running` означает, что запуск не состоялся: опрос до deadline
    /// только задержал бы сообщение об ошибке.
    fn terminal_error(self, actual: ServiceState) -> Option<ServiceControlError> {
        if actual == ServiceState::NotInstalled {
            return Some(ServiceControlError::NotFound);
        }
        match (self, actual) {
            (Self::Running, ServiceState::Stopped) => Some(ServiceControlError::InvalidState {
                expected: ServiceState::Running,
                actual: ServiceState::Stopped,
            }),
            _ => None,
        }
    }
}

/// Итог ожидания состояния.
enum WaitOutcome {
    /// Наблюдено принимаемое состояние.
    Reached(ServiceState),
    /// Бюджет ожидания исчерпан; содержит последнее наблюдённое состояние.
    Deadline(ServiceState),
}
