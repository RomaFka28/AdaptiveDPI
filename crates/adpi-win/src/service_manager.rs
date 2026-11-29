//! Порт управления службой Windows и детерминированный controller.
//!
//! Модуль не вызывает Win32: каждая операция проходит через трейт [`Scm`].
//! Поэтому install/start/stop/status проверяются на fake backend без
//! администратора и без реальной службы. Windows-реализация порта живёт
//! отдельно в `service_manager_windows`.
//!
//! Controller владеет переходами состояния: проверяет elevation до первого
//! обращения к SCM, не повторяет уже выполненный start/stop и по истечении
//! deadline возвращает фактическое состояние вместо ложного успеха.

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
    /// Служба находится в состоянии, из которого переход невозможен.
    InvalidState {
        /// Состояние, которого требует операция.
        expected: ServiceState,
        /// Фактическое состояние службы.
        actual: ServiceState,
    },
    /// Служба не дошла до [`ServiceState::Running`] за отведённое время.
    StartTimeout(ServiceState),
    /// Служба не дошла до [`ServiceState::Stopped`] за отведённое время.
    StopTimeout(ServiceState),
    /// Ошибка файловой системы или ввода-вывода.
    Io(String),
    /// Ошибка SCM API.
    Scm(String),
    /// Install record отсутствует или не совпадает.
    InstallRecord(String),
}

impl fmt::Display for ServiceControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminRequired => f.write_str("administrator rights are required"),
            Self::AlreadyInstalled => f.write_str("the service is already installed"),
            Self::NotFound => f.write_str("the service is not installed"),
            Self::InvalidConfig(message) => write!(f, "configuration is invalid: {message}"),
            Self::InvalidState { expected, actual } => {
                write!(f, "service state is {actual:?}, expected {expected:?}")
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
            Self::Io(message) => write!(f, "I/O error: {message}"),
            Self::Scm(message) => write!(f, "service control manager error: {message}"),
            Self::InstallRecord(message) => write!(f, "install record is invalid: {message}"),
        }
    }
}

impl std::error::Error for ServiceControlError {}

/// Узкий порт к Windows SCM.
///
/// Реализация обязана возвращать [`ServiceControlError::NotFound`] для
/// отсутствующей службы, чтобы controller отличал её от прочих сбоев.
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

    /// Запускает службу и ждёт [`ServiceState::Running`] не дольше `timeout`.
    ///
    /// Elevation проверяется до первого обращения к SCM. Уже работающая
    /// служба не запускается повторно. Если целевое состояние не наступило,
    /// возвращается [`ServiceControlError::StartTimeout`] с фактическим
    /// состоянием.
    pub fn start(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        self.ensure_elevated()?;
        match self.query_state()? {
            ServiceState::Running => Ok(ServiceState::Running),
            ServiceState::Stopped => {
                self.scm.start()?;
                self.wait_for_running(timeout)
            }
            ServiceState::StartPending => self.wait_for_running(timeout),
            ServiceState::NotInstalled => Err(ServiceControlError::NotFound),
            actual => Err(ServiceControlError::InvalidState {
                expected: ServiceState::Stopped,
                actual,
            }),
        }
    }

    /// Останавливает службу и ждёт [`ServiceState::Stopped`] не дольше `timeout`.
    ///
    /// Elevation проверяется до первого обращения к SCM. Уже остановленная
    /// служба не останавливается повторно. Если целевое состояние не наступило,
    /// возвращается [`ServiceControlError::StopTimeout`] с фактическим
    /// состоянием.
    pub fn stop(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        self.ensure_elevated()?;
        match self.query_state()? {
            ServiceState::Stopped => Ok(ServiceState::Stopped),
            ServiceState::Running | ServiceState::Paused => {
                self.scm.stop()?;
                self.wait_for_stopped(timeout)
            }
            ServiceState::StopPending => self.wait_for_stopped(timeout),
            ServiceState::NotInstalled => Err(ServiceControlError::NotFound),
            actual => Err(ServiceControlError::InvalidState {
                expected: ServiceState::Running,
                actual,
            }),
        }
    }
}

impl ServiceControl<'_> {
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

    fn wait_for_running(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        let actual = self.wait_until(ServiceState::Running, timeout)?;
        if actual == ServiceState::Running {
            Ok(actual)
        } else {
            Err(ServiceControlError::StartTimeout(actual))
        }
    }

    fn wait_for_stopped(&self, timeout: Duration) -> Result<ServiceState, ServiceControlError> {
        let actual = self.wait_until(ServiceState::Stopped, timeout)?;
        if actual == ServiceState::Stopped {
            Ok(actual)
        } else {
            Err(ServiceControlError::StopTimeout(actual))
        }
    }

    /// Опрашивает SCM до появления `target` или истечения `timeout`.
    ///
    /// Возвращает последнее наблюдённое состояние: `target` при успехе или
    /// фактическое состояние на момент deadline. Решение о timeout принимает
    /// вызывающий, чтобы `start` и `stop` возвращали разные ошибки.
    fn wait_until(
        &self,
        target: ServiceState,
        timeout: Duration,
    ) -> Result<ServiceState, ServiceControlError> {
        let started = Instant::now();
        loop {
            let actual = self.query_state()?;
            if actual == target {
                return Ok(actual);
            }
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                return Ok(actual);
            }
            std::thread::sleep(SERVICE_POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
        }
    }
}
