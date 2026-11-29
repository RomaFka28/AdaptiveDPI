//! Pure service lifecycle state machine.

use std::fmt;

/// Состояние сервиса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    /// Сервис остановлен.
    Stopped,
    /// Сервис принимает трафик.
    Running,
    /// Maintenance direct mode.
    Paused,
    /// Выполняется остановка.
    Stopping,
}

/// Ошибка lifecycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// Ошибка конкретного SCM/OS adapter.
    Control(String),
    /// Операция требует запущенного сервиса.
    NotRunning,
    /// После shutdown повторный запуск запрещён.
    Terminal,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Control(message) => write!(f, "service control failed: {message}"),
            Self::NotRunning => f.write_str("service is not running"),
            Self::Terminal => f.write_str("service is in terminal shutdown state"),
        }
    }
}

impl std::error::Error for ServiceError {}

/// Порт к SCM или fake control.
pub trait ServiceControl {
    /// Запускает сервис по demand-start запросу.
    fn start(&mut self) -> Result<(), ServiceError>;
    /// Останавливает сервис.
    fn stop(&mut self) -> Result<(), ServiceError>;
    /// Выполняет terminal shutdown.
    fn shutdown(&mut self) -> Result<(), ServiceError>;
}

/// Lifecycle обёртка над SCM.
pub struct ServiceHost<Control: ServiceControl> {
    control: Control,
    state: ServiceState,
    terminal: bool,
}

impl<Control: ServiceControl> ServiceHost<Control> {
    /// Создаёт остановленный сервис.
    #[must_use]
    pub const fn new(control: Control) -> Self {
        Self {
            control,
            state: ServiceState::Stopped,
            terminal: false,
        }
    }

    /// Возвращает текущее состояние.
    #[must_use]
    pub const fn state(&self) -> ServiceState {
        self.state
    }

    /// Возвращает underlying control для тестов/диагностики.
    #[must_use]
    pub const fn control(&self) -> &Control {
        &self.control
    }

    /// Запускает сервис; повторный start является no-op.
    pub fn start(&mut self) -> Result<(), ServiceError> {
        if self.terminal {
            return Err(ServiceError::Terminal);
        }
        if self.state != ServiceState::Stopped {
            return Ok(());
        }
        self.control.start()?;
        self.state = ServiceState::Running;
        Ok(())
    }

    /// Останавливает сервис; повторный stop является no-op.
    pub fn stop(&mut self) -> Result<(), ServiceError> {
        if self.state == ServiceState::Stopped {
            return Ok(());
        }
        let previous = self.state;
        self.state = ServiceState::Stopping;
        if let Err(error) = self.control.stop() {
            self.state = previous;
            return Err(error);
        }
        self.state = ServiceState::Stopped;
        Ok(())
    }

    /// Выполняет terminal shutdown.
    pub fn shutdown(&mut self) -> Result<(), ServiceError> {
        if self.terminal {
            return Ok(());
        }
        let previous = self.state;
        self.state = ServiceState::Stopping;
        if let Err(error) = self.control.shutdown() {
            self.state = previous;
            return Err(error);
        }
        self.terminal = true;
        self.state = ServiceState::Stopped;
        Ok(())
    }

    /// Включает maintenance direct mode.
    pub fn pause(&mut self) -> Result<(), ServiceError> {
        if !matches!(self.state, ServiceState::Running | ServiceState::Paused) {
            return Err(ServiceError::NotRunning);
        }
        self.state = ServiceState::Paused;
        Ok(())
    }

    /// Выключает maintenance direct mode.
    pub fn resume(&mut self) -> Result<(), ServiceError> {
        if !matches!(self.state, ServiceState::Running | ServiceState::Paused) {
            return Err(ServiceError::NotRunning);
        }
        self.state = ServiceState::Running;
        Ok(())
    }
}

/// Fake SCM для детерминированных тестов.
#[derive(Debug, Default)]
pub struct FakeControl {
    calls: Vec<&'static str>,
    fail_next: Option<&'static str>,
}

impl FakeControl {
    /// Создаёт fake control.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Заставляет следующий вызов указанного метода завершиться ошибкой.
    pub fn fail_next(&mut self, method: &'static str) {
        self.fail_next = Some(method);
    }

    /// Возвращает последовательность вызванных методов.
    #[must_use]
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.clone()
    }

    fn invoke(&mut self, method: &'static str) -> Result<(), ServiceError> {
        self.calls.push(method);
        if self.fail_next == Some(method) {
            self.fail_next = None;
            return Err(ServiceError::Control(format!("fake {method} failure")));
        }
        Ok(())
    }
}

impl ServiceControl for FakeControl {
    fn start(&mut self) -> Result<(), ServiceError> {
        self.invoke("start")
    }

    fn stop(&mut self) -> Result<(), ServiceError> {
        self.invoke("stop")
    }

    fn shutdown(&mut self) -> Result<(), ServiceError> {
        self.invoke("shutdown")
    }
}

/// Adapter from the pure `ServiceHost` to the SCM lifecycle used by the
/// Windows service wrapper.
///
/// The wrapper owns status reporting and control handling; `ServiceHost`
/// remains the single source of truth for start/stop/shutdown/pause state, so
/// duplicate start requests stay a no-op on both layers.
#[cfg(windows)]
impl<Control: ServiceControl> adpi_win::service::Lifecycle for ServiceHost<Control> {
    fn start(&mut self) -> Result<(), String> {
        ServiceHost::start(self).map_err(|error| error.to_string())
    }

    fn stop(&mut self) -> Result<(), String> {
        ServiceHost::stop(self).map_err(|error| error.to_string())
    }

    fn shutdown(&mut self) -> Result<(), String> {
        ServiceHost::shutdown(self).map_err(|error| error.to_string())
    }

    fn pause(&mut self) -> Result<(), String> {
        ServiceHost::pause(self).map_err(|error| error.to_string())
    }

    fn resume(&mut self) -> Result<(), String> {
        ServiceHost::resume(self).map_err(|error| error.to_string())
    }
}
