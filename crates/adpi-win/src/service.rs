//! Windows service wrapper поверх pure `ServiceHost`.
//!
//! Слой отображает SCM control events в `ControlEvent`, сообщает статусы
//! через `StatusReporter` и оставляет решения о состоянии за `Lifecycle`.
//! Регистрация службы выполняется установщиком в demand start; этот модуль
//! никогда не создаёт, не запускает и не удаляет службы.

#[allow(unsafe_code)]
mod network;

use network::Subscription;
pub use network::{NetworkEvent, NetworkEvents};
pub(crate) use network::{ObservationAction, ObservationInterrupt};

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceStartType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;
use windows_service::Error as ScmError;

/// Имя службы, которое использует установщик и CLI.
pub const SERVICE_NAME: &str = "AdaptiveDPI";

/// Win32 error, который возвращает `StartServiceCtrlDispatcherW`, когда
/// бинарник запущен не из SCM.
pub const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;

const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Slice in which a control wait re-checks the stopping flag.
const CONTROL_POLL: Duration = Duration::from_millis(100);
/// Maximum interval between completed service transition steps.
pub const TRANSITION_TIMEOUT: Duration = Duration::from_millis(DEFAULT_WAIT_HINT_MS as u64);
const DEFAULT_WAIT_HINT_MS: u32 = 5_000;

/// Сколько IPC-команда ждёт ответа сервисного control-loop.
///
/// Pause, resume и shutdown идут через SCM loop, поэтому худший
/// ответ сервиса — это этот таймаут плюс запись ответа
/// (`ipc_server::SERVER_WRITE_TIMEOUT`). CLI-бюджет обязан быть строго больше их суммы
/// (`ipc_server::MAX_SERVER_RESPONSE_TIME`).
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

/// Control event, который принимает обёртка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlEvent {
    /// SCM просит остановить службу.
    Stop,
    /// Windows завершает работу.
    Shutdown,
    /// SCM просит maintenance mode.
    Pause,
    /// SCM просит выйти из maintenance mode.
    Continue,
    /// SCM запрашивает текущий статус.
    Interrogate,
    /// Событие не поддерживается обёрткой.
    Unsupported,
}

impl ControlEvent {
    /// Отображает `ServiceControl` в событие обёртки.
    #[must_use]
    pub fn from_scm(control: &ServiceControl) -> Self {
        match control {
            ServiceControl::Stop => Self::Stop,
            ServiceControl::Shutdown => Self::Shutdown,
            ServiceControl::Pause => Self::Pause,
            ServiceControl::Continue => Self::Continue,
            ServiceControl::Interrogate => Self::Interrogate,
            _ => Self::Unsupported,
        }
    }

    /// Возвращает true для `Stop` и `Shutdown`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stop | Self::Shutdown)
    }
}

/// Состояние службы в терминах обёртки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeState {
    /// Идёт запуск.
    StartPending,
    /// Служба работает.
    Running,
    /// Идёт переход в paused.
    PausePending,
    /// Maintenance direct mode.
    Paused,
    /// Идёт возврат из paused.
    ContinuePending,
    /// Идёт остановка.
    StopPending,
    /// Служба остановлена.
    Stopped,
}

/// Набор принимаемых control events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlsAccepted {
    /// Принимается `Stop`.
    pub stop: bool,
    /// Принимается `Shutdown`.
    pub shutdown: bool,
    /// Принимаются `Pause` и `Continue`.
    pub pause_continue: bool,
}

impl ControlsAccepted {
    /// Набор для работающей службы: stop, shutdown и pause/continue.
    pub const SERVICE_WRAPPER: Self = Self {
        stop: true,
        shutdown: true,
        pause_continue: true,
    };

    fn to_scm(self) -> ServiceControlAccept {
        let mut accepted = ServiceControlAccept::empty();
        if self.stop {
            accepted |= ServiceControlAccept::STOP | ServiceControlAccept::POWER_EVENT;
        }
        if self.shutdown {
            accepted |= ServiceControlAccept::SHUTDOWN;
        }
        if self.pause_continue {
            accepted |= ServiceControlAccept::PAUSE_CONTINUE;
        }
        accepted
    }
}

/// Статус, который обёртка отправляет в SCM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeStatus {
    /// Текущее состояние.
    pub state: RuntimeState,
    /// Принимаемые control events.
    pub controls_accepted: ControlsAccepted,
    /// Checkpoint для pending-состояний.
    pub checkpoint: u32,
    /// Подсказка SCM, сколько ждать pending-переход.
    pub wait_hint_ms: u32,
    /// Win32 exit code для остановки.
    pub exit_code: u32,
}

impl RuntimeStatus {
    /// Статус pending-перехода.
    #[must_use]
    pub const fn pending(state: RuntimeState) -> Self {
        Self {
            state,
            controls_accepted: ControlsAccepted {
                stop: false,
                shutdown: false,
                pause_continue: false,
            },
            checkpoint: 1,
            wait_hint_ms: DEFAULT_WAIT_HINT_MS,
            exit_code: 0,
        }
    }

    /// Статус работающей службы.
    #[must_use]
    pub const fn running() -> Self {
        Self {
            state: RuntimeState::Running,
            controls_accepted: ControlsAccepted::SERVICE_WRAPPER,
            checkpoint: 0,
            wait_hint_ms: 0,
            exit_code: 0,
        }
    }

    /// Статус службы в maintenance mode.
    #[must_use]
    pub const fn paused() -> Self {
        Self {
            state: RuntimeState::Paused,
            controls_accepted: ControlsAccepted::SERVICE_WRAPPER,
            checkpoint: 0,
            wait_hint_ms: 0,
            exit_code: 0,
        }
    }

    /// Статус остановленной службы.
    #[must_use]
    pub const fn stopped(exit_code: u32) -> Self {
        Self {
            state: RuntimeState::Stopped,
            controls_accepted: ControlsAccepted {
                stop: false,
                shutdown: false,
                pause_continue: false,
            },
            checkpoint: 0,
            wait_hint_ms: 0,
            exit_code,
        }
    }
}

/// Порт к SCM status API.
pub trait StatusReporter {
    /// Публикует статус.
    fn report(&mut self, status: RuntimeStatus) -> Result<(), String>;
}

/// Порт к сервисной логике. `ServiceHost` реализует его на Windows.
pub trait Lifecycle {
    /// Report completed startup steps while the service is pending.
    fn start_with_progress(&mut self, _completed: &mut dyn FnMut()) -> Result<(), String> {
        self.start()
    }

    /// Report completed teardown steps for both Stop and Shutdown.
    fn stop_with_progress(
        &mut self,
        shutdown: bool,
        _completed: &mut dyn FnMut(),
    ) -> Result<(), String> {
        if shutdown {
            self.shutdown()
        } else {
            self.stop()
        }
    }

    /// Запускает сервис; повторный запуск должен быть no-op.
    fn start(&mut self) -> Result<(), String>;
    /// Останавливает сервис.
    fn stop(&mut self) -> Result<(), String>;
    /// Выполняет терминальную остановку.
    fn shutdown(&mut self) -> Result<(), String>;
    /// Включает maintenance direct mode.
    fn pause(&mut self) -> Result<(), String>;
    /// Выключает maintenance direct mode.
    fn resume(&mut self) -> Result<(), String>;
    /// Вызывается после успешной публикации Running в SCM.
    ///
    /// Lifecycle использует hook, чтобы отличить подтверждённый Running от
    /// простого возврата `start`: ошибка публикации статуса остаётся
    /// startup-сбоем, а не runtime-сбоем.
    fn running(&mut self) {}
    /// Проверяет рабочий канал в сервисном цикле после стабилизации сети.
    fn check_network(&mut self, _reason: NetworkEvent) {}
    /// Проверяет завершение рабочего потока и учитывает Stop во время закрытия.
    fn check_worker(&mut self, _stopping: &dyn Fn() -> bool) {}
    /// Возвращает true, если IPC запросил остановку.
    fn shutdown_requested(&self) -> bool {
        false
    }

    /// Возвращает ненулевой SCM exit code, если stop/shutdown завершился
    /// терминальным data-path сбоем, а не recoverable ошибкой.
    ///
    /// `LifecycleDriver` публикует `Stopped(code)` вместо возврата к
    /// предыдущему Running/Paused, но всё равно возвращает ошибку, чтобы
    /// сервисный процесс завершился с ненулевым кодом.
    fn terminal_stop_code(&self) -> Option<u32> {
        None
    }
}

/// Ошибка запуска или обслуживания службы.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceRunError {
    /// Бинарник запущен не через SCM.
    NotStartedByScm,
    /// Ошибка SCM API.
    Control(String),
    /// Ошибка публикации статуса.
    Status(String),
    /// Ошибка сервисной логики.
    Lifecycle(String),
}

impl fmt::Display for ServiceRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStartedByScm => {
                f.write_str("process was not started by the Windows service control manager")
            }
            Self::Control(message) => write!(f, "service control failed: {message}"),
            Self::Status(message) => write!(f, "service status update failed: {message}"),
            Self::Lifecycle(message) => write!(f, "service lifecycle failed: {message}"),
        }
    }
}

impl std::error::Error for ServiceRunError {}

/// Детерминированный драйвер lifecycle поверх fake или SCM reporter.
struct TransitionProgress<'a> {
    reporter: &'a mut dyn StatusReporter,
    status: RuntimeStatus,
    deadline: Instant,
    error: Option<ServiceRunError>,
}

impl<'a> TransitionProgress<'a> {
    fn new(reporter: &'a mut dyn StatusReporter, state: RuntimeState, now: Instant) -> Self {
        Self {
            reporter,
            status: RuntimeStatus::pending(state),
            deadline: now + TRANSITION_TIMEOUT,
            error: None,
        }
    }

    fn check(&mut self, now: Instant) {
        if self.error.is_none() && now >= self.deadline {
            self.error = Some(ServiceRunError::Lifecycle(format!(
                "{:?} timed out",
                self.status.state
            )));
        }
    }

    fn advance(&mut self, now: Instant) {
        self.check(now);
        if self.error.is_some() {
            return;
        }
        self.status.checkpoint += 1;
        self.deadline = now + Duration::from_millis(self.status.wait_hint_ms.into());
        self.error = self
            .reporter
            .report(self.status)
            .err()
            .map(ServiceRunError::Status);
    }
}

/// Coordinates lifecycle transitions and publishes status to SCM.
pub struct LifecycleDriver<R: StatusReporter, L: Lifecycle> {
    reporter: R,
    lifecycle: L,
    state: RuntimeState,
    terminal_request: Option<Arc<Mutex<Option<ControlEvent>>>>,
    stopping: Option<Arc<AtomicBool>>,
}

impl<R: StatusReporter, L: Lifecycle> LifecycleDriver<R, L> {
    /// Создаёт остановленный драйвер.
    #[must_use]
    pub const fn new(reporter: R, lifecycle: L) -> Self {
        Self {
            reporter,
            lifecycle,
            state: RuntimeState::Stopped,
            terminal_request: None,
            stopping: None,
        }
    }

    /// Возвращает текущее состояние.
    #[must_use]
    pub const fn state(&self) -> RuntimeState {
        self.state
    }

    /// Возвращает reporter для проверки в тестах.
    #[must_use]
    pub const fn reporter(&self) -> &R {
        &self.reporter
    }

    /// Возвращает lifecycle для проверки в тестах.
    #[must_use]
    pub const fn lifecycle(&self) -> &L {
        &self.lifecycle
    }

    /// Возвращает true, если IPC запросил остановку.
    #[must_use]
    pub fn shutdown_requested(&self) -> bool {
        self.lifecycle.shutdown_requested()
    }

    /// Остановка, принятая до или во время проверки, имеет приоритет.
    pub fn poll_worker(&mut self) {
        let stopping = || {
            self.terminal_request.as_ref().is_some_and(|request| {
                request
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some()
            })
        };
        if matches!(self.state, RuntimeState::Running | RuntimeState::Paused) && !stopping() {
            self.lifecycle.check_worker(&stopping);
        }
    }

    /// Выполняет отложенную проверку в том же потоке, что и переходы SCM.
    pub fn poll_network(&mut self, events: &NetworkEvents, now: Instant) {
        if self.state != RuntimeState::Running {
            return;
        }
        let terminal = self
            .terminal_request
            .as_ref()
            .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner));
        if terminal.as_deref().copied().flatten().is_some() {
            return;
        }
        let reason = events.take_due(now);
        drop(terminal);
        if let Some(reason) = reason {
            self.lifecycle.check_network(reason);
        }
    }

    /// Выполняет startup. Повторный вызов для Running/Paused является no-op.
    pub fn begin(&mut self) -> Result<(), ServiceRunError> {
        if matches!(self.state, RuntimeState::Running | RuntimeState::Paused) {
            return Ok(());
        }
        self.report(RuntimeStatus::pending(RuntimeState::StartPending))?;
        let mut progress = TransitionProgress::new(
            &mut self.reporter,
            RuntimeState::StartPending,
            Instant::now(),
        );
        if let Err(message) = self
            .lifecycle
            .start_with_progress(&mut || progress.advance(Instant::now()))
        {
            self.signal_stopping();
            self.state = RuntimeState::Stopped;
            let _ = self.report(RuntimeStatus::stopped(1));
            return Err(ServiceRunError::Lifecycle(message));
        }
        progress.check(Instant::now());
        let request = self.terminal_request.clone();
        let terminal = request
            .as_ref()
            .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner));
        if let (Some(event), None) = (terminal.as_deref().copied().flatten(), &progress.error) {
            drop(terminal);
            self.state = RuntimeState::StartPending;
            return self.stop_lifecycle(event == ControlEvent::Shutdown);
        }
        if let Err(error) = progress
            .error
            .map_or_else(|| self.report(RuntimeStatus::running()), Err)
        {
            // Lifecycle::start already started the data path and IPC. Clean up
            // before returning the original status error; the Stopped report is
            // best-effort and must not replace the cause.
            drop(terminal);
            self.state = RuntimeState::Stopped;
            self.signal_stopping();
            let _ = self.lifecycle.stop();
            let _ = self.report(RuntimeStatus::stopped(1));
            return Err(error);
        }
        self.state = RuntimeState::Running;
        self.lifecycle.running();
        Ok(())
    }

    /// Обрабатывает control event.
    pub fn handle(&mut self, event: ControlEvent) -> Result<(), ServiceRunError> {
        match event {
            ControlEvent::Interrogate => self.report_current(),
            ControlEvent::Unsupported => Ok(()),
            ControlEvent::Stop => self.stop_lifecycle(false),
            ControlEvent::Shutdown => self.stop_lifecycle(true),
            ControlEvent::Pause => self.pause_lifecycle(),
            ControlEvent::Continue => self.resume_lifecycle(),
        }
    }

    /// Завершает обслуживание и публикует Stopped.
    pub fn finish(&mut self) -> Result<(), ServiceRunError> {
        if self.state == RuntimeState::Stopped {
            return Ok(());
        }
        self.stop_lifecycle(false)
    }

    fn report(&mut self, status: RuntimeStatus) -> Result<(), ServiceRunError> {
        self.reporter
            .report(status)
            .map_err(ServiceRunError::Status)
    }

    fn report_running(&mut self) -> Result<(), ServiceRunError> {
        let request = self.terminal_request.clone();
        let terminal = request
            .as_ref()
            .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner));
        if terminal.as_deref().copied().flatten().is_some() {
            return Ok(());
        }
        self.state = RuntimeState::Running;
        self.report(RuntimeStatus::running())
    }

    fn report_current(&mut self) -> Result<(), ServiceRunError> {
        let status = match self.state {
            RuntimeState::Running => return self.report_running(),
            RuntimeState::Paused => RuntimeStatus::paused(),
            RuntimeState::Stopped => RuntimeStatus::stopped(0),
            pending => RuntimeStatus::pending(pending),
        };
        self.report(status)
    }

    fn signal_stopping(&self) {
        if let Some(stopping) = &self.stopping {
            stopping.store(true, Ordering::Release);
        }
    }

    fn stop_lifecycle(&mut self, shutdown: bool) -> Result<(), ServiceRunError> {
        if self.state == RuntimeState::Stopped {
            return Ok(());
        }
        self.signal_stopping();
        let previous = self.state;
        let report_error = self
            .report(RuntimeStatus::pending(RuntimeState::StopPending))
            .err();
        let mut progress = TransitionProgress::new(
            &mut self.reporter,
            RuntimeState::StopPending,
            Instant::now(),
        );
        progress.error = report_error;
        let result = self
            .lifecycle
            .stop_with_progress(shutdown, &mut || progress.advance(Instant::now()));
        progress.check(Instant::now());
        if let Some(error) = progress.error {
            self.state = RuntimeState::Stopped;
            self.report(RuntimeStatus::stopped(1))?;
            return Err(error);
        }
        if let Err(message) = result {
            let code = self
                .lifecycle
                .terminal_stop_code()
                .or_else(|| (previous == RuntimeState::StartPending).then_some(1));
            if let Some(code) = code {
                self.state = RuntimeState::Stopped;
                self.report(RuntimeStatus::stopped(code))?;
                return Err(ServiceRunError::Lifecycle(message));
            }
            self.state = previous;
            let _ = self.report_current();
            return Err(ServiceRunError::Lifecycle(message));
        }
        self.state = RuntimeState::Stopped;
        self.report(RuntimeStatus::stopped(0))
    }

    fn pause_lifecycle(&mut self) -> Result<(), ServiceRunError> {
        if self.state != RuntimeState::Running {
            return Ok(());
        }
        self.report(RuntimeStatus::pending(RuntimeState::PausePending))?;
        if let Err(message) = self.lifecycle.pause() {
            let _ = self.report_current();
            return Err(ServiceRunError::Lifecycle(message));
        }
        self.state = RuntimeState::Paused;
        self.report(RuntimeStatus::paused())
    }

    fn resume_lifecycle(&mut self) -> Result<(), ServiceRunError> {
        if self.state != RuntimeState::Paused {
            return Ok(());
        }
        self.report(RuntimeStatus::pending(RuntimeState::ContinuePending))?;
        if let Err(message) = self.lifecycle.resume() {
            let _ = self.report_current();
            return Err(ServiceRunError::Lifecycle(message));
        }
        self.report_running()
    }
}

/// Reporter поверх `SetServiceStatus`.
pub struct ScmReporter {
    handle: ServiceStatusHandle,
}

impl ScmReporter {
    /// Создаёт reporter из handle, полученного при регистрации handler.
    #[must_use]
    pub const fn new(handle: ServiceStatusHandle) -> Self {
        Self { handle }
    }
}

impl StatusReporter for ScmReporter {
    fn report(&mut self, status: RuntimeStatus) -> Result<(), String> {
        self.handle
            .set_service_status(to_scm_status(status))
            .map_err(|error| error.to_string())
    }
}

fn to_scm_status(status: RuntimeStatus) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: match status.state {
            RuntimeState::StartPending => ServiceState::StartPending,
            RuntimeState::Running => ServiceState::Running,
            RuntimeState::PausePending => ServiceState::PausePending,
            RuntimeState::Paused => ServiceState::Paused,
            RuntimeState::ContinuePending => ServiceState::ContinuePending,
            RuntimeState::StopPending => ServiceState::StopPending,
            RuntimeState::Stopped => ServiceState::Stopped,
        },
        controls_accepted: status.controls_accepted.to_scm(),
        exit_code: ServiceExitCode::Win32(status.exit_code),
        checkpoint: status.checkpoint,
        wait_hint: Duration::from_millis(u64::from(status.wait_hint_ms)),
        process_id: None,
    }
}

/// Регистрация службы: demand start, без автозапуска и без драйвера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRegistration {
    /// Имя службы.
    pub name: &'static str,
    /// Тип запуска.
    pub start_type: StartType,
    /// Автозапуск при загрузке Windows.
    pub auto_start: bool,
    /// Устанавливает ли AdaptiveDPI драйвер.
    pub installs_driver: bool,
}

/// Тип запуска службы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartType {
    /// `SERVICE_DEMAND_START`.
    Demand,
}

impl StartType {
    /// Возвращает Win32-значение типа запуска.
    #[must_use]
    pub fn raw(self) -> u32 {
        self.to_scm().to_raw()
    }

    /// Возвращает тип запуска для `windows-service`.
    #[must_use]
    pub fn to_scm(self) -> ServiceStartType {
        match self {
            Self::Demand => ServiceStartType::OnDemand,
        }
    }
}

/// Возвращает неизменяемую регистрацию AdaptiveDPI.
#[must_use]
pub const fn registration() -> ServiceRegistration {
    ServiceRegistration {
        name: SERVICE_NAME,
        start_type: StartType::Demand,
        auto_start: false,
        installs_driver: false,
    }
}

/// Запрос состояния из IPC-потока в сервисный цикл.
#[derive(Debug)]
pub struct ControlRequest {
    event: ControlEvent,
    reply: mpsc::Sender<Result<(), ServiceRunError>>,
}

#[derive(Debug)]
enum ServiceMessage {
    Scm(ControlEvent),
    Ipc(ControlRequest),
}

/// Handle для pause/resume через сервисный цикл и `SetServiceStatus`.
///
/// IPC-поток не меняет состояние службы напрямую: запрос ставится в очередь
/// сервисного цикла, который применяет `LifecycleDriver` и только затем
/// отвечает вызывающему.
#[derive(Clone, Debug)]
pub struct ControlHandle {
    network: Arc<NetworkEvents>,
    sender: mpsc::Sender<ServiceMessage>,
    terminal_request: Arc<Mutex<Option<ControlEvent>>>,
    /// Set by the service loop for a terminal SCM or IPC event.
    ///
    /// The loop then handles the stop, which joins the IPC threads; a thread
    /// waiting for a control reply that the loop cannot produce would hold
    /// that join for the whole CONTROL_TIMEOUT. Watching this flag ends the
    /// wait as soon as stopping begins.
    stopping: Arc<AtomicBool>,
}

impl ControlHandle {
    /// Подключает отмену незавершённых наблюдений к сигналам рабочего канала.
    pub fn watch_network(&self, path: &crate::production::DataPathControl) {
        self.network.watch(path.observation_interrupt());
    }

    /// Применяет событие через сервисный цикл и ждёт подтверждения.
    pub fn apply(&self, event: ControlEvent) -> Result<(), ServiceRunError> {
        let (reply, receiver) = mpsc::channel();
        let mut terminal = event.is_terminal().then(|| {
            self.terminal_request
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        });
        self.sender
            .send(ServiceMessage::Ipc(ControlRequest { event, reply }))
            .map_err(|_| {
                ServiceRunError::Control("service control loop is not running".to_owned())
            })?;
        if let Some(request) = terminal.as_mut() {
            request.get_or_insert(event);
        }
        drop(terminal);
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ServiceRunError::Control(
                    "service control loop did not answer in time".to_owned(),
                ));
            }
            match receiver.recv_timeout(remaining.min(CONTROL_POLL)) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) => {
                    if self.stopping.load(Ordering::Acquire) {
                        return Err(ServiceRunError::Control("service is stopping".to_owned()));
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(ServiceRunError::Control(
                        "service control loop is not running".to_owned(),
                    ))
                }
            }
        }
    }

    /// Включает maintenance mode через SCM loop.
    pub fn pause(&self) -> Result<(), ServiceRunError> {
        self.apply(ControlEvent::Pause)
    }

    /// Выключает maintenance mode через SCM loop.
    pub fn resume(&self) -> Result<(), ServiceRunError> {
        self.apply(ControlEvent::Continue)
    }
}

fn handle_message<R: StatusReporter, L: Lifecycle>(
    driver: &mut LifecycleDriver<R, L>,
    message: ServiceMessage,
) -> Result<bool, ServiceRunError> {
    match message {
        ServiceMessage::Scm(event) => {
            let terminal = event.is_terminal();
            driver.handle(event)?;
            Ok(terminal)
        }
        ServiceMessage::Ipc(request) => {
            let terminal = request.event.is_terminal();
            let result = driver.handle(request.event);
            let succeeded = result.is_ok();
            let reply = match &result {
                Ok(()) => Ok(()),
                Err(error) => Err(error.clone()),
            };
            let _ = request.reply.send(reply);
            // An IPC caller must not be able to tear down the service loop by
            // racing a failing pause/resume request; the error goes back to the
            // caller and the SCM loop keeps running.
            Ok(terminal && succeeded)
        }
    }
}

type ServiceBody = Box<dyn FnOnce() + Send + 'static>;

static SERVICE_BODY: OnceLock<Mutex<Option<ServiceBody>>> = OnceLock::new();

fn service_body_slot() -> &'static Mutex<Option<ServiceBody>> {
    SERVICE_BODY.get_or_init(|| Mutex::new(None))
}

fn take_service_body() -> Option<ServiceBody> {
    service_body_slot()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// Запускает dispatcher SCM и вызывает `service_body` на сервисном потоке.
///
/// В обычном процессе `StartServiceCtrlDispatcherW` завершается ошибкой 1063;
/// это ожидаемое поведение и возвращается как `NotStartedByScm`.
pub fn start_dispatcher<F>(service_name: &str, service_body: F) -> Result<(), ServiceRunError>
where
    F: FnOnce() + Send + 'static,
{
    *service_body_slot()
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(service_body));

    match service_dispatcher::start(service_name, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(ScmError::Winapi(error))
            if error.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            let _ = take_service_body();
            Err(ServiceRunError::NotStartedByScm)
        }
        Err(error) => {
            let _ = take_service_body();
            Err(ServiceRunError::Control(error.to_string()))
        }
    }
}

extern "system" fn ffi_service_main(_argc: u32, _argv: *mut *mut u16) {
    if let Some(body) = take_service_body() {
        body();
    }
}

/// Регистрирует control handler и обслуживает службу до Stop/Shutdown.
///
/// Параметр `lifecycle` получает start/stop/shutdown/pause/resume; статусы
/// уходят в SCM через `ScmReporter`. Функция блокируется до остановки и должна
/// вызываться только из сервисного потока.
pub fn serve<L: Lifecycle>(service_name: &str, lifecycle: L) -> Result<(), ServiceRunError> {
    serve_with_control(service_name, lifecycle, |_| {})
}

/// Как `serve`, но передаёт `ControlHandle` до старта службы.
///
/// IPC-слой использует handle для pause/resume, чтобы состояние SCM и
/// `ServiceHost` менялось одним и тем же `LifecycleDriver`, а не в обход
/// `SetServiceStatus`.
pub fn serve_with_control<L, F>(
    service_name: &str,
    lifecycle: L,
    on_control: F,
) -> Result<(), ServiceRunError>
where
    L: Lifecycle,
    F: FnOnce(ControlHandle),
{
    let (sender, receiver) = mpsc::channel();
    let stopping = Arc::new(AtomicBool::new(false));
    let terminal_request = Arc::new(Mutex::new(None));
    let network = Arc::new(NetworkEvents::default());
    let _subscription =
        Subscription::register(Arc::clone(&network)).map_err(ServiceRunError::Control)?;
    let handler = {
        let network = Arc::clone(&network);
        let sender = sender.clone();
        let request = Arc::clone(&terminal_request);
        move |control: ServiceControl| -> ServiceControlHandlerResult {
            if let ServiceControl::PowerEvent(power) = control {
                if matches!(
                    power,
                    PowerEventParam::ResumeAutomatic
                        | PowerEventParam::ResumeSuspend
                        | PowerEventParam::ResumeCritical
                ) {
                    network.signal(NetworkEvent::ResumeFromSleep, Instant::now());
                }
                return ServiceControlHandlerResult::NoError;
            }
            let event = ControlEvent::from_scm(&control);
            let result = if event == ControlEvent::Unsupported {
                ServiceControlHandlerResult::NotImplemented
            } else {
                ServiceControlHandlerResult::NoError
            };
            if event.is_terminal() {
                request
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_or_insert(event);
            }
            let _ = sender.send(ServiceMessage::Scm(event));
            result
        }
    };

    let status_handle = service_control_handler::register(service_name, handler)
        .map_err(|error| ServiceRunError::Control(error.to_string()))?;
    let mut driver = LifecycleDriver::new(ScmReporter::new(status_handle), lifecycle);
    driver.terminal_request = Some(Arc::clone(&terminal_request));
    driver.stopping = Some(Arc::clone(&stopping));
    on_control(ControlHandle {
        network: Arc::clone(&network),
        sender,
        terminal_request,
        stopping: Arc::clone(&stopping),
    });
    driver.begin()?;
    if driver.state() == RuntimeState::Stopped {
        for message in receiver.try_iter() {
            if let ServiceMessage::Ipc(request) = message {
                let result = if request.event.is_terminal() {
                    Ok(())
                } else {
                    Err(ServiceRunError::Control("service is stopping".to_owned()))
                };
                let _ = request.reply.send(result);
            }
        }
        return Ok(());
    }

    let mut outcome = Ok(());
    loop {
        // An IPC shutdown request or an SCM stop can arrive while the loop is
        // processing another message; check every iteration, not only on
        // receive timeout.
        driver.poll_worker();
        if driver.shutdown_requested() {
            stopping.store(true, Ordering::Release);
            if let Err(error) = driver.handle(ControlEvent::Shutdown) {
                outcome = Err(error);
            }
            break;
        }
        driver.poll_network(&network, Instant::now());
        match receiver.recv_timeout(STATUS_POLL_INTERVAL) {
            Ok(message) => {
                // A terminal event (SCM stop or an IPC shutdown) runs a
                // lifecycle step that joins the IPC threads. The thread that
                // waits for this reply would otherwise hold the join until
                // the control timeout.
                let terminal = match &message {
                    ServiceMessage::Scm(event) => event.is_terminal(),
                    ServiceMessage::Ipc(request) => request.event.is_terminal(),
                };
                if terminal {
                    stopping.store(true, Ordering::Release);
                }
                match handle_message(&mut driver, message) {
                    Ok(true) => break,
                    Ok(false) => {
                        // The terminal step failed and the service keeps
                        // running; do not make every later wait fail.
                        if terminal {
                            stopping.store(false, Ordering::Release);
                        }
                    }
                    Err(error) => {
                        outcome = Err(error);
                        break;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if let Err(error) = driver.finish() {
                    outcome = Err(error);
                }
                break;
            }
        }
    }
    cancel_outstanding_controls(&receiver);
    outcome
}

/// Отвечает ошибкой всем control-запросам, ожидающим ответа, когда сервисный
/// цикл уже завершается. Иначе IPC-вызов висел бы до CONTROL_TIMEOUT.
fn cancel_outstanding_controls(receiver: &mpsc::Receiver<ServiceMessage>) {
    for message in receiver.try_iter() {
        if let ServiceMessage::Ipc(request) = message {
            let _ = request.reply.send(Err(ServiceRunError::Control(
                "service is stopping".to_owned(),
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingReporter {
        statuses: Vec<RuntimeStatus>,
    }

    impl StatusReporter for RecordingReporter {
        fn report(&mut self, status: RuntimeStatus) -> Result<(), String> {
            self.statuses.push(status);
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingLifecycle {
        calls: Vec<&'static str>,
        fail_stop: bool,
        stop_at_start: Option<Arc<Mutex<Option<ControlEvent>>>>,
        pause_barrier: Option<Arc<std::sync::Barrier>>,
        waiting: Option<std::thread::JoinHandle<Result<(), ServiceRunError>>>,
    }

    impl Lifecycle for RecordingLifecycle {
        fn check_worker(&mut self, stopping: &dyn Fn() -> bool) {
            assert!(!stopping());
            self.calls.push("worker");
        }
        fn check_network(&mut self, _reason: NetworkEvent) {
            self.calls.push("check");
        }

        fn start_with_progress(&mut self, completed: &mut dyn FnMut()) -> Result<(), String> {
            self.start()?;
            if let Some(request) = &self.stop_at_start {
                *request.lock().unwrap() = Some(ControlEvent::Stop);
                completed();
            }
            Ok(())
        }

        fn start(&mut self) -> Result<(), String> {
            self.calls.push("start");
            Ok(())
        }

        fn stop(&mut self) -> Result<(), String> {
            self.calls.push("stop");
            if let Some(waiting) = self.waiting.take() {
                let result = waiting.join().unwrap();
                assert!(
                    matches!(result, Err(ServiceRunError::Control(message)) if message == "service is stopping")
                );
            }
            if self.fail_stop {
                Err("stop failed".to_owned())
            } else {
                Ok(())
            }
        }

        fn shutdown(&mut self) -> Result<(), String> {
            self.calls.push("shutdown");
            Ok(())
        }

        fn pause(&mut self) -> Result<(), String> {
            self.calls.push("pause");
            if let Some(barrier) = &self.pause_barrier {
                barrier.wait();
                barrier.wait();
                return Err("pause failed".to_owned());
            }
            Ok(())
        }

        fn resume(&mut self) -> Result<(), String> {
            self.calls.push("resume");
            Ok(())
        }
    }

    fn driver(
        lifecycle: RecordingLifecycle,
    ) -> LifecycleDriver<RecordingReporter, RecordingLifecycle> {
        LifecycleDriver::new(RecordingReporter::default(), lifecycle)
    }

    #[test]
    fn worker_check_needs_no_network_event_and_yields_to_stop() {
        let mut driver =
            LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
        driver.begin().unwrap();
        driver.poll_worker();
        driver.handle(ControlEvent::Pause).unwrap();
        driver.poll_worker();
        driver.terminal_request = Some(Arc::new(Mutex::new(Some(ControlEvent::Stop))));
        driver.poll_worker();
        assert_eq!(
            driver.lifecycle().calls,
            ["start", "worker", "pause", "worker"]
        );
    }

    #[test]
    fn burst_of_network_events_runs_one_check() {
        let mut driver = driver(RecordingLifecycle::default());
        driver.begin().unwrap();
        let events = NetworkEvents::default();
        let start = Instant::now();
        assert!(ControlsAccepted::SERVICE_WRAPPER
            .to_scm()
            .contains(ServiceControlAccept::POWER_EVENT));
        for i in 0..20 {
            let now = start + Duration::from_millis(50 * i);
            events.signal(NetworkEvent::NetworkChanged, now);
            driver.poll_network(&events, now);
        }
        driver.poll_network(&events, start + Duration::from_millis(2949));
        assert_eq!(driver.lifecycle().calls, ["start"]);
        driver.poll_network(&events, start + Duration::from_millis(2950));
        assert_eq!(driver.lifecycle().calls, ["start", "check"]);
        driver.poll_network(&events, start + Duration::from_secs(10));
        assert_eq!(driver.lifecycle().calls, ["start", "check"]);
    }

    #[test]
    fn pause_defers_a_check_and_stop_discards_it() {
        let mut driver = driver(RecordingLifecycle::default());
        driver.begin().unwrap();
        let events = NetworkEvents::default();
        let start = Instant::now();
        let due = start + Duration::from_secs(2);
        events.signal(NetworkEvent::ResumeFromSleep, start);
        driver.handle(ControlEvent::Pause).unwrap();
        driver.poll_network(&events, due);
        assert_eq!(driver.lifecycle().calls, ["start", "pause"]);
        driver.handle(ControlEvent::Continue).unwrap();
        driver.poll_network(&events, due);
        assert_eq!(
            driver.lifecycle().calls,
            ["start", "pause", "resume", "check"]
        );
        events.signal(NetworkEvent::NetworkChanged, due);
        driver.terminal_request = Some(Arc::new(Mutex::new(Some(ControlEvent::Stop))));
        driver.poll_network(&events, due + Duration::from_secs(2));
        driver.handle(ControlEvent::Stop).unwrap();
        driver.poll_network(&events, due + Duration::from_secs(3));
        assert_eq!(
            driver.lifecycle().calls,
            ["start", "pause", "resume", "check", "stop"]
        );
    }

    #[test]
    fn pause_failure_and_interrogate_cannot_republish_running_after_stop() {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut driver = driver(RecordingLifecycle {
            pause_barrier: Some(barrier.clone()),
            ..Default::default()
        });
        let gate = Arc::new(Mutex::new(None));
        driver.terminal_request = Some(gate.clone());
        driver.begin().unwrap();
        let worker = std::thread::spawn(move || {
            barrier.wait();
            *gate.lock().unwrap() = Some(ControlEvent::Stop);
            barrier.wait();
        });
        assert!(driver.handle(ControlEvent::Pause).is_err());
        worker.join().unwrap();
        driver.handle(ControlEvent::Interrogate).unwrap();
        driver.handle(ControlEvent::Stop).unwrap();
        assert_eq!(
            driver
                .reporter()
                .statuses
                .iter()
                .filter(|s| s.state == RuntimeState::Running)
                .count(),
            1
        );
    }

    #[test]
    fn startup_stop_releases_ipc_before_joining_the_server() {
        let (sender, receiver) = mpsc::channel();
        let gate = Arc::new(Mutex::new(None));
        let stopping = Arc::new(AtomicBool::new(false));
        let handle = ControlHandle {
            network: Arc::default(),
            sender,
            terminal_request: gate.clone(),
            stopping: stopping.clone(),
        };
        let waiting = std::thread::spawn(move || handle.pause());
        let _request = receiver.recv().unwrap();
        let mut driver = driver(RecordingLifecycle {
            stop_at_start: Some(gate.clone()),
            waiting: Some(waiting),
            ..Default::default()
        });
        driver.terminal_request = Some(gate);
        driver.stopping = Some(stopping);
        driver.begin().unwrap();
        assert_eq!(driver.state(), RuntimeState::Stopped);
    }

    #[test]
    fn stop_accepted_during_start_skips_running_and_stops_once() {
        let request = Arc::new(Mutex::new(None));
        let mut driver = driver(RecordingLifecycle {
            stop_at_start: Some(request.clone()),
            ..Default::default()
        });
        driver.terminal_request = Some(request);
        driver.begin().unwrap();
        driver.finish().unwrap();
        assert_eq!(driver.lifecycle().calls, ["start", "stop"]);
        let statuses = &driver.reporter().statuses;
        assert_eq!(
            statuses.iter().map(|s| s.state).collect::<Vec<_>>(),
            [
                RuntimeState::StartPending,
                RuntimeState::StartPending,
                RuntimeState::StopPending,
                RuntimeState::Stopped,
            ]
        );
        assert_eq!(statuses[1].checkpoint, 2);
    }

    #[test]
    fn stop_progress_is_reset_and_terminal_failure_is_unique() {
        let mut driver = driver(RecordingLifecycle {
            fail_stop: true,
            ..Default::default()
        });
        driver.terminal_request = Some(Arc::new(Mutex::new(Some(ControlEvent::Stop))));
        assert!(driver.begin().is_err());
        driver.finish().unwrap();
        let statuses = &driver.reporter().statuses;
        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[1].state, RuntimeState::StopPending);
        assert_eq!(statuses[1].checkpoint, 1);
        assert_eq!(statuses[2], RuntimeStatus::stopped(1));
    }

    #[test]
    fn progress_renews_the_hint_only_for_completed_steps() {
        let mut reporter = RecordingReporter::default();
        let start = Instant::now();
        let mut progress =
            TransitionProgress::new(&mut reporter, RuntimeState::StartPending, start);
        progress.advance(start + Duration::from_secs(3));
        progress.advance(start + Duration::from_secs(6));
        progress.advance(start + Duration::from_secs(12));
        assert!(progress.error.is_some());
        assert_eq!(
            reporter
                .statuses
                .iter()
                .map(|s| s.checkpoint)
                .collect::<Vec<_>>(),
            [2, 3]
        );
    }

    #[test]
    fn a_control_wait_ends_when_the_service_is_stopping() {
        let (sender, receiver) = mpsc::channel();
        let stopping = Arc::new(AtomicBool::new(false));
        let handle = ControlHandle {
            network: Arc::default(),
            sender,
            terminal_request: Arc::new(Mutex::new(None)),
            stopping: Arc::clone(&stopping),
        };
        let worker = std::thread::spawn(move || handle.pause());
        // Take the request so the worker blocks on the reply, as an IPC
        // thread does while the loop is busy stopping.
        let _request = receiver.recv().expect("control message");
        let started = Instant::now();
        stopping.store(true, Ordering::Release);
        let result = worker.join().expect("worker joins");
        assert!(
            matches!(&result, Err(ServiceRunError::Control(message)) if message.contains("service is stopping")),
            "the wait must end with the stopping reason, got {result:?}"
        );
        assert!(
            started.elapsed() < CONTROL_TIMEOUT / 2,
            "the wait must not fall back to the timeout, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn control_handle_pause_reaches_the_driver_and_reporter() {
        let (sender, receiver) = mpsc::channel();
        let handle = ControlHandle {
            network: Arc::default(),
            sender,
            terminal_request: Arc::new(Mutex::new(None)),
            stopping: Arc::new(AtomicBool::new(false)),
        };
        let mut driver = driver(RecordingLifecycle::default());
        driver.begin().unwrap();

        let worker = std::thread::spawn(move || {
            let message = receiver.recv().expect("control message");
            let terminal = handle_message(&mut driver, message).expect("pause is applied");
            (terminal, driver)
        });

        handle.pause().expect("pause is acknowledged");
        let (terminal, driver) = worker.join().expect("control worker joins");

        assert!(!terminal, "pause is not terminal");
        assert!(driver.lifecycle().calls.contains(&"pause"));
        assert!(driver
            .reporter()
            .statuses
            .iter()
            .any(|status| status.state == RuntimeState::Paused));
    }

    #[test]
    fn failed_ipc_control_does_not_terminate_the_service() {
        #[derive(Default)]
        struct FailingLifecycle {
            calls: Vec<&'static str>,
        }

        impl Lifecycle for FailingLifecycle {
            fn start(&mut self) -> Result<(), String> {
                self.calls.push("start");
                Ok(())
            }

            fn stop(&mut self) -> Result<(), String> {
                Ok(())
            }

            fn shutdown(&mut self) -> Result<(), String> {
                Ok(())
            }

            fn pause(&mut self) -> Result<(), String> {
                Err("pause failed".to_owned())
            }

            fn resume(&mut self) -> Result<(), String> {
                Ok(())
            }
        }

        let mut driver =
            LifecycleDriver::new(RecordingReporter::default(), FailingLifecycle::default());
        driver.begin().unwrap();
        let (reply, received) = mpsc::channel();

        let terminal = handle_message(
            &mut driver,
            ServiceMessage::Ipc(ControlRequest {
                event: ControlEvent::Pause,
                reply,
            }),
        )
        .unwrap();

        assert!(!terminal);
        assert!(received.recv().unwrap().is_err());
        assert_eq!(driver.state(), RuntimeState::Running);
    }

    #[test]
    fn nonterminal_scm_events_do_not_terminate_the_service() {
        let mut driver = driver(RecordingLifecycle::default());
        driver.begin().unwrap();

        for event in [
            ControlEvent::Interrogate,
            ControlEvent::Pause,
            ControlEvent::Continue,
            ControlEvent::Unsupported,
        ] {
            let terminal = handle_message(&mut driver, ServiceMessage::Scm(event)).unwrap();
            assert!(!terminal, "{event:?} must not terminate the service");
        }
        assert!(handle_message(&mut driver, ServiceMessage::Scm(ControlEvent::Stop)).unwrap());
        assert!(handle_message(&mut driver, ServiceMessage::Scm(ControlEvent::Shutdown)).unwrap());
    }

    #[test]
    fn finish_propagates_a_stop_failure() {
        let mut driver = driver(RecordingLifecycle {
            fail_stop: true,
            ..RecordingLifecycle::default()
        });
        driver.begin().unwrap();

        let error = driver.finish().expect_err("stop failure is propagated");

        assert!(matches!(error, ServiceRunError::Lifecycle(_)));
        assert_eq!(driver.state(), RuntimeState::Running);
    }

    #[test]
    fn outstanding_ipc_controls_are_cancelled_when_the_loop_stops() {
        let (sender, receiver) = mpsc::channel();
        let (reply, answered) = mpsc::channel();
        sender
            .send(ServiceMessage::Ipc(ControlRequest {
                event: ControlEvent::Pause,
                reply,
            }))
            .expect("request is queued");

        cancel_outstanding_controls(&receiver);

        let result = answered
            .recv_timeout(Duration::from_secs(1))
            .expect("the pending caller is answered");
        assert!(
            result.is_err(),
            "a cancelled control must not report success"
        );
    }

    #[test]
    fn start_reports_start_pending_before_running() {
        let mut driver = driver(RecordingLifecycle::default());
        driver.begin().unwrap();

        let statuses = &driver.reporter().statuses;
        assert_eq!(statuses[0].state, RuntimeState::StartPending);
        assert!(statuses[0].checkpoint >= 1);
        assert_eq!(statuses[1].state, RuntimeState::Running);
        assert_eq!(statuses[1].checkpoint, 0);
    }
}
