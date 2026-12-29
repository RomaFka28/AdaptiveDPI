//! Windows service binary wiring: SCM lifecycle, named pipe IPC и Event Log.
//!
//! Модуль компилируется только на Windows и содержит всё, что делает
//! сервисный бинарник после регистрации control handler: разрешение SID
//! владельца, привязку канала, запуск IPC-потока и запись жизненного цикла.
//!
//! Порядок запуска — контракт, а не деталь реализации:
//!
//! 1. открывается FileConfigStore и фиксируется версия его bundle;
//! 2. запускается production data path из WinDivert.dll/WinDivert64.sys
//!    рядом с сервисным бинарём; owner и версия снимка прикрепляются к
//!    `ServiceApp`;
//! 3. `ServiceApp::service_start()` переводит `ServiceHost` в Running;
//! 4. только после этого стартует IPC-поток.
//!
//! Сбой на шагах 1–2 оставляет `ServiceHost` в Stopped и не запускает IPC.
//!
//! SCM видит Running сразу после возврата `Lifecycle::start`, а pause/resume
//! допустимы только для Running-службы. Если IPC стартует раньше, клиент
//! видит остановленный `ServiceHost` при работающей для SCM службе, и
//! pause/resume падают. Поэтому старт хоста и старт транспорта — один
//! проверяемый шаг (`WindowsLifecycle::start_bound`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool as AtomicFlag, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use adpi_config::{ConfigStore, FileConfigStore, SystemClock};
use adpi_core::learned::LearnedSeed;
use adpi_ipc::LocalEndpoint;
use adpi_win::eventlog::{
    log_ipc_failure, log_startup_failure, EventLevel, EventLogSink, WindowsEventLog, EVENT_SOURCE,
    SERVICE_ERROR_EVENT_ID, SERVICE_PAUSED_EVENT_ID, SERVICE_RESUMED_EVENT_ID,
    SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
};
use adpi_win::ipc_server::{
    current_user_sid, ClientIdentity, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES,
};
use adpi_win::production::{self, DataPathConfig};
use adpi_win::service::{self, ControlHandle, Lifecycle, SERVICE_NAME};

use crate::app::{dispatch_payload_for, Authority, DataPathOwner, MaintenanceControl, ServiceApp};
use crate::learned::{fingerprint_for_directory, LearnedWriter, WriterEvent, WriterExit};
use crate::owner::{resolve_validated_owner_sid, OWNER_SID_ENV};

/// Result of the data-path startup hook: owner plus the policy snapshot version.
type DataPathStart = Result<Option<(Box<dyn DataPathOwner>, Option<u64>)>, String>;

struct RuntimePath {
    path: production::DataPath,
    config: Option<DataPathConfig>,
    metrics: adpi_win::metrics::LocalMetrics,
    control: ControlHandle,
}

impl DataPathOwner for RuntimePath {
    fn status(&self) -> Arc<dyn crate::app::DataPathStatus> {
        Arc::new(self.path.control())
    }

    fn stop(&mut self) {
        self.path.stop();
    }

    fn worker_finished(&self) -> Option<bool> {
        Some(self.path.worker_finished())
    }

    fn restart(&mut self, cancelled: &dyn Fn() -> bool) -> Result<bool, String> {
        let config = self
            .config
            .take()
            .ok_or("data path recovery already attempted")?;
        let restarted = self
            .path
            .restart_after_failure(config, self.metrics.clone(), cancelled)
            .map_err(|error| error.to_string())?;
        if restarted {
            self.control.watch_network(&self.path.control());
        }
        Ok(restarted)
    }
}

/// Set once the service body returns any failure.
static SERVICE_FAILED: AtomicFlag = AtomicFlag::new(false);

/// Возвращает true, когда сервис завершился ошибкой, а не штатным stop.
///
/// `main` использует этот признак, чтобы вернуть ненулевой ExitCode после
/// fatal data path или сбоя старта; нормальный stop оставляет его false.
#[must_use]
pub fn service_failed() -> bool {
    SERVICE_FAILED.load(AtomicOrdering::SeqCst)
}

/// Фаза отказа: до или после публикации Running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailurePhase {
    /// Сервис не успел стать Running.
    Startup,
    /// Сервис работал; fatal data path или иной runtime-сбой.
    Runtime,
}

fn failure_phase(started: bool) -> FailurePhase {
    if started {
        FailurePhase::Runtime
    } else {
        FailurePhase::Startup
    }
}

fn failure_message(phase: FailurePhase, error: &str) -> String {
    match phase {
        FailurePhase::Startup => format!("startup failed: {error}"),
        FailurePhase::Runtime => format!("runtime failure: {error}"),
    }
}

/// Тело сервиса, которое передаётся в `StartServiceCtrlDispatcherW`.
///
/// Control handle живёт в SCM-цикле с момента регистрации handler и
/// прикрепляется к `ServiceApp` только после успешных fallible-шагов старта.
pub fn service_body() {
    let control: Arc<Mutex<Option<ControlHandle>>> = Arc::new(Mutex::new(None));
    let started = Arc::new(AtomicFlag::new(false));
    let mut lifecycle = WindowsLifecycle::new(Arc::clone(&control));
    lifecycle.started = Arc::clone(&started);

    if let Err(error) = service::serve_with_control(SERVICE_NAME, lifecycle, move |handle| {
        *control.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
    }) {
        let phase = failure_phase(started.load(AtomicOrdering::SeqCst));
        let message = failure_message(phase, &error.to_string());
        eprintln!("AdaptiveDPI service {message}");
        SERVICE_FAILED.store(true, AtomicOrdering::SeqCst);
        if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
            let _ = match phase {
                FailurePhase::Startup => log_startup_failure(&mut log, &message),
                FailurePhase::Runtime => {
                    log.write(EventLevel::Error, SERVICE_ERROR_EVENT_ID, &message)
                }
            };
        }
    }
}

/// Адаптер SCM loop для IPC pause/resume.
struct ControlMaintenance {
    handle: ControlHandle,
}

impl MaintenanceControl for ControlMaintenance {
    fn pause(&self) -> Result<(), String> {
        self.handle.pause().map_err(|error| error.to_string())
    }

    fn resume(&self) -> Result<(), String> {
        self.handle.resume().map_err(|error| error.to_string())
    }
}

/// Обрабатывает один запрос клиента с правами проверенной identity.
///
/// Функция вынесена из замыкания, чтобы тест мог обернуть production-путь и
/// проверить состояние хоста в момент обслуживания первого клиента, не
/// подменяя dispatch.
fn serve_request(app: &Arc<ServiceApp>, payload: &[u8], identity: &ClientIdentity) -> Vec<u8> {
    let authority = Authority::from_identity(identity.is_owner, identity.is_admin);
    dispatch_payload_for(app.as_ref(), payload, authority)
}

/// SCM lifecycle поверх ServiceHost, IPC-сервера и Event Log.
///
/// All fallible startup work (owner SID, pipe bind, IPC thread) runs inside
/// `Lifecycle::start`, i.e. after the handler is registered and SCM already
/// received StartPending. A failure is therefore reported as Stopped with an
/// exit code instead of a silent process exit.
struct WindowsLifecycle {
    control: Arc<Mutex<Option<ControlHandle>>>,
    app: Option<Arc<ServiceApp>>,
    stop: Option<PipeStopHandle>,
    thread: Option<JoinHandle<()>>,
    /// Handle of the optional hosts-pin retry thread, joined before a stop
    /// removes the block.
    pin_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// Handle of the learned-state writer thread, joined after the data path
    /// stops so its final flush sees the last rank snapshot.
    learned_thread: Arc<Mutex<Option<JoinHandle<WriterExit>>>>,
    /// Handle of the optional VPN auto-pause watcher thread.
    vpn_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    event_log: Option<Box<dyn EventLogSink>>,
    /// Set after a successful start, so a later failure is a runtime failure.
    started: Arc<AtomicFlag>,
    cancelled: Arc<AtomicFlag>,
    worker_grace_used: AtomicFlag,
}

impl WindowsLifecycle {
    fn new(control: Arc<Mutex<Option<ControlHandle>>>) -> Self {
        let event_log = match WindowsEventLog::open_source(EVENT_SOURCE) {
            Ok(log) => Some(log),
            Err(error) => {
                eprintln!("AdaptiveDPI Event Log source is unavailable: {error}");
                None
            }
        };
        Self::with_event_log(
            control,
            event_log.map(|log| Box::new(log) as Box<dyn EventLogSink>),
        )
    }

    fn with_event_log(
        control: Arc<Mutex<Option<ControlHandle>>>,
        event_log: Option<Box<dyn EventLogSink>>,
    ) -> Self {
        Self {
            control,
            app: None,
            stop: None,
            thread: None,
            pin_thread: Arc::new(Mutex::new(None)),
            learned_thread: Arc::new(Mutex::new(None)),
            vpn_thread: Arc::new(Mutex::new(None)),
            event_log,
            started: Arc::new(AtomicFlag::new(false)),
            cancelled: Arc::new(AtomicFlag::new(false)),
            worker_grace_used: AtomicFlag::new(false),
        }
    }

    /// Stops the hosts-pin retry thread, then removes the block.
    ///
    /// The shutdown request wakes a retry that is waiting between attempts;
    /// the join waits for one that is already inside a DoH lookup or a file
    /// write. Only then is the block removed, so no retry can put it back
    /// after a stop.
    fn stop_dns_pin(&self, app: &Arc<ServiceApp>) {
        stop_dns_pin(&self.pin_thread, app);
    }

    fn stop_learned(&self, app: &Arc<ServiceApp>) {
        stop_learned(&self.learned_thread, app);
    }
}

fn stop_dns_pin(pin_thread: &Mutex<Option<JoinHandle<()>>>, app: &Arc<ServiceApp>) {
    app.shutdown_signal().request();
    let handle = pin_thread
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    // No pin pass ran in this lifecycle, so nothing was written and the
    // real hosts file must not be touched (unit tests rely on this).
    let Some(handle) = handle else {
        return;
    };
    let _ = handle.join();
    clear_dns_pin(app);
}

/// Stops the learned-state writer and waits for its final flush.
///
/// Called after the data path is closed and joined: the last rank snapshot
/// is then final, and the writer persists it before releasing the lock.
fn stop_learned(learned_thread: &Mutex<Option<JoinHandle<WriterExit>>>, app: &Arc<ServiceApp>) {
    app.shutdown_signal().request();
    let handle = learned_thread
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(handle) = handle {
        join_learned(handle);
    }
}

fn join_learned(handle: JoinHandle<WriterExit>) {
    let message = match handle.join() {
        Ok(WriterExit::Flushed) => return,
        Ok(WriterExit::OwnershipLost) => "learned state: ownership lost, writer stopped",
        Ok(WriterExit::FlushFailed) => "learned state: final write failed",
        Err(_) => "learned state: writer panicked",
    };
    learned_event(EventLevel::Warning, message);
}

fn report_writer_event(event: WriterEvent) {
    match event {
        WriterEvent::WriteFailed => {
            learned_event(EventLevel::Warning, "learned state: write failed, retrying")
        }
        WriterEvent::Recovered => {
            learned_event(EventLevel::Information, "learned state: writes resumed")
        }
    }
}

fn stop_vpn_watch(vpn_thread: &Mutex<Option<JoinHandle<()>>>, app: &Arc<ServiceApp>) {
    app.shutdown_signal().request();
    let handle = vpn_thread
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

fn learned_event(level: EventLevel, message: &'static str) {
    // The lifecycle's event log handle belongs to the SCM thread. Open the
    // same source on the writer or cleanup thread only on state changes.
    if let Ok(mut log) = WindowsEventLog::open() {
        let _ = log.write(level, SERVICE_ERROR_EVENT_ID, message);
    }
}

impl WindowsLifecycle {
    /// Stops the VPN auto-pause watcher thread and joins it cleanly.
    fn stop_vpn_watch(&self, app: &Arc<ServiceApp>) {
        stop_vpn_watch(&self.vpn_thread, app);
    }
    fn event(&mut self, level: EventLevel, event_id: u32, message: &str) {
        if let Some(log) = self.event_log.as_mut() {
            let _ = log.write(level, event_id, message);
        }
    }

    fn fail(&mut self, message: impl Into<String>) -> Result<(), String> {
        let message = message.into();
        self.event(EventLevel::Error, SERVICE_ERROR_EVENT_ID, &message);
        Err(message)
    }

    fn app(&self) -> Result<Arc<ServiceApp>, String> {
        self.app
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| "service is not started".to_owned())
    }

    fn check_startup(&self) -> Result<(), String> {
        check_startup(&self.cancelled)
    }

    fn start_inner(&mut self, completed: &mut dyn FnMut()) -> Result<(), String> {
        let process_sid = current_user_sid().map_err(|error| format!("process SID: {error}"))?;
        let explicit = std::env::var(OWNER_SID_ENV).ok();
        let program_data = std::env::var_os("ProgramData").map(PathBuf::from);
        // One shared precedence for the service and the CLI: explicit env,
        // then the trusted installer file, then the process token fallback.
        let owner_sid =
            resolve_validated_owner_sid(explicit.as_deref(), program_data.as_deref(), &process_sid)
                .map_err(|error| format!("owner SID: {error}"))?;

        let data_dir = program_data
            .as_deref()
            .ok_or_else(|| "ProgramData environment variable is missing".to_owned())?
            .join("AdaptiveDPI");
        // The learned rank is opened before the config store: the lock is held
        // for the whole service lifetime and the priors must be readable
        // before the data path starts. A busy lock or a corrupt file only
        // disables the priors; it never fails the service start.
        let learned_fingerprint = fingerprint_for_directory(&data_dir);
        let (learned_writer, learned_error) =
            match LearnedWriter::open(&data_dir, learned_fingerprint) {
                Ok(writer) => (Some(writer), None),
                Err(error) => (None, Some(format!("learned state: {error}"))),
            };
        let learned_seed = learned_writer.as_ref().and_then(|writer| {
            writer.state().map(|state| LearnedSeed {
                state: state.clone(),
                fingerprint: learned_fingerprint,
            })
        });
        let config_store = Arc::new(
            FileConfigStore::open(data_dir, Arc::new(SystemClock::new()))
                .map_err(|error| format!("configuration store: {error}"))?,
        );
        // The data path starts from exactly the bundle the store opened with.
        // A later config apply is a separate control-plane step.
        let bundle = (*config_store.current()).clone();
        let bundle_version = crate::app::config_version(config_store.as_ref());
        let install_root = Self::data_path_install_root()?;
        completed();
        self.check_startup()?;

        let endpoint =
            LocalEndpoint::new(owner_sid).map_err(|error| format!("owner SID: {error}"))?;
        let server = PipeServer::bind_endpoint(&endpoint, DEFAULT_MAX_INSTANCES)
            .map_err(|error| format!("named pipe {}: {error}", endpoint.pipe_name()))?;

        let control = self
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| "service control handle is missing".to_owned())?;

        // log-tail reads the same rolling audit log the AuditLogger writes.
        // One path is resolved here and used by both sides: the data path
        // cannot drift from the reader.
        let log_dir = adpi_win::audit::default_log_directory();
        let app = Arc::new(
            ServiceApp::new(Some(endpoint.pipe_name().to_owned()))
                .with_config_store(config_store)
                .with_log_dir(log_dir.clone()),
        );
        if let Some(error) = learned_error {
            app.record(error);
        }
        let metrics = app.metrics();
        let dns_pin = crate::dns_pin::effective_config(&bundle.service.dns_pin, &bundle.domains);
        let pin_app = Arc::clone(&app);
        let pin_thread = Arc::clone(&self.pin_thread);
        let learned_thread = Arc::clone(&self.learned_thread);
        let vpn_thread = Arc::clone(&self.vpn_thread);
        let cancelled = Arc::clone(&self.cancelled);
        self.start_bound_with_data_path(
            app,
            server,
            Some(Arc::new(ControlMaintenance {
                handle: control.clone(),
            })),
            move || {
                let config = DataPathConfig {
                    config: bundle,
                    install_root,
                    log_dir,
                    learned: learned_seed,
                };
                let path = production::start(config.clone(), metrics.clone())
                    .map_err(|error| format!("data path: {error}"))?;
                control.watch_network(&path.control());
                check_startup(&cancelled)?;
                if let Some(writer) = learned_writer {
                    let runtime = path.control().selection_runtime();
                    match LearnedWriter::spawn_reporting(
                        writer,
                        runtime,
                        pin_app.shutdown_signal(),
                        report_writer_event,
                    ) {
                        Ok(handle) => {
                            *learned_thread
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = Some(handle);
                        }
                        Err(error) => {
                            pin_app.record(format!("learned state: writer failed: {error}"));
                        }
                    }
                }
                check_startup(&cancelled)?;
                if let Some(handle) = spawn_dns_pin(&pin_app, &dns_pin) {
                    *pin_thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
                }
                if let Some(handle) = spawn_vpn_watch(&pin_app) {
                    *vpn_thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
                }
                Ok(Some((
                    Box::new(RuntimePath {
                        path,
                        config: Some(config),
                        metrics,
                        control,
                    }) as Box<dyn DataPathOwner>,
                    Some(bundle_version),
                )))
            },
            serve_request,
            completed,
        )
    }

    /// Возвращает install root сервиса: каталог, из которого запущен бинарь.
    ///
    /// Именно туда installer кладёт WinDivert.dll и WinDivert64.sys; путь не
    /// берётся из конфигурации, чтобы конфиг не мог подменить доверенный
    /// каталог драйвера.
    fn data_path_install_root() -> Result<PathBuf, String> {
        let executable =
            std::env::current_exe().map_err(|error| format!("service executable path: {error}"))?;
        executable
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| "service executable has no parent directory".to_owned())
    }

    /// Привязывает запущенный хост к уже созданному каналу и стартует IPC.
    ///
    /// Это единственный путь, которым сервисный бинарник запускает транспорт,
    /// поэтому тест вызывает его же: состояние Running и запись в лог
    /// проверяются на production-коде, а не на копии. `handler` — та же
    /// `serve_request`, которой пользуется бинарник; тест оборачивает её,
    /// чтобы наблюдать состояние хоста изнутри обработки первого запроса.
    #[cfg(test)]
    fn start_bound<H>(
        &mut self,
        app: Arc<ServiceApp>,
        server: PipeServer,
        maintenance: Option<Arc<dyn MaintenanceControl>>,
        handler: H,
    ) -> Result<(), String>
    where
        H: Fn(&Arc<ServiceApp>, &[u8], &ClientIdentity) -> Vec<u8> + Send + Sync + 'static,
    {
        self.start_bound_with_data_path(app, server, maintenance, || Ok(None), handler, &mut || {})
    }

    /// Как [`WindowsLifecycle::start_bound`], но сначала запускает data path.
    ///
    /// Data path стартует после открытия config store и привязки pipe, но до
    /// `ServiceHost::start`: пока SCM не получил Running, IPC-поток не создан.
    /// Если data path не стартовал, возвращается ошибка, pipe закрывается
    /// вместе с локальным `server`, а хост остаётся Stopped. Наоборот, после
    /// успешного старта stop закрывает handle и joins packet thread до Stopped.
    fn start_bound_with_data_path<H, D>(
        &mut self,
        app: Arc<ServiceApp>,
        server: PipeServer,
        maintenance: Option<Arc<dyn MaintenanceControl>>,
        start_data_path: D,
        handler: H,
        completed: &mut dyn FnMut(),
    ) -> Result<(), String>
    where
        H: Fn(&Arc<ServiceApp>, &[u8], &ClientIdentity) -> Vec<u8> + Send + Sync + 'static,
        D: FnOnce() -> DataPathStart,
    {
        if let Some(control) = maintenance {
            app.attach_maintenance(control);
        }
        // A failure here drops `server` without an IPC thread, so the pipe is
        // closed and the host never leaves Stopped. The caller reports the
        // error and the SCM sees a failed start, not a Running service.
        self.check_startup()?;
        let started = match start_data_path() {
            Ok(started) => started,
            Err(error) => {
                // The data path start already applied the opt-in hosts pin and VPN watcher.
                self.stop_vpn_watch(&app);
                self.stop_dns_pin(&app);
                self.stop_learned(&app);
                return Err(error);
            }
        };
        if let Some((data_path, snapshot_version)) = started {
            if let Err(error) = app.attach_owned_data_path_with_version(data_path, snapshot_version)
            {
                self.stop_vpn_watch(&app);
                self.stop_dns_pin(&app);
                self.stop_learned(&app);
                return Err(format!("data path attach: {error}"));
            }
        }
        // C-1: SCM reports Running as soon as `Lifecycle::start` returns, so the
        // host must be Running before the transport can accept a client.
        // Starting IPC first leaves ServiceHost in Stopped while SCM allows
        // pause/resume, and both transitions fail.
        let startup = self
            .check_startup()
            .and_then(|()| app.service_start().map_err(|e| e.to_string()))
            .and_then(|()| {
                completed();
                self.check_startup()
            });
        if let Err(error) = startup {
            app.shutdown_signal().request();
            let cleanup = app.service_stop();
            self.stop_vpn_watch(&app);
            self.stop_dns_pin(&app);
            self.stop_learned(&app);
            return Err(match cleanup {
                Ok(()) => format!("service state: {error}"),
                Err(cleanup) => format!("service state: {error}; {cleanup}"),
            });
        }

        let stop = server.stop_handle();
        let handler_app = Arc::clone(&app);
        let thread_app = Arc::clone(&app);
        let shutdown_app = Arc::clone(&app);
        let spawned = thread::Builder::new()
            .name("adpi-ipc-server".to_owned())
            .spawn(move || {
                // The server checks the stop predicate only after the response
                // frame is fully written, so the shutdown acknowledgement
                // reaches the client before the accept loop stops.
                let result = server.run_until(
                    move |payload, identity| {
                        handler_app.note_ipc_request();
                        handler(&handler_app, payload, identity)
                    },
                    move || shutdown_app.shutdown_requested(),
                );
                if let Err(error) = result {
                    thread_app.record(format!("IPC server stopped: {error}"));
                    if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
                        let _ = log_ipc_failure(&mut log, &format!("IPC server stopped: {error}"));
                    }
                }
                thread_app.record("IPC server thread stopped");
            });
        match spawned {
            Ok(thread) => {
                self.stop = Some(stop);
                self.thread = Some(thread);
                self.app = Some(app);
                Ok(())
            }
            Err(error) => {
                // Close the handle and join the packet thread before the start
                // error is reported: a failed transport must not leave capture
                // running behind a Stopped service.
                let cleanup = app.service_stop();
                self.stop_vpn_watch(&app);
                self.stop_dns_pin(&app);
                self.stop_learned(&app);
                let mut message = format!("IPC server thread failed: {error}");
                if let Err(cleanup) = cleanup {
                    message.push_str(&format!("; {cleanup}"));
                }
                Err(message)
            }
        }
    }
}

/// Starts the opt-in hosts pin in the background and records each pass.
///
/// The whole DoH pass runs off the SCM thread: a filtered `dns.google` or a
/// stalled proxy discovery must never push `Lifecycle::start` past the SCM
/// start window. A failed lookup keeps the block and is retried after 10 s and
/// 45 s; with `refresh_seconds` set, a successful pass repeats on that
/// interval, so the block follows CDN rotation. A disabled section runs one
/// clearing pass and stops. The shutdown signal ends the thread, which checks
/// it between hosts and while waiting, so a stop waits for at most one
/// in-flight lookup.
fn spawn_dns_pin(
    app: &Arc<ServiceApp>,
    config: &adpi_config::DnsPinConfig,
) -> Option<JoinHandle<()>> {
    let app = Arc::clone(app);
    let log_app = Arc::clone(&app);
    let config = config.clone();
    let shutdown = app.shutdown_signal();
    let spawned = std::thread::Builder::new()
        .name("adpi-dns-pin".to_owned())
        .spawn(move || {
            // A disabled section still runs the first pass to clear a block
            // left by an earlier run, but must not wake up every interval.
            let refresh = if config.enabled {
                config.refresh_seconds
            } else {
                0
            };
            let mut schedule = crate::dns_pin::PassSchedule::new(refresh);
            loop {
                if shutdown.is_requested() {
                    return;
                }
                let failed = match crate::dns_pin::apply(&config, &|| shutdown.is_requested()) {
                    Ok(outcome) => {
                        app.record(format!(
                            "dns pin: checked {} host(s), pinned {}, failed {}, block {}{}",
                            outcome.checked,
                            outcome.pinned,
                            outcome.failed,
                            if outcome.changed {
                                "updated"
                            } else {
                                "unchanged"
                            },
                            if outcome.cancelled {
                                " (cancelled)"
                            } else {
                                ""
                            },
                        ));
                        // A cancelled pass stops mid-list; publishing its
                        // partial counts would replace the last real result.
                        if !outcome.cancelled {
                            app.record_dns_pin_pass(&config, outcome);
                        }
                        outcome.failed
                    }
                    Err(error) => {
                        app.record(format!("dns pin skipped: {error}"));
                        1
                    }
                };
                let Some(delay) = schedule.next_delay(failed) else {
                    return;
                };
                if shutdown.wait_timeout(delay) {
                    return;
                }
            }
        });
    match spawned {
        Ok(handle) => Some(handle),
        Err(error) => {
            log_app.record(format!("dns pin retry thread failed: {error}"));
            None
        }
    }
}

/// Starts the VPN auto-pause watcher thread polling every 5 seconds.
fn spawn_vpn_watch(app: &Arc<ServiceApp>) -> Option<JoinHandle<()>> {
    use adpi_win::vpn::{SystemVpnProber, VpnProber};
    const INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

    let app = Arc::clone(app);
    let log_app = Arc::clone(&app);
    let shutdown = app.shutdown_signal();
    let spawned = std::thread::Builder::new()
        .name("adpi-vpn-watch".to_owned())
        .spawn(move || {
            let prober = SystemVpnProber;
            loop {
                if shutdown.is_requested() {
                    return;
                }
                if app.vpn_auto_pause_enabled() {
                    let report = prober.probe();
                    app.apply_vpn_probe(&report);
                }
                if shutdown.wait_timeout(INTERVAL) {
                    return;
                }
            }
        });
    match spawned {
        Ok(handle) => Some(handle),
        Err(error) => {
            log_app.record(format!("vpn watch thread failed: {error}"));
            None
        }
    }
}

/// Removes the hosts block so a stopped service leaves the file as it found it.
fn clear_dns_pin(app: &Arc<ServiceApp>) {
    match crate::dns_pin::clear() {
        Ok(true) => app.record("dns pin: hosts block removed"),
        Ok(false) => {}
        Err(error) => app.record(format!("dns pin: hosts block removal failed: {error}")),
    }
}

// Startup may finish after the SCM thread has already timed out. In that case
// the undelivered resources still belong to the worker and must be cancelled.
#[derive(Default)]
struct StartedService {
    app: Option<Arc<ServiceApp>>,
    stop: Option<PipeStopHandle>,
    thread: Option<JoinHandle<()>>,
    pin_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    learned_thread: Arc<Mutex<Option<JoinHandle<WriterExit>>>>,
    vpn_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl Drop for StartedService {
    fn drop(&mut self) {
        if let Some(app) = self.app.take() {
            app.shutdown_signal().request();
            if let Some(stop) = self.stop.take() {
                stop.request();
            }
            stop_vpn_watch(&self.vpn_thread, &app);
            let _ = app.service_stop();
            stop_dns_pin(&self.pin_thread, &app);
            stop_learned(&self.learned_thread, &app);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

// A synchronous packet owner or pipe handler may block. The SCM thread
// waits only for completed steps, with a fresh budget after each step.
fn supervise_transition<T: Send + 'static>(
    timeout: std::time::Duration,
    completed: &mut dyn FnMut(),
    work: impl FnOnce(&mut dyn FnMut()) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::Builder::new()
        .name("adpi-transition".into())
        .spawn(move || {
            let result = work(&mut || {
                let _ = sender.send(None);
            });
            let _ = sender.send(Some(result));
        })
        .map_err(|error| error.to_string())?;
    loop {
        match receiver.recv_timeout(timeout) {
            Ok(None) => completed(),
            Ok(Some(result)) => return result,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("service worker panicked".to_owned())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err("service transition timed out".to_owned())
            }
        }
    }
}

fn check_startup(cancelled: &AtomicFlag) -> Result<(), String> {
    if cancelled.load(AtomicOrdering::Acquire) {
        return Err("service startup cancelled".to_owned());
    }
    Ok(())
}

fn supervise_startup<T: Send + 'static>(
    timeout: std::time::Duration,
    completed: &mut dyn FnMut(),
    work: impl FnOnce(&mut dyn FnMut(), Arc<AtomicFlag>) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let cancelled = Arc::new(AtomicFlag::new(false));
    let worker_flag = Arc::clone(&cancelled);
    let result = supervise_transition(timeout, completed, move |done| work(done, worker_flag));
    if result.is_err() {
        cancelled.store(true, AtomicOrdering::Release);
    }
    result
}

impl Lifecycle for WindowsLifecycle {
    fn start(&mut self) -> Result<(), String> {
        self.start_with_progress(&mut || {})
    }

    fn start_with_progress(&mut self, completed: &mut dyn FnMut()) -> Result<(), String> {
        let control = Arc::clone(&self.control);
        let pin = Arc::clone(&self.pin_thread);
        let learned = Arc::clone(&self.learned_thread);
        let vpn = Arc::clone(&self.vpn_thread);
        let startup = supervise_startup(
            service::TRANSITION_TIMEOUT,
            completed,
            move |done, cancelled| {
                let mut worker = WindowsLifecycle::with_event_log(control, None);
                worker.cancelled = cancelled;
                worker.pin_thread = pin;
                worker.learned_thread = learned;
                worker.vpn_thread = vpn;
                worker.start_inner(done)?;
                Ok(StartedService {
                    app: worker.app,
                    stop: worker.stop,
                    thread: worker.thread,
                    pin_thread: worker.pin_thread,
                    learned_thread: worker.learned_thread,
                    vpn_thread: worker.vpn_thread,
                })
            },
        );
        let mut resources = match startup {
            Ok(resources) => resources,
            Err(message) => return self.fail(format!("service start failed: {message}")),
        };
        self.app = resources.app.take();
        self.stop = resources.stop.take();
        self.thread = resources.thread.take();
        Ok(())
    }

    fn running(&mut self) {
        self.started.store(true, AtomicOrdering::SeqCst);
        self.event(
            EventLevel::Information,
            SERVICE_STARTED_EVENT_ID,
            "service started",
        );
    }

    fn stop(&mut self) -> Result<(), String> {
        self.stop_with_progress(false, &mut || {})
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.stop_with_progress(true, &mut || {})
    }

    fn stop_with_progress(
        &mut self,
        shutdown: bool,
        completed: &mut dyn FnMut(),
    ) -> Result<(), String> {
        let app = self.app()?;
        let stop = self.stop.clone();
        let server = self.thread.take();
        let vpn = self
            .vpn_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let pin = self
            .pin_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let learned = self
            .learned_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let signal = app.shutdown_signal();
        // Signal the VPN watcher before entering the transition worker so it
        // cannot issue a pause/resume while shutting down; join it inside the
        // supervised timeout budget as the first step.
        if vpn.is_some() {
            signal.request();
        }
        let result = supervise_transition(service::TRANSITION_TIMEOUT, completed, move |done| {
            if let Some(thread) = vpn {
                let _ = thread.join();
                done();
            }
            let data_path_error = app.close_data_path();
            done();
            if let Some(stop) = stop {
                stop.request();
            }
            if let Some(thread) = server {
                let _ = thread.join();
                done();
            }
            let result = if shutdown {
                app.service_shutdown()
            } else {
                app.service_stop()
            };
            app.shutdown_signal().request();
            if let Some(thread) = pin {
                let _ = thread.join();
                clear_dns_pin(&app);
                done();
            }
            if let Some(thread) = learned {
                join_learned(thread);
                done();
            }
            if let Some(message) = data_path_error {
                return Err(message);
            }
            result.map_err(|error| error.to_string())
        });
        if let Err(error) = result {
            if let Some(stop) = self.stop.take() {
                stop.request();
            }
            signal.request();
            return self.fail(error);
        }
        self.stop = None;
        self.event(
            EventLevel::Information,
            SERVICE_STOPPED_EVENT_ID,
            if shutdown {
                "service shutdown"
            } else {
                "service stopped"
            },
        );
        Ok(())
    }

    fn pause(&mut self) -> Result<(), String> {
        self.app()?
            .service_pause()
            .map_err(|error| error.to_string())?;
        self.event(
            EventLevel::Information,
            SERVICE_PAUSED_EVENT_ID,
            "maintenance mode enabled",
        );
        Ok(())
    }

    fn resume(&mut self) -> Result<(), String> {
        self.app()?
            .service_resume()
            .map_err(|error| error.to_string())?;
        self.event(
            EventLevel::Information,
            SERVICE_RESUMED_EVENT_ID,
            "maintenance mode disabled",
        );
        Ok(())
    }

    fn check_worker(&mut self, stopping: &dyn Fn() -> bool) {
        if let Some(app) = &self.app {
            match app.recover_data_path(stopping) {
                Ok(true) => app.record("data path restarted after worker exit"),
                Ok(false) => {}
                Err(reason) => {
                    let message = format!("data path recovery failed: {reason}");
                    app.record(&message);
                    self.event(EventLevel::Error, SERVICE_ERROR_EVENT_ID, &message);
                }
            }
        }
    }

    fn check_network(&mut self, _reason: service::NetworkEvent) {
        // Check the local adapter only, even when it has received no packets.
        if let Some(app) = &self.app {
            if app.data_path_failed() && !app.worker_can_recover() {
                app.shutdown_signal().request();
            }
        }
    }

    fn shutdown_requested(&self) -> bool {
        self.app.as_ref().is_some_and(|app| {
            // A close may be published just before thread exit, or between
            // poll_worker and this check. Allow at most one more SCM tick.
            app.shutdown_requested()
                || (app.data_path_failed()
                    && (!app.worker_can_recover()
                        || self.worker_grace_used.swap(true, AtomicOrdering::SeqCst)))
        })
    }

    fn terminal_stop_code(&self) -> Option<u32> {
        self.app
            .as_ref()
            .filter(|app| self.thread.is_none() || app.data_path_failed())
            .map(|_| 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use adpi_ipc::{decode_frame, encode_frame, RecvFrame, Response, PROTOCOL_VERSION};
    use adpi_win::eventlog::EventRecord;
    use adpi_win::ipc_server::WindowsPipeClient;
    use adpi_win::service::{
        ControlEvent, LifecycleDriver, RuntimeState, RuntimeStatus, ServiceRunError, StatusReporter,
    };
    use adpi_win::CloseOutcome;

    use crate::app::{App, DataPathOwner, DataPathStatus};

    #[derive(Clone, Default)]
    struct SharedEventLog(Arc<Mutex<Vec<EventRecord>>>);

    impl SharedEventLog {
        fn records(&self) -> Vec<EventRecord> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl EventLogSink for SharedEventLog {
        fn write(
            &mut self,
            level: EventLevel,
            event_id: u32,
            message: &str,
        ) -> Result<(), adpi_win::eventlog::EventLogError> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(EventRecord {
                    level,
                    source: EVENT_SOURCE,
                    event_id,
                    message: message.to_owned(),
                    utc: String::new(),
                });
            Ok(())
        }
    }

    fn unique_name(sid: &str) -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!(
            r"\\.\pipe\AdaptiveDPI.{sid}.startup.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn status_request(id: u64) -> Vec<u8> {
        format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":{id},"command":"status"}}"#)
            .into_bytes()
    }

    /// C-1 regression: the host must be Running before the IPC transport
    /// accepts clients, and the startup must leave the lifecycle log record.
    #[test]
    fn startup_publishes_running_before_the_pipe_serves_clients() {
        let sid = current_user_sid().expect("current user SID");
        let endpoint = LocalEndpoint::new(sid.clone()).expect("valid endpoint");
        let name = unique_name(&sid);
        let server = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let events = SharedEventLog::default();
        let mut lifecycle = WindowsLifecycle::with_event_log(
            Arc::new(Mutex::new(None)),
            Some(Box::new(events.clone())),
        );

        let app = Arc::new(ServiceApp::new(Some(name.clone())));
        // Observed from inside the handler that serves the first request: the
        // transport must never see a Stopped host, even if the client connects
        // before startup returned.
        let served_state: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let handler_state = Arc::clone(&served_state);
        let handler = move |app: &Arc<ServiceApp>, payload: &[u8], identity: &ClientIdentity| {
            let state = App::status(app.as_ref()).expect("status succeeds")["state"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            assert_eq!(
                state, "running",
                "the first served request must observe a Running ServiceHost"
            );
            *handler_state.lock().unwrap_or_else(PoisonError::into_inner) = Some(state);
            serve_request(app, payload, identity)
        };
        lifecycle
            .start_bound(Arc::clone(&app), server, None, handler)
            .expect("startup succeeds");
        assert!(events
            .records()
            .iter()
            .all(|record| record.event_id != SERVICE_STARTED_EVENT_ID));
        lifecycle.running();

        let status = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(
            status["state"],
            serde_json::json!("running"),
            "the ServiceHost must be Running, not Stopped"
        );
        let log = App::log_tail(app.as_ref(), 20).expect("log is readable");
        assert!(
            log["lines"]
                .as_array()
                .expect("lines")
                .iter()
                .any(|line| line
                    .as_str()
                    .is_some_and(|line| line.contains("service started"))),
            "startup must record the lifecycle transition: {log}"
        );

        // A real client reaches the running host over the pipe; if the
        // transport had started first, this answer would be "stopped".
        let mut client = WindowsPipeClient::connect_name_verified(&name, &sid)
            .expect("the owner connects to its own pipe");
        let frame = encode_frame(&status_request(41)).expect("frame fits");
        client.send_frame(&frame).expect("request is written");
        client.set_timeouts(Duration::from_secs(5), Duration::from_secs(5));
        let response = match client.recv_frame().expect("response frame") {
            RecvFrame::Frame(frame) => frame,
            other => panic!("expected a frame, got {other:?}"),
        };
        let payload = decode_frame(&response).expect("valid frame");
        let response = Response::from_json(std::str::from_utf8(payload).expect("UTF-8"))
            .expect("valid response");
        assert_eq!(
            response.result.expect("status succeeds")["state"],
            serde_json::json!("running")
        );
        assert_eq!(
            served_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_deref(),
            Some("running"),
            "the handler must have served the request while the host was Running"
        );
        drop(client);

        assert!(events
            .records()
            .iter()
            .any(|record| record.event_id == SERVICE_STARTED_EVENT_ID));

        // SCM pause/resume are legal only on a Running host; the old wiring
        // reached this point with ServiceHost still Stopped and both failed.
        lifecycle.pause().expect("pause works on the Running host");
        assert_eq!(
            App::status(app.as_ref()).expect("status succeeds")["state"],
            serde_json::json!("paused")
        );
        lifecycle.resume().expect("resume returns to Running");
        assert_eq!(
            App::status(app.as_ref()).expect("status succeeds")["state"],
            serde_json::json!("running")
        );

        lifecycle.stop().expect("service stops");
        assert!(events
            .records()
            .iter()
            .any(|record| record.event_id == SERVICE_STOPPED_EVENT_ID));
    }

    /// The production wiring uses run_until: the stop predicate is evaluated
    /// only after the response frame is written, so the client receives the
    /// shutdown acknowledgement before the accept loop stops.
    #[test]
    fn shutdown_ack_is_written_before_the_bound_server_stops() {
        let sid = current_user_sid().expect("current user SID");
        let endpoint = LocalEndpoint::new(sid.clone()).expect("valid endpoint");
        let name = unique_name(&sid);
        let server = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let app = Arc::new(ServiceApp::new(Some(name.clone())));
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        // A non-admin test process cannot pass the real authorization gate, so
        // this handler injects Administrator authority; the ordering under test
        // is still the production start_bound/run_until path.
        let handler = |app: &Arc<ServiceApp>, payload: &[u8], _identity: &ClientIdentity| {
            dispatch_payload_for(app.as_ref(), payload, Authority::Administrator)
        };
        lifecycle
            .start_bound(Arc::clone(&app), server, None, handler)
            .expect("startup succeeds");

        let mut client = WindowsPipeClient::connect_name_verified(&name, &sid)
            .expect("the owner connects to its own pipe");
        let frame = encode_frame(
            format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":42,"command":"shutdown"}}"#)
                .as_bytes(),
        )
        .expect("frame fits");
        client.send_frame(&frame).expect("request is written");
        client.set_timeouts(Duration::from_secs(5), Duration::from_secs(5));
        let response = match client.recv_frame().expect("response frame") {
            RecvFrame::Frame(frame) => frame,
            other => panic!("expected a frame, got {other:?}"),
        };
        let payload = decode_frame(&response).expect("valid frame");
        let response = Response::from_json(std::str::from_utf8(payload).expect("UTF-8"))
            .expect("valid response");
        assert_eq!(
            response.result.expect("shutdown succeeds")["status"],
            serde_json::json!("shutdown_requested")
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !lifecycle
            .thread
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            lifecycle
                .thread
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished),
            "the server must stop only after the acknowledgement is written"
        );
    }

    /// Open non-fatal control surface for lifecycle-order tests.
    #[derive(Debug)]
    struct LiveStatus;

    impl DataPathStatus for LiveStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            true
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            None
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }
    }

    #[derive(Debug)]
    struct LiveOwner;

    impl DataPathOwner for LiveOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            Arc::new(LiveStatus)
        }

        fn stop(&mut self) {}
    }

    #[test]
    fn late_startup_rolls_back_before_ipc_after_timeout() {
        let sid = current_user_sid().unwrap();
        let endpoint = LocalEndpoint::new(sid.clone()).unwrap();
        let name = unique_name(&sid);
        let server =
            PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES).unwrap();
        let app = Arc::new(ServiceApp::new(Some(name)));
        let worker_app = app.clone();
        let (release, barrier) = std::sync::mpsc::channel();
        let (sent, received) = std::sync::mpsc::channel();
        let result = supervise_startup(
            Duration::from_millis(100),
            &mut || {},
            move |done, cancelled| {
                let mut worker = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
                worker.cancelled = cancelled;
                let result = worker.start_bound_with_data_path(
                    worker_app,
                    server,
                    None,
                    || Ok(None),
                    serve_request,
                    &mut || {
                        done();
                        barrier.recv_timeout(Duration::from_secs(3)).unwrap();
                    },
                );
                sent.send((result.is_err(), worker.thread.is_none()))
                    .unwrap();
                Ok(())
            },
        );
        release.send(()).unwrap();
        assert_eq!(result.unwrap_err(), "service transition timed out");
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            (true, true)
        );
        assert!(app.shutdown_requested());
        assert_eq!(
            App::status(app.as_ref()).unwrap()["state"],
            serde_json::json!("stopped")
        );
    }

    #[test]
    fn stalled_worker_gets_no_periodic_progress_and_releases_the_waiter() {
        let (release, stalled) = std::sync::mpsc::channel::<()>();
        let mut steps = 0;
        let result = supervise_transition(
            Duration::from_millis(100),
            &mut || steps += 1,
            move |done| {
                done();
                let _ = stalled.recv();
                Ok(())
            },
        );
        drop(release);
        assert_eq!(steps, 1);
        assert_eq!(result.unwrap_err(), "service transition timed out");
    }

    #[test]
    fn stop_closes_the_data_path_before_joining_ipc() {
        let sid = current_user_sid().expect("current user SID");
        let endpoint = LocalEndpoint::new(sid.clone()).expect("valid endpoint");
        let name = unique_name(&sid);
        let server = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let app = Arc::new(ServiceApp::new(Some(name.clone())));
        app.attach_owned_data_path(Box::new(LiveOwner))
            .expect("data path attaches");
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        lifecycle
            .start_bound(app.clone(), server, None, serve_request)
            .expect("startup succeeds");

        let mut steps = 0;
        lifecycle
            .stop_with_progress(false, &mut || steps += 1)
            .expect("service stops");
        assert_eq!(steps, 2, "data path and IPC thread both finished");

        let tail = App::log_tail(app.as_ref(), 100).expect("log is readable");
        let lines: Vec<&str> = tail["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .filter_map(|line| line.as_str())
            .collect();
        let data = lines
            .iter()
            .position(|line| line.contains("data path stopped"))
            .unwrap_or_else(|| panic!("missing data path stop: {lines:?}"));
        let ipc = lines
            .iter()
            .position(|line| line.contains("IPC server thread stopped"))
            .unwrap_or_else(|| panic!("missing IPC thread stop: {lines:?}"));
        assert!(
            data < ipc,
            "data path must close before IPC join, got {lines:?}"
        );
    }

    #[test]
    fn the_data_path_starts_before_the_host_is_running() {
        let sid = current_user_sid().expect("current user SID");
        let endpoint = LocalEndpoint::new(sid.clone()).expect("valid endpoint");
        let name = unique_name(&sid);
        let server = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let app = Arc::new(ServiceApp::new(Some(name.clone())));
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);

        let observed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let start_app = Arc::clone(&app);
        let start_observed = Arc::clone(&observed);
        let start = move || -> DataPathStart {
            let state = App::status(start_app.as_ref()).expect("status succeeds")["state"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            *start_observed
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(state);
            Ok(None)
        };
        let mut steps = 0;
        lifecycle
            .start_bound_with_data_path(
                app.clone(),
                server,
                None,
                start,
                serve_request,
                &mut || steps += 1,
            )
            .expect("startup succeeds");
        assert_eq!(steps, 1);

        assert_eq!(
            observed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_deref(),
            Some("stopped"),
            "the data path must start before the host reports Running"
        );
        assert_eq!(
            App::status(app.as_ref()).expect("status succeeds")["state"],
            serde_json::json!("running")
        );

        lifecycle.stop().expect("service stops");
    }

    #[test]
    fn a_data_path_start_failure_never_publishes_running_or_keeps_the_pipe() {
        let sid = current_user_sid().expect("current user SID");
        let endpoint = LocalEndpoint::new(sid.clone()).expect("valid endpoint");
        let name = unique_name(&sid);
        let server = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let app = Arc::new(ServiceApp::new(Some(name.clone())));
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);

        let start = || -> DataPathStart { Err("fake data path start failure".to_owned()) };
        let error = lifecycle
            .start_bound_with_data_path(app.clone(), server, None, start, serve_request, &mut || {})
            .expect_err("a data path start failure must fail the service start");
        assert!(
            error.contains("fake data path start failure"),
            "the data path error must be surfaced: {error}"
        );

        let status = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(status["state"], serde_json::json!("stopped"));
        assert_eq!(status["pipeline"], serde_json::json!("not_attached"));
        assert_eq!(status["windivert"], serde_json::json!("not_loaded"));
        assert_eq!(status["applied"], serde_json::json!(false));
        assert!(lifecycle.thread.is_none(), "no IPC thread is started");
        assert!(lifecycle.app.is_none(), "the host is not published");

        // The failed start dropped its server and left the pipe name free.
        let rebound = PipeServer::bind_with_name(&name, endpoint.acl(), DEFAULT_MAX_INSTANCES);
        assert!(rebound.is_ok(), "the failed start must release the pipe");
    }

    /// Fatal control surface whose failed flag can flip after attachment.
    #[derive(Debug)]
    struct FatalStatus {
        failed: Arc<AtomicBool>,
    }

    impl DataPathStatus for FatalStatus {
        fn is_failed(&self) -> bool {
            self.failed.load(Ordering::SeqCst)
        }

        fn is_open(&self) -> bool {
            !self.is_failed()
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            self.is_failed().then_some(CloseOutcome::Failed)
        }

        fn pause(&self) -> Result<(), String> {
            if self.is_failed() {
                Err("the data path is fatally degraded".to_owned())
            } else {
                Ok(())
            }
        }

        fn resume(&self) -> Result<(), String> {
            self.pause()
        }

        fn close(&self) -> CloseOutcome {
            if self.is_failed() {
                CloseOutcome::Failed
            } else {
                CloseOutcome::Closed
            }
        }
    }

    /// Fake owner: the same failed flag drives status and stop.
    #[derive(Debug)]
    struct FatalOwner {
        failed: Arc<AtomicBool>,
    }

    impl DataPathOwner for FatalOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            Arc::new(FatalStatus {
                failed: Arc::clone(&self.failed),
            })
        }

        fn stop(&mut self) {
            self.failed.store(true, Ordering::SeqCst);
        }
    }

    /// Control surface that closes itself without recording an outcome.
    #[derive(Debug)]
    struct SelfClosedStatus {
        open: Arc<AtomicBool>,
        outcome: Mutex<Option<CloseOutcome>>,
    }

    impl DataPathStatus for SelfClosedStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            *self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            if !self.open.swap(false, Ordering::SeqCst) {
                // The watchdog already closed it without recording an outcome.
                // The real adapter records AlreadyClosed on the late close.
                if outcome.is_none() {
                    *outcome = Some(CloseOutcome::AlreadyClosed);
                }
                return CloseOutcome::AlreadyClosed;
            }
            *outcome = Some(CloseOutcome::Closed);
            CloseOutcome::Closed
        }
    }

    #[derive(Debug)]
    struct SelfClosedOwner {
        status: Arc<SelfClosedStatus>,
    }

    impl DataPathOwner for SelfClosedOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.status.clone()
        }

        fn stop(&mut self) {
            self.status.close();
        }
    }

    fn lifecycle_with_self_closed_handle(
    ) -> (WindowsLifecycle, Arc<ServiceApp>, Arc<SelfClosedStatus>) {
        let status = Arc::new(SelfClosedStatus {
            open: Arc::new(AtomicBool::new(true)),
            outcome: Mutex::new(None),
        });
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(SelfClosedOwner {
            status: Arc::clone(&status),
        }))
        .expect("data path attaches");
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        lifecycle.app = Some(Arc::clone(&app));
        (lifecycle, app, status)
    }

    /// A normal close can land between the two status reads.
    #[derive(Debug)]
    struct RacyCloseStatus {
        open: Arc<AtomicBool>,
        outcome_reads: Arc<AtomicUsize>,
    }

    impl DataPathStatus for RacyCloseStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            if self.outcome_reads.fetch_add(1, Ordering::SeqCst) == 0 {
                None
            } else {
                Some(CloseOutcome::Closed)
            }
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }
    }

    #[derive(Debug)]
    struct RacyCloseOwner {
        status: Arc<RacyCloseStatus>,
    }

    impl DataPathOwner for RacyCloseOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.status.clone()
        }

        fn stop(&mut self) {}
    }

    /// is_closing flips true only after the first status read.
    #[derive(Debug)]
    struct RacyClosingStatus {
        closing_reads: Arc<AtomicUsize>,
    }

    impl DataPathStatus for RacyClosingStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            false
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            None
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            CloseOutcome::AlreadyClosed
        }

        fn is_closing(&self) -> bool {
            self.closing_reads.fetch_add(1, Ordering::SeqCst) > 0
        }
    }

    #[derive(Debug)]
    struct RacyClosingOwner {
        status: Arc<RacyClosingStatus>,
    }

    impl DataPathOwner for RacyClosingOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.status.clone()
        }

        fn stop(&mut self) {}
    }

    #[test]
    fn a_close_starting_between_reads_is_reported_as_closing() {
        let status = Arc::new(RacyClosingStatus {
            closing_reads: Arc::new(AtomicUsize::new(0)),
        });
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(RacyClosingOwner {
            status: Arc::clone(&status),
        }))
        .expect("data path attaches");

        assert!(
            !app.data_path_failed(),
            "a close that started between reads must not be fatal"
        );
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("closing"));
        assert_eq!(snapshot["fatal"], serde_json::json!(false));
    }

    #[test]
    fn a_normal_close_between_status_reads_is_not_fatal() {
        let status = Arc::new(RacyCloseStatus {
            open: Arc::new(AtomicBool::new(false)),
            outcome_reads: Arc::new(AtomicUsize::new(0)),
        });
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(RacyCloseOwner {
            status: Arc::clone(&status),
        }))
        .expect("data path attaches");

        assert!(
            !app.data_path_failed(),
            "a Closed outcome recorded between reads must not look fatal"
        );
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("stopped"));
        assert_eq!(snapshot["fatal"], serde_json::json!(false));
    }

    #[test]
    fn a_self_closed_handle_without_an_outcome_is_fatal() {
        let (lifecycle, app, status) = lifecycle_with_self_closed_handle();
        assert!(!app.data_path_failed());

        // A watchdog can close the adapter before cleanup records an outcome.
        status.open.store(false, Ordering::SeqCst);
        assert!(
            app.data_path_failed(),
            "closed-without-outcome must use the same fatal predicate as status"
        );
        assert!(
            lifecycle.shutdown_requested(),
            "the SCM loop must stop a self-closed data path"
        );
        assert!(
            app.service_start().is_err(),
            "startup must refuse a self-closed data path"
        );
        assert!(
            app.service_stop().is_err(),
            "stop must surface the fatal self-close"
        );
        assert_eq!(
            status.close_outcome(),
            Some(CloseOutcome::AlreadyClosed),
            "the late close must record AlreadyClosed like the real adapter"
        );
    }

    #[test]
    fn a_self_closed_handle_never_reports_stopped_zero() {
        let (lifecycle, app, status) = lifecycle_with_self_closed_handle();
        status.open.store(false, Ordering::SeqCst);
        let mut driver = LifecycleDriver::new(
            RecordingReporter::default(),
            FatalLoopLifecycle { inner: lifecycle },
        );
        driver.begin().expect("local start succeeds");
        let outcome = shutdown_iteration(&mut driver);
        assert!(matches!(outcome, Err(ServiceRunError::Lifecycle(_))));
        let statuses = &driver.reporter().statuses;
        assert!(
            !statuses
                .iter()
                .any(|status| status.state == RuntimeState::Stopped && status.exit_code == 0),
            "a self-closed handle must not publish Stopped(0): {statuses:?}"
        );
        assert_eq!(status.close_outcome(), Some(CloseOutcome::AlreadyClosed));
        assert!(app.data_path_failed());
    }

    /// The adapter closed itself and the state machine recorded AlreadyClosed.
    #[derive(Debug)]
    struct AlreadyClosedStatus;

    impl DataPathStatus for AlreadyClosedStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            false
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            Some(CloseOutcome::AlreadyClosed)
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            CloseOutcome::AlreadyClosed
        }

        fn is_self_closed(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct AlreadyClosedOwner;

    impl DataPathOwner for AlreadyClosedOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            Arc::new(AlreadyClosedStatus)
        }

        fn stop(&mut self) {}
    }

    fn lifecycle_with_already_closed(
    ) -> (WindowsLifecycle, Arc<ServiceApp>, Arc<dyn DataPathStatus>) {
        let status: Arc<dyn DataPathStatus> = Arc::new(AlreadyClosedStatus);
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(AlreadyClosedOwner))
            .expect("data path attaches");
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        lifecycle.app = Some(Arc::clone(&app));
        (lifecycle, app, status)
    }

    #[test]
    fn worker_exit_between_polls_gets_one_tick_to_finish_before_shutdown() {
        struct ExitingOwner {
            finished: Arc<AtomicBool>,
            failed: Arc<AtomicBool>,
        }
        impl DataPathOwner for ExitingOwner {
            fn status(&self) -> Arc<dyn DataPathStatus> {
                if self.failed.load(Ordering::SeqCst) {
                    Arc::new(AlreadyClosedStatus)
                } else {
                    Arc::new(LiveStatus)
                }
            }
            fn worker_finished(&self) -> Option<bool> {
                Some(self.finished.load(Ordering::SeqCst))
            }
            fn restart(&mut self, cancelled: &dyn Fn() -> bool) -> Result<bool, String> {
                assert!(!cancelled());
                self.failed.store(false, Ordering::SeqCst);
                self.finished.store(false, Ordering::SeqCst);
                Ok(true)
            }
            fn stop(&mut self) {}
        }
        for exits in [false, true] {
            let finished = Arc::new(AtomicBool::new(false));
            let failed = Arc::new(AtomicBool::new(true));
            let app = Arc::new(ServiceApp::new(None));
            app.attach_owned_data_path(Box::new(ExitingOwner {
                finished: finished.clone(),
                failed: failed.clone(),
            }))
            .unwrap();
            let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
            lifecycle.app = Some(app.clone());
            lifecycle.check_worker(&|| false);
            assert!(!lifecycle.shutdown_requested());
            assert!(failed.load(Ordering::SeqCst));
            finished.store(exits, Ordering::SeqCst);
            lifecycle.check_worker(&|| false);
            assert_eq!(lifecycle.shutdown_requested(), !exits);
            assert_eq!(app.data_path_failed(), !exits);
            assert_eq!(failed.load(Ordering::SeqCst), !exits);
        }
    }

    #[test]
    fn an_already_closed_first_outcome_is_a_fatal_self_close() {
        let (lifecycle, app, status) = lifecycle_with_already_closed();
        assert!(app.data_path_failed());
        assert!(lifecycle.shutdown_requested());
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("failed"));
        assert_eq!(snapshot["fatal"], serde_json::json!(true));
        assert!(status.is_self_closed());
        assert!(
            app.service_stop().is_err(),
            "AlreadyClosed without a prior normal close is fatal"
        );
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("failed"));
        assert_eq!(
            snapshot["windivert"],
            serde_json::json!("released"),
            "the loader is released for a non-Failed self-close"
        );
    }

    #[test]
    fn an_already_closed_self_close_never_reports_stopped_zero() {
        let (lifecycle, app, _status) = lifecycle_with_already_closed();
        let mut driver = LifecycleDriver::new(
            RecordingReporter::default(),
            FatalLoopLifecycle { inner: lifecycle },
        );
        driver.begin().expect("local start succeeds");
        let outcome = shutdown_iteration(&mut driver);
        assert!(matches!(outcome, Err(ServiceRunError::Lifecycle(_))));
        let statuses = &driver.reporter().statuses;
        assert!(
            !statuses
                .iter()
                .any(|status| status.state == RuntimeState::Stopped && status.exit_code == 0),
            "a self-closed adapter must not publish Stopped(0): {statuses:?}"
        );
        assert!(app.data_path_failed());
    }

    /// A normal close is in progress: open is false, but no outcome yet.
    #[derive(Debug)]
    struct ClosingStatus {
        open_checks: std::sync::atomic::AtomicUsize,
        open: AtomicBool,
        closing: AtomicBool,
        outcome: Mutex<Option<CloseOutcome>>,
    }

    impl DataPathStatus for ClosingStatus {
        fn is_failed(&self) -> bool {
            false
        }

        fn is_open(&self) -> bool {
            self.open_checks.fetch_add(1, Ordering::SeqCst);
            self.open.load(Ordering::SeqCst)
        }

        fn is_paused(&self) -> bool {
            false
        }

        fn close_outcome(&self) -> Option<CloseOutcome> {
            *self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn pause(&self) -> Result<(), String> {
            Ok(())
        }

        fn resume(&self) -> Result<(), String> {
            Ok(())
        }

        fn close(&self) -> CloseOutcome {
            let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
            if outcome.is_some() {
                return CloseOutcome::AlreadyClosed;
            }
            self.open.store(false, Ordering::SeqCst);
            self.closing.store(false, Ordering::SeqCst);
            *outcome = Some(CloseOutcome::Closed);
            CloseOutcome::Closed
        }

        fn is_closing(&self) -> bool {
            self.closing.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug)]
    struct ClosingOwner {
        status: Arc<ClosingStatus>,
    }

    impl DataPathOwner for ClosingOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.status.clone()
        }

        fn stop(&mut self) {
            self.status.close();
        }
    }

    fn lifecycle_with_closing_status() -> (WindowsLifecycle, Arc<ServiceApp>, Arc<ClosingStatus>) {
        let status = Arc::new(ClosingStatus {
            open_checks: std::sync::atomic::AtomicUsize::new(0),
            open: AtomicBool::new(true),
            closing: AtomicBool::new(false),
            outcome: Mutex::new(None),
        });
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(ClosingOwner {
            status: Arc::clone(&status),
        }))
        .expect("data path attaches");
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        lifecycle.app = Some(Arc::clone(&app));
        (lifecycle, app, status)
    }

    #[test]
    fn a_normal_close_in_progress_is_not_fatal_and_stops_normally() {
        let (lifecycle, app, status) = lifecycle_with_closing_status();
        status.open.store(false, Ordering::SeqCst);
        status.closing.store(true, Ordering::SeqCst);

        assert!(!app.data_path_failed());
        assert!(!lifecycle.shutdown_requested());
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("closing"));
        assert_eq!(snapshot["fatal"], serde_json::json!(false));

        status.closing.store(false, Ordering::SeqCst);
        *status
            .outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(CloseOutcome::Closed);
        assert!(!app.data_path_failed());

        let mut driver = LifecycleDriver::new(
            RecordingReporter::default(),
            FatalLoopLifecycle { inner: lifecycle },
        );
        driver.begin().expect("local start succeeds");
        let outcome = driver.handle(ControlEvent::Shutdown);
        assert!(outcome.is_ok(), "a normal close must stop successfully");
        assert!(
            driver
                .reporter()
                .statuses
                .iter()
                .any(|status| status.state == RuntimeState::Stopped && status.exit_code == 0),
            "a normal close must publish Stopped(0)"
        );
    }

    #[test]
    fn a_closed_handle_without_closing_or_outcome_is_fatal() {
        let (lifecycle, app, status) = lifecycle_with_closing_status();
        status.open.store(false, Ordering::SeqCst);
        status.closing.store(false, Ordering::SeqCst);
        assert!(app.data_path_failed());
        assert!(lifecycle.shutdown_requested());
        let snapshot = App::status(app.as_ref()).expect("status succeeds");
        assert_eq!(snapshot["pipeline"], serde_json::json!("unknown"));
        assert_eq!(
            snapshot["fatal"],
            serde_json::json!(true),
            "stable closed+no-outcome+not-closing must be fatal"
        );
    }

    fn lifecycle_with_fatal_flag(
        failed: Arc<AtomicBool>,
        events: Option<SharedEventLog>,
    ) -> (WindowsLifecycle, Arc<ServiceApp>) {
        let app = Arc::new(ServiceApp::new(None));
        app.attach_owned_data_path(Box::new(FatalOwner {
            failed: Arc::clone(&failed),
        }))
        .expect("data path attaches");
        let event_log = events.map(|events| Box::new(events) as Box<dyn EventLogSink>);
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), event_log);
        lifecycle.app = Some(Arc::clone(&app));
        (lifecycle, app)
    }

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

    /// Wraps the real WindowsLifecycle but keeps start local, so the test does
    /// not touch SCM. Everything after start, including shutdown, is the
    /// production path.
    struct FatalLoopLifecycle {
        inner: WindowsLifecycle,
    }

    impl Lifecycle for FatalLoopLifecycle {
        fn check_network(&mut self, reason: service::NetworkEvent) {
            self.inner.check_network(reason);
        }

        fn start(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn stop(&mut self) -> Result<(), String> {
            self.inner.stop()
        }

        fn shutdown(&mut self) -> Result<(), String> {
            self.inner.shutdown()
        }

        fn pause(&mut self) -> Result<(), String> {
            self.inner.pause()
        }

        fn resume(&mut self) -> Result<(), String> {
            self.inner.resume()
        }

        fn shutdown_requested(&self) -> bool {
            self.inner.shutdown_requested()
        }

        fn terminal_stop_code(&self) -> Option<u32> {
            self.inner.terminal_stop_code()
        }
    }

    #[test]
    fn burst_of_network_events_runs_one_check() {
        let (inner, app, status) = lifecycle_with_closing_status();
        let mut driver =
            LifecycleDriver::new(RecordingReporter::default(), FatalLoopLifecycle { inner });
        driver.begin().unwrap();
        status.open_checks.store(0, Ordering::SeqCst);
        let events = service::NetworkEvents::default();
        let start = std::time::Instant::now();
        for i in 0..20 {
            let now = start + Duration::from_millis(50 * i);
            events.signal(service::NetworkEvent::NetworkChanged, now);
            driver.poll_network(&events, now);
        }
        driver.poll_network(&events, start + Duration::from_millis(2949));
        assert_eq!(status.open_checks.load(Ordering::SeqCst), 0);
        driver.poll_network(&events, start + Duration::from_millis(2950));
        assert_eq!(status.open_checks.load(Ordering::SeqCst), 1);
        driver.poll_network(&events, start + Duration::from_secs(12));
        assert_eq!(status.open_checks.load(Ordering::SeqCst), 1);
        assert!(status.is_open());
        assert_eq!(status.close_outcome(), None);
        assert!(!app.shutdown_requested());
        assert_eq!(driver.state(), RuntimeState::Running);
    }

    /// One serve_with_control iteration: a shutdown request is handled as
    /// Shutdown, and an Err outcome breaks the loop and terminates the process.
    fn shutdown_iteration<L: Lifecycle>(
        driver: &mut LifecycleDriver<RecordingReporter, L>,
    ) -> Result<(), ServiceRunError> {
        if driver.shutdown_requested() {
            driver.handle(ControlEvent::Shutdown)
        } else {
            Ok(())
        }
    }

    #[test]
    fn runtime_failure_is_not_reported_as_a_startup_failure() {
        assert_eq!(failure_phase(false), FailurePhase::Startup);
        assert_eq!(failure_phase(true), FailurePhase::Runtime);
        assert!(
            failure_message(FailurePhase::Startup, "boom").starts_with("startup failed:"),
            "a pre-Running failure keeps the startup wording"
        );
        assert!(
            failure_message(FailurePhase::Runtime, "boom").starts_with("runtime failure:"),
            "a post-Running failure must not be logged as a startup failure"
        );
    }

    #[test]
    fn shutdown_requested_becomes_true_when_the_data_path_is_fatal() {
        let failed = Arc::new(AtomicBool::new(false));
        let (lifecycle, app) = lifecycle_with_fatal_flag(Arc::clone(&failed), None);

        assert!(
            !lifecycle.shutdown_requested(),
            "a healthy data path must not request shutdown"
        );
        failed.store(true, Ordering::SeqCst);
        assert!(
            lifecycle.shutdown_requested(),
            "a fatal data path must request shutdown"
        );
        assert!(app.data_path_failed());
    }

    #[test]
    fn a_fatal_data_path_ends_the_service_loop_without_stopped_zero() {
        let events = SharedEventLog::default();
        let failed = Arc::new(AtomicBool::new(true));
        let (lifecycle, app) = lifecycle_with_fatal_flag(Arc::clone(&failed), Some(events.clone()));
        let mut driver = LifecycleDriver::new(
            RecordingReporter::default(),
            FatalLoopLifecycle { inner: lifecycle },
        );

        driver.begin().expect("local start succeeds");
        assert!(
            driver.shutdown_requested(),
            "the SCM loop must see the fatal data path"
        );

        // This is the serve_with_control branch: a shutdown request is handled
        // as Shutdown, and an Err outcome breaks the loop and terminates the
        // process. No receiver/SCM is needed here.
        let outcome = shutdown_iteration(&mut driver);

        assert!(
            matches!(outcome, Err(ServiceRunError::Lifecycle(_))),
            "the loop must terminate with a lifecycle error"
        );
        assert_eq!(
            driver.state(),
            RuntimeState::Stopped,
            "a terminal data-path failure must publish Stopped"
        );
        let statuses = &driver.reporter().statuses;
        assert!(
            statuses
                .iter()
                .any(|status| { status.state == RuntimeState::Stopped && status.exit_code != 0 }),
            "SCM must receive a non-zero Stopped status: {statuses:?}"
        );
        assert!(
            !statuses
                .iter()
                .any(|status| status.state == RuntimeState::Stopped && status.exit_code == 0),
            "SCM must not receive a normal Stopped(0): {statuses:?}"
        );
        assert!(
            statuses
                .iter()
                .any(|status| status.state == RuntimeState::StopPending),
            "the shutdown request must still enter StopPending: {statuses:?}"
        );
        assert!(
            !events
                .records()
                .iter()
                .any(|record| record.event_id == SERVICE_STOPPED_EVENT_ID),
            "a fatal shutdown must not log a normal service-stopped event"
        );
        assert!(app.data_path_failed());
    }

    #[test]
    fn started_service_drop_signals_and_joins_vpn_thread() {
        let app = Arc::new(ServiceApp::new(None));
        let signal = app.shutdown_signal();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);
        let vpn_handle = thread::spawn(move || {
            while !signal.is_requested() {
                thread::sleep(Duration::from_millis(5));
            }
            thread::sleep(Duration::from_millis(15));
            worker_finished.store(true, Ordering::SeqCst);
        });
        let started = StartedService {
            app: Some(Arc::clone(&app)),
            stop: None,
            thread: None,
            pin_thread: Arc::new(Mutex::new(None)),
            learned_thread: Arc::new(Mutex::new(None)),
            vpn_thread: Arc::new(Mutex::new(Some(vpn_handle))),
        };
        drop(started);
        assert!(app.shutdown_signal().is_requested());
        assert!(
            finished.load(Ordering::SeqCst),
            "StartedService::drop must join vpn_thread before returning"
        );
    }

    #[test]
    fn stop_with_progress_joins_vpn_thread_before_returning() {
        let app = Arc::new(ServiceApp::new(None));
        app.service_start().expect("service starts");
        let signal = app.shutdown_signal();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);
        let vpn_handle = thread::spawn(move || {
            while !signal.is_requested() {
                thread::sleep(Duration::from_millis(5));
            }
            thread::sleep(Duration::from_millis(15));
            worker_finished.store(true, Ordering::SeqCst);
        });
        let mut lifecycle = WindowsLifecycle::with_event_log(Arc::new(Mutex::new(None)), None);
        lifecycle.app = Some(Arc::clone(&app));
        *lifecycle.vpn_thread.lock().unwrap() = Some(vpn_handle);

        let mut progress_steps = 0_usize;
        lifecycle
            .stop_with_progress(false, &mut || progress_steps += 1)
            .expect("stop succeeds");
        assert!(app.shutdown_signal().is_requested());
        assert!(
            finished.load(Ordering::SeqCst),
            "stop_with_progress must join vpn_thread inside supervise_transition"
        );
        assert!(
            lifecycle.vpn_thread.lock().unwrap().is_none(),
            "vpn_thread handle must be taken"
        );
        assert!(
            progress_steps >= 2,
            "joining vpn_thread must report progress before closing data path"
        );
    }
}
