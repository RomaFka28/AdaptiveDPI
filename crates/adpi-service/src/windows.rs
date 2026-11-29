//! Windows service binary wiring: SCM lifecycle, named pipe IPC и Event Log.
//!
//! Модуль компилируется только на Windows и содержит всё, что делает
//! сервисный бинарник после регистрации control handler: разрешение SID
//! владельца, привязку канала, запуск IPC-потока и запись жизненного цикла.
//!
//! Порядок запуска — контракт, а не деталь реализации:
//!
//! 1. `ServiceApp::service_start()` переводит `ServiceHost` в Running;
//! 2. только после этого стартует IPC-поток.
//!
//! SCM видит Running сразу после возврата `Lifecycle::start`, а pause/resume
//! допустимы только для Running-службы. Если IPC стартует раньше, клиент
//! видит остановленный `ServiceHost` при работающей для SCM службе, и
//! pause/resume падают. Поэтому старт хоста и старт транспорта — один
//! проверяемый шаг (`WindowsLifecycle::start_bound`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use adpi_config::{FileConfigStore, SystemClock};
use adpi_ipc::LocalEndpoint;
use adpi_win::eventlog::{
    log_ipc_failure, log_startup_failure, EventLevel, EventLogSink, WindowsEventLog, EVENT_SOURCE,
    SERVICE_ERROR_EVENT_ID, SERVICE_PAUSED_EVENT_ID, SERVICE_RESUMED_EVENT_ID,
    SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
};
use adpi_win::ipc_server::{
    current_user_sid, ClientIdentity, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES,
};
use adpi_win::service::{self, ControlHandle, Lifecycle, SERVICE_NAME};

use crate::app::{dispatch_payload_for, Authority, MaintenanceControl, ServiceApp};
use crate::owner::{resolve_validated_owner_sid, OWNER_SID_ENV};

/// Тело сервиса, которое передаётся в `StartServiceCtrlDispatcherW`.
///
/// Control handle живёт в SCM-цикле с момента регистрации handler и
/// прикрепляется к `ServiceApp` только после успешных fallible-шагов старта.
pub fn service_body() {
    let control: Arc<Mutex<Option<ControlHandle>>> = Arc::new(Mutex::new(None));
    let lifecycle = WindowsLifecycle::new(Arc::clone(&control));

    if let Err(error) = service::serve_with_control(SERVICE_NAME, lifecycle, move |handle| {
        *control.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
    }) {
        eprintln!("AdaptiveDPI service failed: {error}");
        if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
            let _ = log_startup_failure(&mut log, &format!("startup failed: {error}"));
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
    event_log: Option<Box<dyn EventLogSink>>,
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
            event_log,
        }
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

    fn stop_server(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.request();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    fn start_inner(&mut self) -> Result<(), String> {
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
        let config_store = Arc::new(
            FileConfigStore::open(data_dir, Arc::new(SystemClock::new()))
                .map_err(|error| format!("configuration store: {error}"))?,
        );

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
        let app = Arc::new(
            ServiceApp::new(Some(endpoint.pipe_name().to_owned()))
                .with_config_store(config_store)
                .with_log_dir(adpi_win::audit::default_log_directory()),
        );
        self.start_bound(
            app,
            server,
            Some(Arc::new(ControlMaintenance { handle: control })),
            serve_request,
        )
    }

    /// Привязывает запущенный хост к уже созданному каналу и стартует IPC.
    ///
    /// Это единственный путь, которым сервисный бинарник запускает транспорт,
    /// поэтому тест вызывает его же: состояние Running и запись в лог
    /// проверяются на production-коде, а не на копии. `handler` — та же
    /// `serve_request`, которой пользуется бинарник; тест оборачивает её,
    /// чтобы наблюдать состояние хоста изнутри обработки первого запроса.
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
        if let Some(control) = maintenance {
            app.attach_maintenance(control);
        }
        // C-1: SCM reports Running as soon as `Lifecycle::start` returns, so the
        // host must be Running before the transport can accept a client.
        // Starting IPC first leaves ServiceHost in Stopped while SCM allows
        // pause/resume, and both transitions fail.
        app.service_start()
            .map_err(|error| format!("service state: {error}"))?;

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
            });
        match spawned {
            Ok(thread) => {
                self.stop = Some(stop);
                self.thread = Some(thread);
                self.app = Some(app);
                self.event(
                    EventLevel::Information,
                    SERVICE_STARTED_EVENT_ID,
                    "service started",
                );
                Ok(())
            }
            Err(error) => {
                let _ = app.service_stop();
                Err(format!("IPC server thread failed: {error}"))
            }
        }
    }
}

impl Lifecycle for WindowsLifecycle {
    fn start(&mut self) -> Result<(), String> {
        match self.start_inner() {
            Ok(()) => Ok(()),
            Err(message) => self.fail(format!("service start failed: {message}")),
        }
    }

    fn stop(&mut self) -> Result<(), String> {
        self.stop_server();
        self.app()?
            .service_stop()
            .map_err(|error| error.to_string())?;
        self.event(
            EventLevel::Information,
            SERVICE_STOPPED_EVENT_ID,
            "service stopped",
        );
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.stop_server();
        self.app()?
            .service_shutdown()
            .map_err(|error| error.to_string())?;
        self.event(
            EventLevel::Information,
            SERVICE_STOPPED_EVENT_ID,
            "service shutdown",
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

    fn shutdown_requested(&self) -> bool {
        self.app
            .as_ref()
            .is_some_and(|app| app.shutdown_requested())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use adpi_ipc::{decode_frame, encode_frame, RecvFrame, Response, PROTOCOL_VERSION};
    use adpi_win::eventlog::EventRecord;
    use adpi_win::ipc_server::WindowsPipeClient;

    use crate::app::App;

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
}
