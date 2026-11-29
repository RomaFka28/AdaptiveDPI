//! Точка входа Windows-службы AdaptiveDPI.
//!
//! Бинарник только обслуживает SCM, named pipe и Event Log. Он не загружает
//! WinDivert, не устанавливает и не удаляет службы и не открывает сетевых
//! сокетов. Запуск из консоли ожидаемо завершается ошибкой: служба создаётся
//! demand start установщиком.

use std::process::ExitCode;

#[cfg(windows)]
fn main() -> ExitCode {
    windows::main()
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("AdaptiveDPI service is a Windows-only binary");
    ExitCode::from(1)
}

#[cfg(windows)]
mod windows {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::{self, JoinHandle};

    use adpi_ipc::LocalEndpoint;
    use adpi_service::app::{dispatch_payload_for, Authority, MaintenanceControl, ServiceApp};
    use adpi_service::owner::{resolve_owner_sid, OWNER_SID_ENV, OWNER_SID_FILE};
    use adpi_win::eventlog::{
        log_ipc_failure, log_startup_failure, EventLevel, EventLogSink, WindowsEventLog,
        EVENT_SOURCE, SERVICE_ERROR_EVENT_ID, SERVICE_PAUSED_EVENT_ID, SERVICE_RESUMED_EVENT_ID,
        SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
    };
    use adpi_win::ipc_server::{
        current_user_sid, validate_owner_is_user_sid, PipeServer, PipeStopHandle,
        DEFAULT_MAX_INSTANCES,
    };
    use adpi_win::owner_file::{read_owner_sid, OwnerFilePolicy};
    use adpi_win::service::{self, ControlHandle, Lifecycle, ServiceRunError, SERVICE_NAME};

    pub(super) fn main() -> ExitCode {
        match service::start_dispatcher(SERVICE_NAME, service_body) {
            Ok(()) => ExitCode::SUCCESS,
            Err(ServiceRunError::NotStartedByScm) => {
                eprintln!(
                    "AdaptiveDPI service binary: start it through the Windows service manager (demand start)."
                );
                ExitCode::from(1)
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        }
    }

    /// The SCM loop owns the control handle from the moment the handler is
    /// registered. The lifecycle stores it here and attaches it to the App
    /// only after the fallible startup steps succeed.
    fn service_body() {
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

    /// Reads the installer file only when it exists; a present but untrusted
    /// file aborts startup instead of silently falling back to the process SID.
    fn configured_owner_sid() -> Result<Option<String>, String> {
        let Some(root) = std::env::var_os("ProgramData") else {
            return Ok(None);
        };
        let path = PathBuf::from(root).join("AdaptiveDPI").join(OWNER_SID_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("cannot inspect {}: {error}", path.display())),
            Ok(_) => read_owner_sid(&path, &OwnerFilePolicy::default())
                .map(Some)
                .map_err(|error| format!("{}: {error}", path.display())),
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

    /// SCM lifecycle поверх ServiceHost, IPC-сервера и Event Log.
    ///
    /// All fallible startup work (owner SID, pipe bind, IPC thread) runs inside
    /// Lifecycle::start, i.e. after the handler is registered and SCM already
    /// received StartPending. A failure is therefore reported as Stopped with
    /// an exit code instead of a silent process exit.
    struct WindowsLifecycle {
        control: Arc<Mutex<Option<ControlHandle>>>,
        app: Option<Arc<ServiceApp>>,
        stop: Option<PipeStopHandle>,
        thread: Option<JoinHandle<()>>,
        event_log: Option<WindowsEventLog>,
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
            let process_sid =
                current_user_sid().map_err(|error| format!("process SID: {error}"))?;
            let explicit = std::env::var(OWNER_SID_ENV).ok();
            let installer = configured_owner_sid()?;
            let owner_sid =
                resolve_owner_sid(explicit.as_deref(), installer.as_deref(), &process_sid)
                    .map_err(|error| format!("owner SID: {error}"))?;
            validate_owner_is_user_sid(&owner_sid)
                .map_err(|error| format!("owner SID: {error}"))?;

            let endpoint =
                LocalEndpoint::new(owner_sid).map_err(|error| format!("owner SID: {error}"))?;
            let server = PipeServer::bind_endpoint(&endpoint, DEFAULT_MAX_INSTANCES)
                .map_err(|error| format!("named pipe {}: {error}", endpoint.pipe_name()))?;

            let app = Arc::new(ServiceApp::new(Some(endpoint.pipe_name().to_owned())));
            let control = self
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .ok_or_else(|| "service control handle is missing".to_owned())?;
            app.attach_maintenance(Arc::new(ControlMaintenance { handle: control }));

            let stop = server.stop_handle();
            self.stop = Some(stop.clone());
            self.app = Some(Arc::clone(&app));

            let handler_app = Arc::clone(&app);
            let thread_app = Arc::clone(&app);
            let spawned = thread::Builder::new()
                .name("adpi-ipc-server".to_owned())
                .spawn(move || {
                    let result = server.run(move |payload, identity| {
                        handler_app.note_ipc_request();
                        let authority =
                            Authority::from_identity(identity.is_owner, identity.is_admin);
                        let response =
                            dispatch_payload_for(handler_app.as_ref(), payload, authority);
                        if handler_app.shutdown_requested() {
                            stop.request();
                        }
                        response
                    });
                    if let Err(error) = result {
                        thread_app.record(format!("IPC server stopped: {error}"));
                        if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
                            let _ =
                                log_ipc_failure(&mut log, &format!("IPC server stopped: {error}"));
                        }
                    }
                });
            match spawned {
                Ok(thread) => {
                    self.thread = Some(thread);
                    Ok(())
                }
                Err(error) => Err(format!("IPC server thread failed: {error}")),
            }
        }
    }

    impl Lifecycle for WindowsLifecycle {
        fn start(&mut self) -> Result<(), String> {
            match self.start_inner() {
                Ok(()) => {
                    self.event(
                        EventLevel::Information,
                        SERVICE_STARTED_EVENT_ID,
                        "service started",
                    );
                    Ok(())
                }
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
}
