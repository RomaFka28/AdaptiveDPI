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
    use std::sync::Arc;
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
        current_user_sid, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES,
    };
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

    fn service_body() {
        if let Err(error) = run() {
            eprintln!("AdaptiveDPI service failed: {error}");
            if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
                let _ = log_startup_failure(&mut log, &format!("startup failed: {error}"));
            }
        }
    }

    fn run() -> Result<(), Box<dyn std::error::Error>> {
        let process_sid = current_user_sid()?;
        let explicit = std::env::var(OWNER_SID_ENV).ok();
        let installer_file = read_owner_sid_file();
        let owner_sid =
            resolve_owner_sid(explicit.as_deref(), installer_file.as_deref(), &process_sid)?;

        let endpoint = LocalEndpoint::new(owner_sid)?;
        let server = PipeServer::bind_endpoint(&endpoint, DEFAULT_MAX_INSTANCES)?;
        // log-tail читает тот же rolling-лог, в который пишет AuditLogger.
        let app = Arc::new(
            ServiceApp::new(Some(endpoint.pipe_name().to_owned()))
                .with_log_dir(adpi_win::audit::default_log_directory()),
        );
        let lifecycle = WindowsLifecycle::new(Arc::clone(&app), server);

        service::serve_with_control(SERVICE_NAME, lifecycle, move |control| {
            app.attach_maintenance(Arc::new(ControlMaintenance { handle: control }));
        })?;
        Ok(())
    }

    fn read_owner_sid_file() -> Option<String> {
        let root = std::env::var_os("ProgramData")?;
        let path = PathBuf::from(root).join("AdaptiveDPI").join(OWNER_SID_FILE);
        std::fs::read_to_string(path).ok()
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

    /// SCM lifecycle поверх `ServiceHost`, IPC-сервера и Event Log.
    struct WindowsLifecycle {
        app: Arc<ServiceApp>,
        server: Option<PipeServer>,
        stop: Option<PipeStopHandle>,
        thread: Option<JoinHandle<()>>,
        event_log: Option<WindowsEventLog>,
    }

    impl WindowsLifecycle {
        fn new(app: Arc<ServiceApp>, server: PipeServer) -> Self {
            let stop = server.stop_handle();
            let event_log = match WindowsEventLog::open_source(EVENT_SOURCE) {
                Ok(log) => Some(log),
                Err(error) => {
                    eprintln!("AdaptiveDPI Event Log source is unavailable: {error}");
                    None
                }
            };
            Self {
                app,
                server: Some(server),
                stop: Some(stop),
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

        fn stop_server(&mut self) {
            if let Some(stop) = self.stop.take() {
                stop.request();
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Lifecycle for WindowsLifecycle {
        fn start(&mut self) -> Result<(), String> {
            if let Err(error) = self.app.service_start() {
                return self.fail(format!("service start failed: {error}"));
            }

            let Some(server) = self.server.take() else {
                return self.fail("IPC server is already started");
            };
            let app = Arc::clone(&self.app);
            let handler_app = Arc::clone(&self.app);
            let handler_stop = match self.stop.clone() {
                Some(stop) => stop,
                None => return self.fail("IPC stop handle is missing"),
            };
            let spawned = thread::Builder::new()
                .name("adpi-ipc-server".to_owned())
                .spawn(move || {
                    let result = server.run(move |payload, identity| {
                        handler_app.note_ipc_request();
                        let authority = if identity.may_mutate() {
                            Authority::Administrator
                        } else {
                            Authority::ReadOnly
                        };
                        let response =
                            dispatch_payload_for(handler_app.as_ref(), payload, authority);
                        if handler_app.shutdown_requested() {
                            handler_stop.request();
                        }
                        response
                    });
                    if let Err(error) = result {
                        app.record(format!("IPC server stopped: {error}"));
                        if let Ok(mut log) = WindowsEventLog::open_source(EVENT_SOURCE) {
                            let _ =
                                log_ipc_failure(&mut log, &format!("IPC server stopped: {error}"));
                        }
                    }
                });
            match spawned {
                Ok(thread) => self.thread = Some(thread),
                Err(error) => {
                    return self.fail(format!("IPC server thread failed: {error}"));
                }
            }

            self.event(
                EventLevel::Information,
                SERVICE_STARTED_EVENT_ID,
                "service started",
            );
            Ok(())
        }

        fn stop(&mut self) -> Result<(), String> {
            self.stop_server();
            self.app.service_stop().map_err(|error| error.to_string())?;
            self.event(
                EventLevel::Information,
                SERVICE_STOPPED_EVENT_ID,
                "service stopped",
            );
            Ok(())
        }

        fn shutdown(&mut self) -> Result<(), String> {
            self.stop_server();
            self.app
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
            self.app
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
            self.app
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
            self.app.shutdown_requested()
        }
    }
}
