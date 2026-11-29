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
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use adpi_ipc::PipeAcl;
    use adpi_service::app::{dispatch_payload, ServiceApp};
    use adpi_win::eventlog::{
        EventLevel, EventLogSink, WindowsEventLog, EVENT_SOURCE, SERVICE_PAUSED_EVENT_ID,
        SERVICE_RESUMED_EVENT_ID, SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
    };
    use adpi_win::ipc_server::{
        current_user_sid, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES,
    };
    use adpi_win::service::{self, Lifecycle, ServiceRunError, SERVICE_NAME};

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
        }
    }

    fn run() -> Result<(), Box<dyn std::error::Error>> {
        let owner_sid = current_user_sid()?;
        let acl = PipeAcl::new(owner_sid)?;
        let server = PipeServer::bind(acl, DEFAULT_MAX_INSTANCES)?;
        let pipe = server.name().to_owned();
        let app = Arc::new(ServiceApp::new(Some(pipe)));
        let lifecycle = WindowsLifecycle::new(Arc::clone(&app), server);
        service::serve(SERVICE_NAME, lifecycle)?;
        Ok(())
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
            self.app
                .service_start()
                .map_err(|error| error.to_string())?;

            let server = self
                .server
                .take()
                .ok_or_else(|| "IPC server is already started".to_owned())?;
            let app = Arc::clone(&self.app);
            let handler_app = Arc::clone(&self.app);
            let handler_stop = self
                .stop
                .clone()
                .ok_or_else(|| "IPC stop handle is missing".to_owned())?;
            let thread = thread::spawn(move || {
                let result = server.run(move |payload| {
                    handler_app.note_ipc_request();
                    let response = dispatch_payload(handler_app.as_ref(), payload);
                    if handler_app.shutdown_requested() {
                        handler_stop.request();
                    }
                    response
                });
                if let Err(error) = result {
                    app.record(format!("IPC server stopped: {error}"));
                }
            });
            self.thread = Some(thread);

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
