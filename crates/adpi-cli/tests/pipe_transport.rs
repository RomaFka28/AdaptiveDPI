//! CLI transport contract over a real local named pipe.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use adpi_cli::{parse, run_with_output, ExitCode, PipeTransport};
use adpi_ipc::PipeAcl;
use adpi_service::app::{dispatch_payload_for, Authority};
use adpi_service::FakeApp;
use adpi_win::ipc_server::{
    current_user_sid, IpcServerError, PipeServer, PipeStopHandle, DEFAULT_MAX_INSTANCES,
};

fn unique_name() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!(
        r"\\.\pipe\AdaptiveDPI.{}.cli.{}.{}",
        current_user_sid().expect("current user SID"),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

struct TestServer {
    name: String,
    stop: Option<PipeStopHandle>,
    thread: Option<JoinHandle<Result<(), IpcServerError>>>,
}

impl TestServer {
    fn start(app: Arc<FakeApp>) -> Self {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server =
            PipeServer::bind_with_name(&name, acl, DEFAULT_MAX_INSTANCES).expect("pipe is bound");
        let stop = server.stop_handle();
        let thread = thread::spawn(move || {
            server.run(move |payload, identity| {
                dispatch_payload_for(
                    app.as_ref(),
                    payload,
                    Authority::from_admin(identity.may_mutate()),
                )
            })
        });
        Self {
            name,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.request();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn cli_status_round_trips_through_a_real_named_pipe() {
    let app = Arc::new(FakeApp::new());
    let server = TestServer::start(Arc::clone(&app));
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let cli = parse(["adpi", "status"]).expect("status parses");

    let (code, output) = run_with_output(&cli, &mut transport);

    assert_eq!(code, ExitCode::Ok);
    assert!(output.contains("running"), "unexpected output: {output}");
    assert_eq!(app.calls(), vec!["status".to_owned()]);
}
