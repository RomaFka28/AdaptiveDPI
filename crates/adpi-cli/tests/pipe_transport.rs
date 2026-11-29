//! CLI transport contract over a real local named pipe.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use adpi_cli::{parse, run_with_output, run_with_streams_timeout, ExitCode, PipeTransport};
use adpi_ipc::{IpcTransport, PipeAcl, RecvFrame};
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
        Self::start_delayed(app, Duration::ZERO)
    }

    /// Сервер, который отвечает на каждый запрос только через `delay`:
    /// медленный ответ не должен продлевать клиентский бюджет.
    fn start_delayed(app: Arc<FakeApp>, delay: Duration) -> Self {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server =
            PipeServer::bind_with_name(&name, acl, DEFAULT_MAX_INSTANCES).expect("pipe is bound");
        let stop = server.stop_handle();
        let thread = thread::spawn(move || {
            server.run(move |payload, identity| {
                thread::sleep(delay);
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

#[test]
fn deadline_returns_would_block_before_the_slow_service_answers() {
    let app = Arc::new(FakeApp::new());
    let server = TestServer::start_delayed(Arc::clone(&app), Duration::from_millis(600));
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let cli = parse(["adpi", "status"]).expect("status parses");
    let budget = Duration::from_millis(150);

    let started = Instant::now();
    let result = run_with_streams_timeout(&cli, &mut transport, budget);
    let elapsed = started.elapsed();

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(
        result.stderr.contains("timed out"),
        "unexpected stderr: {}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("closed"),
        "a deadline is not a closed pipe: {}",
        result.stderr
    );
    assert!(
        elapsed >= budget,
        "the client must use the whole budget, returned after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(450),
        "the deadline must not wait for the slow answer: {elapsed:?}"
    );
}

#[test]
fn a_deadline_timeout_does_not_shorten_later_reads() {
    let app = Arc::new(FakeApp::new());
    let server = TestServer::start_delayed(Arc::clone(&app), Duration::from_millis(400));
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let cli = parse(["adpi", "status"]).expect("status parses");

    // 1. A budget below the answer delay expires as WouldBlock -> timeout.
    let result = run_with_streams_timeout(&cli, &mut transport, Duration::from_millis(100));
    assert_eq!(result.code, ExitCode::Runtime);
    assert!(
        result.stderr.contains("timed out"),
        "unexpected stderr: {}",
        result.stderr
    );

    // 2. The shortened budget must not stick to the client: the late answer of
    //    the first request arrives after that budget and is still read.
    let late = IpcTransport::recv_frame(&mut transport)
        .expect("the late answer is read with the default timeout");
    assert!(
        matches!(late, RecvFrame::Frame(_)),
        "poisoned read timeout: {late:?}"
    );

    // 3. The same transport keeps working for the next command.
    let (code, output) = run_with_output(&cli, &mut transport);
    assert_eq!(code, ExitCode::Ok, "unexpected output: {output}");
}
