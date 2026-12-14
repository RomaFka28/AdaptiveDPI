//! CLI transport contract over a real local named pipe.

#![cfg(windows)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use adpi_cli::{
    owner_transport, parse, run_with_output, run_with_streams, run_with_streams_timeout, ExitCode,
    PipeTransport,
};
use adpi_ipc::{IpcTransport, PipeAcl, RecvFrame};
use adpi_service::app::{dispatch_payload_for, Authority};
use adpi_service::{FakeApp, ServiceApp};
use adpi_win::ipc_server::{
    current_user_sid, ClientIdentity, IpcServerError, PipeServer, PipeStopHandle,
    DEFAULT_MAX_INSTANCES,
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

type RawHandler = Arc<dyn Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync>;

/// Server for tests that need their own handler (gate, real ServiceApp).
struct RawServer {
    name: String,
    stop: Option<PipeStopHandle>,
    thread: Option<JoinHandle<Result<(), IpcServerError>>>,
}

impl RawServer {
    fn start(handler: RawHandler) -> Self {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server =
            PipeServer::bind_with_name(&name, acl, DEFAULT_MAX_INSTANCES).expect("pipe is bound");
        let stop = server.stop_handle();
        let thread =
            thread::spawn(move || server.run(move |payload, identity| handler(payload, identity)));
        Self {
            name,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for RawServer {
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
fn released_service_answers_a_fresh_connection_after_a_timeout() {
    let app = Arc::new(FakeApp::new());
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let handler_gate = Arc::clone(&gate);
    let handler_app = Arc::clone(&app);
    let server = RawServer::start(Arc::new(move |payload, identity| {
        let (lock, released) = &*handler_gate;
        let mut open = lock.lock().unwrap_or_else(|error| error.into_inner());
        while !*open {
            open = released
                .wait(open)
                .unwrap_or_else(|error| error.into_inner());
        }
        dispatch_payload_for(
            handler_app.as_ref(),
            payload,
            Authority::from_admin(identity.may_mutate()),
        )
    }));
    let cli = parse(["adpi", "status"]).expect("status parses");
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let budget = Duration::from_millis(150);

    let result = run_with_streams_timeout(&cli, &mut transport, budget);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(
        result.stderr.contains("timed out"),
        "unexpected stderr: {}",
        result.stderr
    );
    assert!(
        result.stderr.contains("outcome is unknown"),
        "a timeout must not promise the command had no effect: {}",
        result.stderr
    );

    // Release the blocked response, then prove that a fresh connection still
    // reaches the same service: the timeout poisoned neither the server nor
    // the canonical pipe name.
    {
        let (lock, released) = &*gate;
        *lock.lock().unwrap_or_else(|error| error.into_inner()) = true;
        released.notify_all();
    }
    let mut fresh = PipeTransport::connect_name(&server.name).expect("fresh client connects");
    let (code, output) = run_with_output(&cli, &mut fresh);
    assert_eq!(code, ExitCode::Ok, "unexpected output: {output}");
    assert!(output.contains("running"), "unexpected output: {output}");
}

#[test]
fn real_pipe_doctor_text_and_json_use_the_service_report() {
    let app = Arc::new(ServiceApp::new(None));
    app.service_start().expect("service starts");
    let server = RawServer::start({
        let app = Arc::clone(&app);
        Arc::new(move |payload, identity| {
            dispatch_payload_for(
                app.as_ref(),
                payload,
                Authority::from_admin(identity.may_mutate()),
            )
        })
    });

    let cli = parse(["adpi", "doctor"]).expect("doctor parses");
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let text = run_with_streams(&cli, &mut transport);

    assert_eq!(
        text.code,
        ExitCode::Runtime,
        "an unknown driver is not healthy: {}",
        text.stderr
    );
    assert!(
        text.stdout.contains("AdaptiveDPI doctor"),
        "{}",
        text.stdout
    );
    assert!(
        text.stdout.contains("verdict: degraded") || text.stdout.contains("verdict: failed"),
        "{}",
        text.stdout
    );
    assert!(
        !text.stdout.contains("doctor_schema_mismatch") && text.stderr.is_empty(),
        "the service report must parse: stdout={} stderr={}",
        text.stdout,
        text.stderr
    );

    let cli = parse(["adpi", "doctor", "--json"]).expect("doctor --json parses");
    let mut transport = PipeTransport::connect_name(&server.name).expect("client connects");
    let json = run_with_streams(&cli, &mut transport);

    assert_eq!(json.code, ExitCode::Runtime);
    assert!(json.stderr.is_empty(), "{}", json.stderr);
    let value: serde_json::Value =
        serde_json::from_str(json.stdout.trim_end()).expect("stdout is one JSON document");
    assert!(
        value["verdict"] == serde_json::json!("degraded")
            || value["verdict"] == serde_json::json!("failed"),
        "{value}"
    );
    assert_eq!(value["service"]["state"], serde_json::json!("running"));
    assert_ne!(value["driver"]["state"], serde_json::json!("ok"));
    assert_eq!(value["conflicts"]["checked"], serde_json::json!(true));
}

fn temp_program_data(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("adpi-cli-owner-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("temp ProgramData");
    path
}

#[test]
fn cli_owner_transport_uses_the_shared_precedence() {
    let sid = current_user_sid().expect("current user SID");

    // Explicit value wins and is validated before the transport exists.
    let mut explicit = owner_transport(None, Some(&sid)).expect("explicit user SID");
    assert_eq!(explicit.owner_sid(), Some(sid.as_str()));
    explicit.close();

    // No explicit value and no ProgramData file: the process token is the
    // documented fallback.
    let empty = temp_program_data("missing");
    let mut fallback = owner_transport(Some(&empty), None).expect("process fallback");
    assert_eq!(fallback.owner_sid(), Some(sid.as_str()));
    fallback.close();
    let _ = std::fs::remove_dir_all(&empty);

    // A present-but-untrusted owner.sid fails closed, even with an explicit
    // value: the CLI must not silently use a different owner.
    let untrusted = temp_program_data("untrusted");
    std::fs::create_dir_all(untrusted.join("AdaptiveDPI")).unwrap();
    std::fs::write(untrusted.join("AdaptiveDPI").join("owner.sid"), &sid).unwrap();
    let error = match owner_transport(Some(&untrusted), Some(&sid)) {
        Ok(_) => panic!("untrusted installer file must fail closed"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("owner.sid"),
        "unexpected error: {error}"
    );
    let _ = std::fs::remove_dir_all(&untrusted);
}
