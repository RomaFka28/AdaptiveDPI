//! Integration tests over real local Windows named pipes.
//!
//! The test process runs as an ordinary user: no service is installed, no
//! driver is loaded and no administrator rights are required. Every server owns
//! its own pipe name suffix so the tests stay isolated when run in parallel.

#![cfg(windows)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use adpi_ipc::{
    decode_frame, encode_frame, Command, LocalEndpoint, PipeAcl, RecvFrame, Request, Response,
    PROTOCOL_VERSION,
};
use adpi_win::ipc_server::{
    current_user_sid, pipe_name, ClientIdentity, IpcServerError, PipeLimits, PipeServer, PipeStats,
    PipeStopHandle, WindowsPipeClient, DEFAULT_MAX_INSTANCES,
};

type Handler = Arc<dyn Fn(&[u8], &ClientIdentity) -> Vec<u8> + Send + Sync>;

fn unique_name() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let sid = current_user_sid().expect("current user SID");
    format!(
        r"\\.\pipe\AdaptiveDPI.{sid}.test.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn fast_limits() -> PipeLimits {
    PipeLimits {
        client_idle_timeout: Duration::from_millis(150),
        write_timeout: Duration::from_millis(500),
        poll_interval: Duration::from_millis(5),
    }
}

fn echo(payload: &[u8], _identity: &ClientIdentity) -> Vec<u8> {
    let text = std::str::from_utf8(payload).expect("request is UTF-8");
    let request = Request::from_json(text).expect("valid request");
    let command = match request.command {
        Command::Status => "status",
        Command::Doctor => "doctor",
        Command::Pause => "pause",
        Command::Resume => "resume",
        Command::Shutdown => "shutdown",
        _ => "other",
    };
    Response::success(
        request.request_id,
        serde_json::json!({ "command": command }),
    )
    .to_json()
    .expect("response serializes")
    .into_bytes()
}

struct TestServer {
    name: String,
    stop: Option<PipeStopHandle>,
    thread: Option<JoinHandle<Result<(), IpcServerError>>>,
    stats: Arc<PipeStats>,
}

impl TestServer {
    fn start() -> Self {
        Self::start_with(Arc::new(echo))
    }

    fn start_with(handler: Handler) -> Self {
        Self::start_with_limits(handler, PipeLimits::default())
    }

    fn start_with_limits(handler: Handler, limits: PipeLimits) -> Self {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server = PipeServer::bind_with_name_limits(&name, acl, DEFAULT_MAX_INSTANCES, limits)
            .expect("pipe instance is created");
        let stop = server.stop_handle();
        let stats = server.stats();
        let thread = thread::spawn(move || {
            let result = server.run(move |payload, identity| handler(payload, identity));
            if let Err(error) = &result {
                eprintln!("server error: {error:?}");
            }
            result
        });
        Self {
            name,
            stop: Some(stop),
            thread: Some(thread),
            stats,
        }
    }

    fn start_until<P>(handler: Handler, predicate: P) -> Self
    where
        P: Fn() -> bool + Send + Sync + 'static,
    {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server = PipeServer::bind_with_name_limits(
            &name,
            acl,
            DEFAULT_MAX_INSTANCES,
            PipeLimits::default(),
        )
        .expect("pipe instance is created");
        let stop = server.stop_handle();
        let stats = server.stats();
        let thread = thread::spawn(move || {
            let result = server.run_until(
                move |payload, identity| handler(payload, identity),
                predicate,
            );
            if let Err(error) = &result {
                eprintln!("server error: {error:?}");
            }
            result
        });
        Self {
            name,
            stop: Some(stop),
            thread: Some(thread),
            stats,
        }
    }

    fn client(&self) -> WindowsPipeClient {
        WindowsPipeClient::connect_name(&self.name).expect("client connects")
    }

    fn is_finished(&self) -> bool {
        self.thread.as_ref().expect("thread exists").is_finished()
    }

    fn shutdown(&mut self) -> Result<(), IpcServerError> {
        if let Some(stop) = self.stop.take() {
            stop.request();
        }
        if let Some(thread) = self.thread.take() {
            thread.join().expect("server thread does not panic")
        } else {
            Ok(())
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn request_bytes(id: u64, command: &str) -> Vec<u8> {
    format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":{id},"command":{command}}}"#)
        .into_bytes()
}

fn round_trip(client: &mut WindowsPipeClient, id: u64, command: &str) -> Response {
    let frame = encode_frame(&request_bytes(id, command)).expect("frame fits");
    client.send_frame(&frame).expect("request is written");
    recv_response(client)
}

fn recv_response(client: &mut WindowsPipeClient) -> Response {
    let response_frame = match client.recv_frame().expect("response frame") {
        RecvFrame::Frame(frame) => frame,
        other => panic!("expected a frame, got {other:?}"),
    };
    let payload = decode_frame(&response_frame).expect("valid frame");
    let text = std::str::from_utf8(payload).expect("response is UTF-8");
    Response::from_json(text).expect("valid response")
}

#[test]
fn canonical_pipe_name_contains_the_owner_sid() {
    let sid = current_user_sid().expect("current user SID");
    let name = pipe_name(&sid).expect("valid SID");

    assert_eq!(name, format!(r"\\.\pipe\AdaptiveDPI.{sid}"));
    assert!(name.starts_with(r"\\.\pipe\"));
    assert!(!name.contains("tcp"));
}

#[test]
fn two_clients_are_isolated_and_correlated() {
    let server = TestServer::start();
    let mut first = server.client();
    let mut second = server.client();

    // A partial frame on one connection must not disturb a full frame on the
    // other connection, nor re-order request ids.
    let first_frame = encode_frame(&request_bytes(11, r#""status""#)).expect("frame fits");
    first
        .write_raw(&first_frame[..5])
        .expect("partial write is accepted");

    let second_response = round_trip(&mut second, 22, r#""doctor""#);
    assert_eq!(second_response.request_id, 22);
    assert_eq!(
        second_response.result.unwrap()["command"],
        serde_json::json!("doctor")
    );

    first
        .write_raw(&first_frame[5..])
        .expect("rest of the frame is written");
    let first_response = recv_response(&mut first);
    assert_eq!(first_response.request_id, 11);
    assert_eq!(
        first_response.result.unwrap()["command"],
        serde_json::json!("status")
    );

    assert!(
        !server.is_finished(),
        "both connections leave the server alive"
    );
}

#[test]
fn two_frames_in_one_write_are_both_answered() {
    let server = TestServer::start();
    let mut client = server.client();

    // A single local write containing A+B; a correct streaming decoder must not
    // lose the trailing frame.
    let mut combined = encode_frame(&request_bytes(31, r#""status""#)).expect("frame A");
    combined.extend_from_slice(&encode_frame(&request_bytes(32, r#""doctor""#)).expect("frame B"));
    client
        .write_raw(&combined)
        .expect("both frames are written");

    let first = recv_response(&mut client);
    let second = recv_response(&mut client);
    assert_eq!(first.request_id, 31);
    assert_eq!(second.request_id, 32);
    assert_eq!(
        first.result.unwrap()["command"],
        serde_json::json!("status")
    );
    assert_eq!(
        second.result.unwrap()["command"],
        serde_json::json!("doctor")
    );
}

#[test]
fn silent_client_is_disconnected_by_the_idle_timeout() {
    let server = TestServer::start_with_limits(Arc::new(echo), fast_limits());
    let mut silent = server.client();
    silent.set_timeouts(Duration::from_secs(2), Duration::from_secs(2));

    // The client never writes a frame; the server must close the connection.
    assert_eq!(silent.recv_frame().unwrap(), RecvFrame::Closed);

    let mut next = server.client();
    let response = round_trip(&mut next, 7, r#""status""#);
    assert_eq!(response.request_id, 7);
    assert!(!server.is_finished());
}

#[test]
fn stop_joins_every_connection_before_returning() {
    let mut server = TestServer::start();
    let mut client = server.client();
    assert_eq!(round_trip(&mut client, 1, r#""status""#).request_id, 1);

    let started = Instant::now();
    server.shutdown().expect("server stops cleanly");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stop must not wait for the client to disconnect"
    );

    client.set_timeouts(Duration::from_secs(2), Duration::from_secs(2));
    if matches!(client.recv_frame(), Ok(RecvFrame::Frame(_))) {
        panic!("the pipe handle must be closed after stop");
    }
}

#[test]
fn disconnecting_one_client_does_not_stop_the_service() {
    let server = TestServer::start();

    {
        let mut first = server.client();
        assert_eq!(round_trip(&mut first, 1, r#""status""#).request_id, 1);
    }

    assert!(
        !server.is_finished(),
        "server must outlive a client disconnect"
    );
    let mut second = server.client();
    let response = round_trip(&mut second, 2, r#""doctor""#);
    assert_eq!(response.request_id, 2);
    assert!(!server.is_finished());
}

#[test]
fn disconnecting_in_the_middle_of_a_frame_is_harmless() {
    let server = TestServer::start();

    {
        let mut first = server.client();
        let frame = encode_frame(&request_bytes(9, r#""status""#)).expect("frame fits");
        first.write_raw(&frame[..3]).expect("partial frame");
    }

    assert!(
        !server.is_finished(),
        "partial frame must not kill the server"
    );
    let mut second = server.client();
    assert_eq!(round_trip(&mut second, 10, r#""pause""#).request_id, 10);
}

#[test]
fn server_stops_on_request_and_releases_the_pipe() {
    let mut server = TestServer::start();
    server.shutdown().expect("server stops cleanly");

    assert!(
        WindowsPipeClient::connect_name_timeout(&server.name, Duration::from_millis(100)).is_err(),
        "the pipe is gone after shutdown"
    );
}

#[test]
fn identity_is_propagated_to_the_handler() {
    let seen: Arc<Mutex<Option<ClientIdentity>>> = Arc::new(Mutex::new(None));
    let handler_seen = Arc::clone(&seen);
    let server = TestServer::start_with(Arc::new(
        move |payload: &[u8], identity: &ClientIdentity| {
            *handler_seen.lock().expect("identity lock") = Some(identity.clone());
            echo(payload, identity)
        },
    ));

    let mut client = server.client();
    assert_eq!(round_trip(&mut client, 5, r#""status""#).request_id, 5);

    let identity = seen
        .lock()
        .expect("identity lock")
        .clone()
        .expect("identity seen");
    assert_eq!(identity.sid, current_user_sid().expect("current user SID"));
    assert!(identity.is_owner, "the test client owns the pipe");
}

#[test]
fn different_owner_sid_is_isolated() {
    let first = LocalEndpoint::new("S-1-5-21-1111-2222-3333-1001").expect("valid SID");
    let second = LocalEndpoint::new("S-1-5-21-4444-5555-6666-1002").expect("valid SID");
    assert_ne!(first.pipe_name(), second.pipe_name());

    let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
    let name = unique_name();
    let server =
        PipeServer::bind_with_name_limits(&name, acl, 2, fast_limits()).expect("pipe is bound");
    let stop = server.stop_handle();
    let thread = thread::spawn(move || server.run(echo));

    assert!(
        WindowsPipeClient::connect_name_timeout(second.pipe_name(), Duration::from_millis(100))
            .is_err(),
        "a different SID must not reach the first pipe"
    );

    stop.request();
    let _ = thread.join();
}

#[test]
fn pipe_names_must_be_local_named_pipes() {
    let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
    assert!(
        PipeServer::bind_with_name(r"\\.\pipe\AdaptiveDPI.test.invalid", acl.clone(), 2).is_ok()
    );
    assert!(PipeServer::bind_with_name(r"\\.\tcp\AdaptiveDPI", acl, 2).is_err());
}

#[test]
fn client_read_timeout_is_bounded() {
    let server = TestServer::start_with(Arc::new(|payload: &[u8], identity: &ClientIdentity| {
        thread::sleep(Duration::from_millis(300));
        echo(payload, identity)
    }));
    let mut client = server.client();
    client.set_timeouts(Duration::from_millis(50), Duration::from_secs(1));

    let frame = encode_frame(&request_bytes(41, r#""status""#)).expect("frame fits");
    client.send_frame(&frame).expect("request is written");
    let error = client.recv_frame().expect_err("client read times out");

    assert!(matches!(
        error,
        IpcServerError::Timeout {
            operation: "ReadFile"
        }
    ));
}

#[test]
fn client_write_timeout_is_bounded() {
    let server = TestServer::start_with(Arc::new(|payload: &[u8], identity: &ClientIdentity| {
        thread::sleep(Duration::from_millis(800));
        echo(payload, identity)
    }));
    let mut client = server.client();
    client.set_timeouts(Duration::from_secs(1), Duration::from_millis(50));

    // The server is busy in the handler and does not read; a payload larger
    // than the pipe buffer must hit the client write timeout.
    let frame = encode_frame(&request_bytes(42, r#""status""#)).expect("frame fits");
    client.send_frame(&frame).expect("request is written");
    let error = client
        .write_raw(&vec![0u8; 256 * 1024])
        .expect_err("client write times out");

    assert!(matches!(
        error,
        IpcServerError::Timeout {
            operation: "WriteFile"
        }
    ));
}

#[test]
fn shutdown_ack_is_flushed_before_the_server_stops() {
    let requested = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&requested);
    let handler: Handler = Arc::new(move |payload: &[u8], identity: &ClientIdentity| {
        let response = echo(payload, identity);
        handler_flag.store(true, Ordering::Release);
        response
    });
    let predicate_flag = Arc::clone(&requested);
    let server = TestServer::start_until(handler, move || predicate_flag.load(Ordering::Acquire));

    let mut client = server.client();
    let response = round_trip(&mut client, 61, r#""shutdown""#);

    assert_eq!(response.request_id, 61);
    assert_eq!(
        response.result.expect("shutdown is acknowledged")["command"],
        serde_json::json!("shutdown")
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while !server.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.is_finished(),
        "the server must stop only after the acknowledgement is written"
    );
}

fn wait_until(deadline: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn sequential_connections_are_reaped_and_bounded() {
    const CONNECTIONS: u64 = 40;
    let server = TestServer::start();

    for id in 0..CONNECTIONS {
        let mut client = server.client();
        assert_eq!(
            round_trip(&mut client, id + 1, r#""status""#).request_id,
            id + 1
        );
    }

    assert!(
        wait_until(Duration::from_secs(10), || server.stats.reaped() >= 30),
        "finished connection threads must be reaped during the run: reaped={} total={} active={}",
        server.stats.reaped(),
        server.stats.total(),
        server.stats.active()
    );
    assert_eq!(
        server.stats.total(),
        CONNECTIONS,
        "every sequential client is accepted exactly once"
    );
    assert!(
        server.stats.peak() <= DEFAULT_MAX_INSTANCES as usize,
        "concurrent connections stay bounded: peak={}",
        server.stats.peak()
    );
    assert!(
        wait_until(Duration::from_secs(10), || server.stats.active() == 0),
        "no connection stays active after its client disconnects: active={}",
        server.stats.active()
    );
    assert!(!server.is_finished());
}
